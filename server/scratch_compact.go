package server

// Phase B of the storage-efficiency design (docs/storage-efficiency-design.md): shed a
// terminal task's on-disk working directory (tasks/<id>/ + its spill dir) to a single
// zstd-compressed cold tarball, reclaiming space from the data volume while keeping the
// task fully live and visible in the DB. Reversible: the workspace is reassembled
// byte-for-byte on resume.
//
// Safety model (why no path loses a task's scratch):
//   - Compaction builds and *verifies* the cold tarball BEFORE touching the live dirs,
//     sets the DB marker (scratch_compacted_at), and only then removes the live dirs.
//   - Rehydration unpacks to a staging dir, clears the marker, moves the workspace into
//     place, and only then deletes the tarball.
//   - The marker is authoritative. At every crash point at least one complete copy (the
//     cold tarball or the live dir) exists, and reconcileTaskScratch() finishes or rolls
//     back deterministically from the marker + what is on disk.
//
// Concurrency: every mutation holds s.scratchMu (one task at a time). A revive restores
// through the hook in admitTaskWhen AFTER the engine inflight counter is raised, and the
// sweeper refuses to compact a task with any inflight/started engine activity, so the two
// never fight over the same workspace. See server.go's scratchMu comment for lock order.

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/klauspost/compress/zstd"
)

const (
	// scratchColdSubdir holds the cold tarballs, as a sibling of tasks/ under the data
	// dir so it is never itself scanned as a task workspace.
	scratchColdSubdir = "scratch-cold"
	// scratchZstdLevel matches the task-archive packager (zstd -10): a strong ratio on
	// the highly compressible transcripts / tool output that dominate a workspace, at a
	// cost that is irrelevant for a background, N-days-idle task.
	scratchZstdLevel = 10
)

// scratchColdDir is <dataDir>/scratch-cold.
func (s *Server) scratchColdDir() string { return filepath.Join(s.m.dir, scratchColdSubdir) }

// taskEngineActive reports whether the engine shows any activity for a task (a revive
// raising its inflight count, a live run loop, or a delete in progress). The sweeper uses
// it to refuse compacting a task that is being started. A nil engine (only in tests that
// build a bare Server) reports inactive.
func (s *Server) taskEngineActive(idStr string) bool {
	if s.engine == nil {
		return false
	}
	return s.engine.inflightCount(idStr) != 0 || s.engine.Started(idStr) || s.engine.IsDeleting(idStr)
}

// scratchTarballPath is the cold file for one task.
func (s *Server) scratchTarballPath(idStr string) string {
	return filepath.Join(s.scratchColdDir(), "task-"+idStr+".tar.zst")
}

// scratchSources are the live directories that make up a task's workspace, each under a
// prefix in the tarball so rehydration can put them back in the right place.
func (s *Server) scratchSources(idStr string) map[string]string {
	return map[string]string{
		"workspace": filepath.Join(s.m.dir, "tasks", idStr),
		"spill":     agent.TaskSpillDir(s.m.dir, idStr),
	}
}

// compactTaskScratch packages a terminal task's workspace to its cold tarball and removes
// the live directories, returning the bytes reclaimed (the live on-disk size, before
// compression). A no-op (0, nil) when nothing is on disk or the task is already compacted.
// It re-checks engine activity under the lock and aborts (discarding the fresh tarball)
// rather than yank a workspace out from under a task that is being revived.
func (s *Server) compactTaskScratch(id int64) (int64, error) {
	s.scratchMu.Lock()
	defer s.scratchMu.Unlock()

	idStr := strconv.FormatInt(id, 10)
	sources := s.scratchSources(idStr)

	// Which source dirs actually exist, and how big are they.
	present := map[string]string{}
	var liveBytes int64
	for prefix, dir := range sources {
		sz, ok, err := dirSizeIfExists(dir)
		if err != nil {
			return 0, err
		}
		if ok {
			present[prefix] = dir
			liveBytes += sz
		}
	}
	if len(present) == 0 {
		return 0, nil // nothing on disk to compact
	}

	if already, err := s.m.pg.TaskScratchCompacted(id); err != nil {
		return 0, err
	} else if already {
		return 0, nil // marker already set; reconcile handles any leftover live dir
	}

	tarball := s.scratchTarballPath(idStr)
	if err := os.MkdirAll(s.scratchColdDir(), archiveDirMode); err != nil {
		return 0, err
	}
	if err := writeScratchTarball(tarball, present); err != nil {
		return 0, fmt.Errorf("build scratch tarball for task %s: %w", idStr, err)
	}
	if err := verifyScratchTarball(tarball); err != nil {
		_ = os.Remove(tarball)
		return 0, fmt.Errorf("verify scratch tarball for task %s: %w", idStr, err)
	}

	// Last-moment guard: never compact a task the engine is (re)starting. A revive raises
	// the inflight counter under concMu before any worker touches files; if it is up, or a
	// run loop is live, back out and leave the workspace untouched.
	if s.taskEngineActive(idStr) {
		_ = os.Remove(tarball)
		return 0, nil
	}

	// Mark compacted BEFORE removing the live dirs: a crash here leaves the marker set with
	// both copies present, and reconcile finishes by removing the live dir.
	if err := s.m.pg.MarkTaskScratchCompacted(id); err != nil {
		_ = os.Remove(tarball)
		return 0, err
	}
	for _, dir := range present {
		if err := os.RemoveAll(dir); err != nil {
			// The marker and tarball are committed; a failed removal just leaves space
			// unreclaimed, which reconcile retries. Report it but do not unwind.
			log.Printf("[scratch] task %s: remove live dir %s: %v", idStr, dir, err)
		}
	}
	return liveBytes, nil
}

// rehydrateTaskScratch reassembles a compacted task's workspace from its cold tarball and
// deletes the tarball. A no-op when the task is not marked compacted. Safe to call more
// than once and from the revive hook; it holds s.scratchMu so it never races the sweeper.
func (s *Server) rehydrateTaskScratch(id int64) error {
	s.scratchMu.Lock()
	defer s.scratchMu.Unlock()
	return s.rehydrateTaskScratchLocked(id)
}

// rehydrateTaskScratchLocked is rehydrateTaskScratch's body; the caller holds s.scratchMu.
func (s *Server) rehydrateTaskScratchLocked(id int64) error {
	compacted, err := s.m.pg.TaskScratchCompacted(id)
	if err != nil {
		return err
	}
	if !compacted {
		return nil // live already (or never compacted)
	}
	idStr := strconv.FormatInt(id, 10)
	tarball := s.scratchTarballPath(idStr)
	if _, err := os.Stat(tarball); err != nil {
		if os.IsNotExist(err) {
			// Marker set but no backing tarball: a compaction that never finished writing,
			// or a file lost outside our control. Nothing to restore; clear the marker so
			// the engine rebuilds a fresh workspace instead of looping on a missing file.
			log.Printf("[scratch] task %s marked compacted but tarball missing; clearing marker", idStr)
			return s.m.pg.ClearTaskScratchCompacted(id)
		}
		return err
	}

	staging, err := os.MkdirTemp(filepath.Join(s.m.dir, "tasks"), ".rehydrate-"+idStr+"-")
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(staging)
		}
	}()
	if err := extractScratchTarball(tarball, staging); err != nil {
		return fmt.Errorf("extract scratch tarball for task %s: %w", idStr, err)
	}

	// Clear the marker BEFORE moving the workspace into place: a crash between here and the
	// move leaves the marker clear with the tarball still present, and reconcile finishes
	// the restore from the tarball.
	if err := s.m.pg.ClearTaskScratchCompacted(id); err != nil {
		return err
	}
	if err := placeExtractedScratch(staging, s.scratchSources(idStr)); err != nil {
		return err
	}
	committed = true
	_ = os.RemoveAll(staging)
	_ = os.Remove(tarball)
	return nil
}

// placeExtractedScratch moves each extracted "<prefix>/..." tree to its live location. If
// a live dir already exists (a prior interrupted restore, or the engine recreated it), the
// extracted copy is discarded rather than overwritten — the live dir is authoritative once
// the marker is clear.
func placeExtractedScratch(staging string, sources map[string]string) error {
	for prefix, dest := range sources {
		src := filepath.Join(staging, prefix)
		if _, err := os.Stat(src); err != nil {
			if os.IsNotExist(err) {
				continue // this prefix was not part of the tarball
			}
			return err
		}
		if _, err := os.Stat(dest); err == nil {
			continue // live dir already present; keep it
		} else if !os.IsNotExist(err) {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dest), archiveDirMode); err != nil {
			return err
		}
		if err := os.Rename(src, dest); err != nil {
			return err
		}
	}
	return nil
}

// writeScratchTarball packages the given prefix→dir sources into one zstd tarball at a
// temporary path, fsyncs, and atomically renames into place. Mirrors the task-archive
// packager: symlink-safe os.Root walk, regular files + dirs only (symlinks and special
// files are skipped with a log line, never fail the whole package).
func writeScratchTarball(path string, sources map[string]string) error {
	tmp := path + ".partial"
	_ = os.Remove(tmp)
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, archiveFileMode)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		_ = file.Close()
		if !committed {
			_ = os.Remove(tmp)
		}
	}()
	encoder, err := zstd.NewWriter(file,
		zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(scratchZstdLevel)),
		zstd.WithEncoderCRC(true),
	)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(encoder)

	// Deterministic prefix order keeps tarballs reproducible for a given tree.
	prefixes := make([]string, 0, len(sources))
	for p := range sources {
		prefixes = append(prefixes, p)
	}
	sort.Strings(prefixes)
	for _, prefix := range prefixes {
		if err := tarOneScratchTree(tw, prefix, sources[prefix]); err != nil {
			_ = tw.Close()
			_ = encoder.Close()
			return err
		}
	}
	if err := tw.Close(); err != nil {
		_ = encoder.Close()
		return err
	}
	if err := encoder.Close(); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	committed = true
	return os.Rename(tmp, path)
}

// tarOneScratchTree walks one source dir through an os.Root (so a swapped symlink cannot
// escape it) and writes its entries under <prefix>/… into tw.
func tarOneScratchTree(tw *tar.Writer, prefix, dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	// Record the prefix directory itself so an empty workspace still round-trips.
	if err := tw.WriteHeader(&tar.Header{Name: prefix + "/", Typeflag: tar.TypeDir, Mode: 0o700}); err != nil {
		return err
	}
	return walkTaskArchiveRoot(root, ".", func(relative string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if relative == "." {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		current := filepath.Join(dir, filepath.FromSlash(relative))
		if info.Mode()&os.ModeSymlink != 0 {
			log.Printf("[scratch] skipping symlink (not represented in the cold tarball): %s", current)
			return nil
		}
		if !entry.IsDir() && !info.Mode().IsRegular() {
			log.Printf("[scratch] skipping non-regular file: %s", current)
			return nil
		}
		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		header.Name = prefix + "/" + relative
		if entry.IsDir() {
			header.Name += "/"
			return tw.WriteHeader(header)
		}
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		input, err := root.Open(filepath.FromSlash(relative))
		if err != nil {
			return err
		}
		opened, err := input.Stat()
		if err == nil && (!opened.Mode().IsRegular() || !os.SameFile(info, opened)) {
			err = fmt.Errorf("scratch entry %s changed while it was packed", relative)
		}
		if err != nil {
			_ = input.Close()
			return err
		}
		_, copyErr := io.Copy(tw, input)
		return errors.Join(copyErr, input.Close())
	})
}

// verifyScratchTarball reads the whole tarball back through the zstd decoder (which checks
// the CRC written with WithEncoderCRC) and the tar reader, so a corrupt package is caught
// before the live workspace is removed.
func verifyScratchTarball(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	decoder, err := zstd.NewReader(file)
	if err != nil {
		return err
	}
	defer decoder.Close()
	tr := tar.NewReader(decoder)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag == tar.TypeReg || h.Typeflag == tar.TypeRegA {
			if _, err := io.Copy(io.Discard, tr); err != nil {
				return err
			}
		}
	}
}

// extractScratchTarball unpacks the tarball under destination, with the same traversal /
// count / size guards the task-archive extractor uses. destination must already exist.
func extractScratchTarball(path, destination string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	decoder, err := zstd.NewReader(file)
	if err != nil {
		return err
	}
	defer decoder.Close()
	tr := tar.NewReader(decoder)
	var entries int
	var total int64
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		entries++
		if entries > maxArchiveFiles || header.Size < 0 || total+header.Size > maxArchiveBytes {
			return errors.New("scratch tarball exceeds extraction safety limits")
		}
		total += header.Size
		clean := filepath.Clean(filepath.FromSlash(header.Name))
		if clean == "." || filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe scratch tarball path %q", header.Name)
		}
		target := filepath.Join(destination, clean)
		if rel, err := filepath.Rel(destination, target); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe scratch tarball target %q", header.Name)
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, archiveDirMode); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), archiveDirMode); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fs.FileMode(header.Mode)&0o777)
			if err != nil {
				return err
			}
			_, copyErr := io.CopyN(out, tr, header.Size)
			if err := errors.Join(copyErr, out.Close()); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported scratch tarball entry type %d", header.Typeflag)
		}
	}
	return nil
}

// dirSizeIfExists returns the total size of regular files under dir and whether dir exists.
func dirSizeIfExists(dir string) (int64, bool, error) {
	info, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, false, nil
		}
		return 0, false, err
	}
	if !info.IsDir() {
		return 0, false, nil
	}
	var total int64
	err = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				total += fi.Size()
			}
		}
		return nil
	})
	return total, true, err
}
