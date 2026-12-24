package server

import (
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// taskScratchSweepInterval is how often the compaction sweeper runs. Eligibility is
	// day-grained, so hourly is plenty; a settings change is picked up on the next tick.
	taskScratchSweepInterval = time.Hour
	// taskScratchBatchLimit caps how many workspaces one sweep compacts, so a large
	// backlog drains over several ticks instead of monopolizing disk I/O.
	taskScratchBatchLimit = 25
)

// startTaskScratchCompactionSweeper runs the background workspace-compaction loop (Phase B
// of the storage-efficiency design). The whole feature is off while
// TaskScratchCompactionDays() is 0 (the default): no workspace is ever touched. When on, it
// packages the workspace of terminal, long-idle, un-pinned, un-archived tasks to a cold
// tarball and removes the live directories, keeping the task live and restorable. Shares
// s.archiveWG/s.ctx with the other sweepers so shutdown drains them together.
func (s *Server) startTaskScratchCompactionSweeper() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	s.archiveWG.Go(func() {
		ticker := time.NewTicker(taskScratchSweepInterval)
		defer ticker.Stop()
		for {
			s.sweepTaskScratchCompactionOnce()
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
			}
		}
	})
}

// sweepTaskScratchCompactionOnce compacts one batch of eligible task workspaces. No-op when
// disabled. Errors are logged, never fatal; a task skipped this pass (e.g. revived between
// selection and compaction) is reconsidered next sweep.
func (s *Server) sweepTaskScratchCompactionOnce() {
	if s.ctx.Err() != nil {
		return
	}
	days := s.m.TaskScratchCompactionDays()
	if days < 1 {
		return // compaction disabled
	}
	ids, err := s.m.pg.TasksEligibleForScratchCompaction(days, taskScratchBatchLimit)
	if err != nil {
		log.Printf("[scratch] select eligible: %v", err)
		return
	}
	var reclaimed int64
	compacted := 0
	for _, id := range ids {
		if s.ctx.Err() != nil {
			return
		}
		n, err := s.compactTaskScratch(id)
		if err != nil {
			log.Printf("[scratch] compact task %d: %v", id, err)
			continue
		}
		if n > 0 {
			reclaimed += n
			compacted++
		}
	}
	if compacted > 0 {
		log.Printf("[scratch] compacted %d task workspace(s), reclaimed ~%d bytes of live scratch", compacted, reclaimed)
	}
}

// reconcileTaskScratch runs once at startup, before the sweeper, engine, or any revive, to
// finish or roll back a compaction / rehydration a crash interrupted. It is driven by the
// authoritative DB marker plus what is on disk, so at every prior crash point it converges
// without losing a task's scratch. Best-effort: a failure on one task is logged and the
// rest proceed.
func (s *Server) reconcileTaskScratch() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	s.scratchMu.Lock()
	defer s.scratchMu.Unlock()

	cold := s.scratchColdDir()
	tasksRoot := filepath.Join(s.m.dir, "tasks")

	// 1. Drop half-written tarballs and stale rehydrate staging dirs.
	if entries, err := os.ReadDir(cold); err == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".partial") {
				_ = os.Remove(filepath.Join(cold, e.Name()))
			}
		}
	}
	if entries, err := os.ReadDir(tasksRoot); err == nil {
		for _, e := range entries {
			if e.IsDir() && strings.HasPrefix(e.Name(), ".rehydrate-") {
				_ = os.RemoveAll(filepath.Join(tasksRoot, e.Name()))
			}
		}
	}

	// 2. Tasks the DB says are compacted: finish the removal, or revert if the backing
	//    tarball never became valid.
	ids, err := s.m.pg.ScratchCompactedTaskIDs()
	if err != nil {
		log.Printf("[scratch] reconcile: list compacted: %v", err)
	}
	for _, id := range ids {
		idStr := strconv.FormatInt(id, 10)
		tarball := s.scratchTarballPath(idStr)
		tarballOK := fileExists(tarball) && verifyScratchTarball(tarball) == nil
		liveBytes, anyLive := s.anyLiveScratch(idStr)
		switch {
		case tarballOK && anyLive:
			// Compaction committed the marker + tarball but the live-dir removal did not
			// finish. Finish it.
			for _, dir := range s.scratchSources(idStr) {
				_ = os.RemoveAll(dir)
			}
			log.Printf("[scratch] reconcile: finished compaction of task %s (reclaimed ~%d bytes)", idStr, liveBytes)
		case tarballOK && !anyLive:
			// Consistent compacted state; nothing to do.
		case !tarballOK && anyLive:
			// The tarball never became valid; the live workspace is intact. Revert to live.
			if err := s.m.pg.ClearTaskScratchCompacted(id); err != nil {
				log.Printf("[scratch] reconcile: clear marker for task %s: %v", idStr, err)
			}
			if fileExists(tarball) {
				_ = os.Remove(tarball)
			}
			log.Printf("[scratch] reconcile: reverted incomplete compaction of task %s to live", idStr)
		default:
			// No valid tarball AND no live dir: the scratch is gone. Clear the marker so the
			// task is usable; a revive will rebuild an empty workspace. Loud, since this is
			// the only lossy branch and should be unreachable by construction.
			log.Printf("[scratch] reconcile: task %s has neither a valid tarball nor a live workspace; clearing marker (scratch unrecoverable)", idStr)
			if err := s.m.pg.ClearTaskScratchCompacted(id); err != nil {
				log.Printf("[scratch] reconcile: clear marker for task %s: %v", idStr, err)
			}
		}
	}

	// 3. Stray tarballs whose task is NOT marked compacted: either an interrupted
	//    compaction before the marker was set (live dir still present → discard the
	//    tarball), or an interrupted rehydration after the marker was cleared (no live dir
	//    → finish the restore from the tarball).
	if entries, err := os.ReadDir(cold); err == nil {
		for _, e := range entries {
			id, ok := scratchTarballTaskID(e.Name())
			if !ok {
				continue
			}
			compacted, err := s.m.pg.TaskScratchCompacted(id)
			if err != nil {
				log.Printf("[scratch] reconcile: marker read for task %d: %v", id, err)
				continue
			}
			if compacted {
				continue // handled in step 2
			}
			idStr := strconv.FormatInt(id, 10)
			tarball := filepath.Join(cold, e.Name())
			if _, anyLive := s.anyLiveScratch(idStr); anyLive {
				_ = os.Remove(tarball) // live is authoritative; stray tarball
				continue
			}
			// No live dir and the task wants to be live: finish the restore.
			if verifyScratchTarball(tarball) != nil {
				log.Printf("[scratch] reconcile: task %s has a corrupt stray tarball and no live workspace; removing (scratch unrecoverable)", idStr)
				_ = os.Remove(tarball)
				continue
			}
			staging, err := os.MkdirTemp(tasksRoot, ".rehydrate-"+idStr+"-")
			if err != nil {
				log.Printf("[scratch] reconcile: staging for task %s: %v", idStr, err)
				continue
			}
			if err := extractScratchTarball(tarball, staging); err != nil {
				log.Printf("[scratch] reconcile: extract for task %s: %v", idStr, err)
				_ = os.RemoveAll(staging)
				continue
			}
			if err := placeExtractedScratch(staging, s.scratchSources(idStr)); err != nil {
				log.Printf("[scratch] reconcile: place for task %s: %v", idStr, err)
				_ = os.RemoveAll(staging)
				continue
			}
			_ = os.RemoveAll(staging)
			_ = os.Remove(tarball)
			log.Printf("[scratch] reconcile: finished interrupted rehydration of task %s", idStr)
		}
	}
}

// anyLiveScratch reports the total size of, and whether any of, a task's live workspace
// dirs exist.
func (s *Server) anyLiveScratch(idStr string) (int64, bool) {
	var total int64
	any := false
	for _, dir := range s.scratchSources(idStr) {
		if sz, ok, err := dirSizeIfExists(dir); err == nil && ok {
			total += sz
			any = true
		}
	}
	return total, any
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// scratchTarballTaskID parses "task-<id>.tar.zst" → id.
func scratchTarballTaskID(name string) (int64, bool) {
	if !strings.HasPrefix(name, "task-") || !strings.HasSuffix(name, ".tar.zst") {
		return 0, false
	}
	mid := strings.TrimSuffix(strings.TrimPrefix(name, "task-"), ".tar.zst")
	id, err := strconv.ParseInt(mid, 10, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != mid {
		return 0, false
	}
	return id, true
}
