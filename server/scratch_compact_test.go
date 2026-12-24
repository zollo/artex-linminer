package server

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// --- helpers ---------------------------------------------------------------

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir for %s: %v", rel, err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
}

func readTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			out[filepath.ToSlash(rel)] = string(b)
		}
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("read tree %s: %v", root, err)
	}
	return out
}

func assertTree(t *testing.T, label string, got, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s: %d files, want %d (got=%v)", label, len(got), len(want), keysOf(got))
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: file %q content mismatch (got %d bytes, want %d)", label, k, len(got[k]), len(w))
		}
	}
}

func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// createTerminalTask makes a real task and forces it terminal with an old completed_at.
func createTerminalTask(t *testing.T, m *Manager, idleDays int) int64 {
	t.Helper()
	task, err := m.pg.CreateTask("scratch server test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	if _, err := m.pg.Exec(
		`UPDATE tasks SET status='done', completed_at = now() - make_interval(days => $2) WHERE id=$1`,
		task.ID, idleDays); err != nil {
		t.Fatalf("force terminal: %v", err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(task.ID) })
	return task.ID
}

// scratchTestServer builds a bare Server backed by a real Manager on a temp data dir, with
// an in-memory workspace+spill populated for one terminal task. Returns the server, the
// task id, and the content maps it wrote (workspace, spill).
func scratchTestServer(t *testing.T) (*Server, int64, map[string]string, map[string]string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := &Server{m: m}

	id := createTerminalTask(t, m, 30)
	idStr := strconv.FormatInt(id, 10)
	ws := filepath.Join(m.dir, "tasks", idStr)
	sp := agent.TaskSpillDir(m.dir, idStr)

	wsFiles := map[string]string{
		"plan.txt":        "the agent plan\nline two\n",
		"out/result.json": `{"host":"ex☃mple","ok":true}`,
		"out/raw.bin":     string([]byte{0, 1, 2, 3, 255, 254, 10, 0}),
		"deep/a/b/c.log":  "deeply nested",
	}
	spFiles := map[string]string{
		"spill-0001.chunk": "a large spilled payload chunk",
	}
	writeTree(t, ws, wsFiles)
	writeTree(t, sp, spFiles)
	// An empty directory must survive the round trip too.
	if err := os.MkdirAll(filepath.Join(ws, "emptydir"), 0o755); err != nil {
		t.Fatal(err)
	}
	return s, id, wsFiles, spFiles
}

// --- pure tarball round trip (no PG) --------------------------------------

func TestScratchTarballRoundTrip(t *testing.T) {
	src := t.TempDir()
	ws := filepath.Join(src, "ws")
	sp := filepath.Join(src, "sp")
	wsFiles := map[string]string{
		"a.txt":      "hello world",
		"n/b.bin":    string([]byte{0, 255, 128, 7}),
		"n/m/c.json": `{"k":"ünïçødé ☃"}`,
		"big.txt":    string(make([]byte, 200_000)), // zero bytes, compresses hard
	}
	spFiles := map[string]string{"s.log": "spill log line"}
	writeTree(t, ws, wsFiles)
	writeTree(t, sp, spFiles)
	if err := os.MkdirAll(filepath.Join(ws, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}

	tarball := filepath.Join(src, "cold.tar.zst")
	if err := writeScratchTarball(tarball, map[string]string{"workspace": ws, "spill": sp}); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := verifyScratchTarball(tarball); err != nil {
		t.Fatalf("verify: %v", err)
	}
	staging := filepath.Join(src, "staging")
	if err := os.MkdirAll(staging, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := extractScratchTarball(tarball, staging); err != nil {
		t.Fatalf("extract: %v", err)
	}
	assertTree(t, "workspace", readTree(t, filepath.Join(staging, "workspace")), wsFiles)
	assertTree(t, "spill", readTree(t, filepath.Join(staging, "spill")), spFiles)
	if !exists(filepath.Join(staging, "workspace", "empty")) {
		t.Errorf("empty directory was not preserved")
	}
}

// --- full compact -> rehydrate round trip (PG) ----------------------------

func TestCompactRehydrateRoundTrip(t *testing.T) {
	s, id, wsFiles, spFiles := scratchTestServer(t)
	idStr := strconv.FormatInt(id, 10)
	ws := filepath.Join(s.m.dir, "tasks", idStr)
	sp := agent.TaskSpillDir(s.m.dir, idStr)
	tarball := s.scratchTarballPath(idStr)

	n, err := s.compactTaskScratch(id)
	if err != nil {
		t.Fatalf("compact: %v", err)
	}
	if n <= 0 {
		t.Errorf("compact should report reclaimed bytes, got %d", n)
	}
	if exists(ws) || exists(sp) {
		t.Errorf("live workspace/spill should be gone after compaction")
	}
	if !exists(tarball) {
		t.Errorf("cold tarball should exist after compaction")
	}
	if c, _ := s.m.pg.TaskScratchCompacted(id); !c {
		t.Errorf("marker should be set after compaction")
	}

	if err := s.rehydrateTaskScratch(id); err != nil {
		t.Fatalf("rehydrate: %v", err)
	}
	if exists(tarball) {
		t.Errorf("cold tarball should be removed after rehydration")
	}
	if c, _ := s.m.pg.TaskScratchCompacted(id); c {
		t.Errorf("marker should be cleared after rehydration")
	}
	assertTree(t, "workspace after rehydrate", readTree(t, ws), wsFiles)
	assertTree(t, "spill after rehydrate", readTree(t, sp), spFiles)
	if !exists(filepath.Join(ws, "emptydir")) {
		t.Errorf("empty directory lost across compact/rehydrate")
	}
}

func TestCompactNoOps(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := &Server{m: m}
	id := createTerminalTask(t, m, 30)

	// No workspace on disk -> nothing to do, no marker.
	if n, err := s.compactTaskScratch(id); err != nil || n != 0 {
		t.Fatalf("compact with no workspace: n=%d err=%v", n, err)
	}
	if c, _ := s.m.pg.TaskScratchCompacted(id); c {
		t.Errorf("no marker should be set when there was nothing to compact")
	}
	// Rehydrate of a non-compacted task is a no-op.
	if err := s.rehydrateTaskScratch(id); err != nil {
		t.Fatalf("rehydrate no-op: %v", err)
	}
}

// --- reconcile branches (PG) ----------------------------------------------

func TestReconcileFinishesInterruptedCompaction(t *testing.T) {
	s, id, _, _ := scratchTestServer(t)
	idStr := strconv.FormatInt(id, 10)
	ws := filepath.Join(s.m.dir, "tasks", idStr)

	if _, err := s.compactTaskScratch(id); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash where the marker + tarball committed but the live dir removal did
	// not finish: recreate the workspace dir.
	writeTree(t, ws, map[string]string{"leftover.txt": "still here"})

	s.reconcileTaskScratch()

	if exists(ws) {
		t.Errorf("reconcile should finish compaction by removing the leftover live dir")
	}
	if c, _ := s.m.pg.TaskScratchCompacted(id); !c {
		t.Errorf("marker should remain set (still compacted)")
	}
	if !exists(s.scratchTarballPath(idStr)) {
		t.Errorf("tarball should remain")
	}
}

func TestReconcileRevertsIncompleteCompaction(t *testing.T) {
	s, id, wsFiles, _ := scratchTestServer(t)
	idStr := strconv.FormatInt(id, 10)
	ws := filepath.Join(s.m.dir, "tasks", idStr)

	// Marker set but NO tarball (a compaction that crashed before the tarball committed);
	// the live workspace is intact.
	if err := s.m.pg.MarkTaskScratchCompacted(id); err != nil {
		t.Fatal(err)
	}

	s.reconcileTaskScratch()

	if c, _ := s.m.pg.TaskScratchCompacted(id); c {
		t.Errorf("reconcile should clear the marker when there is no backing tarball")
	}
	assertTree(t, "workspace preserved", readTree(t, ws), wsFiles)
}

func TestReconcileFinishesInterruptedRehydrate(t *testing.T) {
	s, id, wsFiles, spFiles := scratchTestServer(t)
	idStr := strconv.FormatInt(id, 10)
	ws := filepath.Join(s.m.dir, "tasks", idStr)
	sp := agent.TaskSpillDir(s.m.dir, idStr)

	if _, err := s.compactTaskScratch(id); err != nil {
		t.Fatal(err)
	}
	// Simulate a rehydrate that cleared the marker but crashed before placing the dir: the
	// marker is null and the tarball is still present, with no live dir.
	if err := s.m.pg.ClearTaskScratchCompacted(id); err != nil {
		t.Fatal(err)
	}

	s.reconcileTaskScratch()

	if exists(s.scratchTarballPath(idStr)) {
		t.Errorf("reconcile should remove the tarball after finishing the restore")
	}
	assertTree(t, "workspace restored", readTree(t, ws), wsFiles)
	assertTree(t, "spill restored", readTree(t, sp), spFiles)
}

func TestReconcileDiscardsStrayTarball(t *testing.T) {
	s, id, wsFiles, _ := scratchTestServer(t)
	idStr := strconv.FormatInt(id, 10)
	ws := filepath.Join(s.m.dir, "tasks", idStr)

	// Build a tarball but leave the marker null and the live workspace in place (a
	// compaction that crashed before the marker, or a rehydrate that finished the move but
	// not the tarball delete). The live dir is authoritative; the tarball must be dropped.
	if err := os.MkdirAll(s.scratchColdDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeScratchTarball(s.scratchTarballPath(idStr), s.scratchSources(idStr)); err != nil {
		t.Fatal(err)
	}

	s.reconcileTaskScratch()

	if exists(s.scratchTarballPath(idStr)) {
		t.Errorf("reconcile should discard a stray tarball when the live workspace is present")
	}
	if c, _ := s.m.pg.TaskScratchCompacted(id); c {
		t.Errorf("marker should stay clear")
	}
	assertTree(t, "workspace preserved", readTree(t, ws), wsFiles)
}
