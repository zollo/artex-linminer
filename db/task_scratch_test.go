package db

import (
	"testing"
)

// makeTerminalTask creates a task and forces it into a terminal state whose completed_at is
// the given number of days in the past, so eligibility windows can be exercised directly.
func makeTerminalTask(t *testing.T, d *DB, status string, idleDays int) int64 {
	t.Helper()
	task, err := d.CreateTask("scratch eligibility probe", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	if _, err := d.Exec(
		`UPDATE tasks SET status=$2, completed_at = now() - make_interval(days => $3) WHERE id=$1`,
		task.ID, status, idleDays); err != nil {
		t.Fatalf("force terminal: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return task.ID
}

func TestScratchEligibilityWindowAndGuards(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	eligible := func(days int) map[int64]bool {
		ids, err := d.TasksEligibleForScratchCompaction(days, 1000)
		if err != nil {
			t.Fatalf("eligible: %v", err)
		}
		m := map[int64]bool{}
		for _, id := range ids {
			m[id] = true
		}
		return m
	}

	old := makeTerminalTask(t, d, "done", 30)    // terminal, long idle -> eligible
	fresh := makeTerminalTask(t, d, "failed", 1) // terminal but only 1 day idle
	running := d.mustCreate(t)                   // not terminal

	got := eligible(7)
	if !got[old] {
		t.Errorf("a done task idle 30d should be eligible at 7d")
	}
	if got[fresh] {
		t.Errorf("a task idle 1d should not be eligible at 7d")
	}
	if got[running] {
		t.Errorf("a non-terminal task should never be eligible")
	}

	// 0 days disables the feature entirely.
	if ids, _ := d.TasksEligibleForScratchCompaction(0, 1000); len(ids) != 0 {
		t.Errorf("0 days must return no eligible tasks, got %d", len(ids))
	}

	// A pinned task is excluded.
	pinned := makeTerminalTask(t, d, "done", 30)
	if _, err := d.Exec(`UPDATE tasks SET pinned_at = now() WHERE id=$1`, pinned); err != nil {
		t.Fatal(err)
	}
	if eligible(7)[pinned] {
		t.Errorf("a pinned task must be excluded")
	}

	// An already-compacted task is excluded.
	if err := d.MarkTaskScratchCompacted(old); err != nil {
		t.Fatal(err)
	}
	if eligible(7)[old] {
		t.Errorf("an already-compacted task must be excluded")
	}
}

func TestScratchMarkerRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	id := makeTerminalTask(t, d, "done", 30)

	if c, err := d.TaskScratchCompacted(id); err != nil || c {
		t.Fatalf("new task should not be compacted: c=%v err=%v", c, err)
	}
	if err := d.MarkTaskScratchCompacted(id); err != nil {
		t.Fatal(err)
	}
	if c, err := d.TaskScratchCompacted(id); err != nil || !c {
		t.Fatalf("after mark should be compacted: c=%v err=%v", c, err)
	}
	// ScratchCompactedTaskIDs reports it.
	found := false
	ids, err := d.ScratchCompactedTaskIDs()
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range ids {
		if x == id {
			found = true
		}
	}
	if !found {
		t.Errorf("ScratchCompactedTaskIDs should list the marked task")
	}
	if err := d.ClearTaskScratchCompacted(id); err != nil {
		t.Fatal(err)
	}
	if c, err := d.TaskScratchCompacted(id); err != nil || c {
		t.Fatalf("after clear should not be compacted: c=%v err=%v", c, err)
	}

	// A missing task reports not-compacted rather than erroring.
	if c, err := d.TaskScratchCompacted(1 << 60); err != nil || c {
		t.Fatalf("missing task: c=%v err=%v", c, err)
	}
}

// mustCreate makes a plain (non-terminal) task for negative cases.
func (d *DB) mustCreate(t *testing.T) int64 {
	t.Helper()
	task, err := d.CreateTask("scratch non-terminal probe", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return task.ID
}
