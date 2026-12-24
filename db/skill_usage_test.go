package db

import (
	"testing"
)

// TestSkillUsageLedger writes a few rows and checks the three aggregates the
// skills page relies on: per-skill totals (resolved calls only), the miss list,
// and the recent-call list. Rows are namespaced by a unique skill name so the
// shared dev DB stays usable and the test cleans up after itself.
func TestSkillUsageLedger(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	const (
		skillA  = "zz-test-skill-a"
		missing = "zz-test-skill-missing"
	)
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM skill_usage WHERE skill IN ($1,$2)`, skillA, missing)
	}
	cleanup()
	defer cleanup()

	rows := []*SkillUsage{
		{Skill: skillA, AgentKey: "worker", TaskID: 991, ExplorationID: 5, IntentID: 7, ArgsLen: 12, Found: true},
		{Skill: skillA, AgentKey: "worker", TaskID: 991, ExplorationID: 5, ArgsLen: 0, Found: true},
		{Skill: skillA, AgentKey: "planner", TaskID: 992, ExplorationID: 6, Found: true},
		{Skill: skillA, AgentKey: "chatbot", SessionID: "conv-1", Found: true},
		{Skill: missing, AgentKey: "worker", TaskID: 991, Found: false},
		{Skill: missing, AgentKey: "worker", TaskID: 991, Found: false},
	}
	for _, r := range rows {
		if err := d.InsertSkillUsage(r); err != nil {
			t.Fatalf("insert %s: %v", r.Skill, err)
		}
	}

	stats, err := d.SkillStats()
	if err != nil {
		t.Fatal(err)
	}
	var got *SkillStat
	for i := range stats {
		if stats[i].Skill == skillA {
			got = &stats[i]
		}
		if stats[i].Skill == missing {
			t.Fatalf("misses must not appear in SkillStats: %+v", stats[i])
		}
	}
	if got == nil {
		t.Fatalf("skill %s absent from SkillStats", skillA)
	}
	if got.Calls != 4 {
		t.Errorf("calls: want 4, got %d", got.Calls)
	}
	// 991 + 992; the chat row has a NULL task_id and COUNT(DISTINCT) skips NULLs.
	if got.Tasks != 2 {
		t.Errorf("tasks: want 2, got %d", got.Tasks)
	}
	if len(got.Agents) != 3 {
		t.Errorf("agents: want 3 distinct, got %v", got.Agents)
	}
	if got.LastUsed == nil {
		t.Error("last_used must be set")
	}

	miss, err := d.MissingSkillStats(10)
	if err != nil {
		t.Fatal(err)
	}
	var missCalls int
	for _, m := range miss {
		if m.Skill == missing {
			missCalls = m.Calls
		}
	}
	if missCalls != 2 {
		t.Errorf("missing calls: want 2, got %d", missCalls)
	}

	calls, err := d.RecentSkillCalls(skillA, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 4 {
		t.Fatalf("recent calls: want 4, got %d", len(calls))
	}
	// newest first
	for i := 1; i < len(calls); i++ {
		if calls[i].TS.After(calls[i-1].TS) {
			t.Errorf("recent calls not newest-first at %d", i)
		}
	}

	byTask, err := d.SkillCallsByTask(991)
	if err != nil {
		t.Fatal(err)
	}
	var taskCalls int
	for _, s := range byTask {
		if s.Skill == skillA {
			taskCalls = s.Calls
		}
		if s.Skill == missing {
			t.Errorf("misses must not appear in SkillCallsByTask: %+v", s)
		}
	}
	if taskCalls != 2 {
		t.Errorf("task 991 calls: want 2, got %d", taskCalls)
	}
}

// TestSkillsForFindingNode checks per-finding attribution: a finding's skills
// are exactly the resolved skills its producing intent (intent --yields-->
// finding) loaded — not another intent's, not misses.
func TestSkillsForFindingNode(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "per-finding skill attribution")
	if err != nil {
		t.Fatalf("create exploration: %v", err)
	}
	es := d.Exploration(expID)
	intent, err := es.AddNode("intent", map[string]any{"summary": "exploit the login"}, 0, "done", "worker", nil)
	if err != nil {
		t.Fatalf("add intent: %v", err)
	}
	otherIntent, err := es.AddNode("intent", map[string]any{"summary": "elsewhere"}, 0, "done", "worker", nil)
	if err != nil {
		t.Fatalf("add other intent: %v", err)
	}
	finding, err := es.AddNode("finding", map[string]any{"vulnclass": "sqli"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatalf("add finding: %v", err)
	}
	if err := es.Link(intent, RelYields, finding); err != nil {
		t.Fatalf("link intent->finding: %v", err)
	}

	const (
		skillHit   = "zz-test-pf-sqli"
		skillOther = "zz-test-pf-xss"
		skillMiss  = "zz-test-pf-missing"
	)
	delSkills := func() {
		_, _ = d.Exec(`DELETE FROM skill_usage WHERE skill IN ($1,$2,$3)`, skillHit, skillOther, skillMiss)
	}
	delSkills() // clear any rows a prior crashed run left; the exploration id is fresh so needs no pre-clean
	t.Cleanup(func() {
		delSkills()
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) // cascades to nodes/edges
	})

	rows := []*SkillUsage{
		{Skill: skillHit, AgentKey: "worker", TaskID: 1, ExplorationID: expID, IntentID: intent, Found: true},
		{Skill: skillHit, AgentKey: "worker", TaskID: 1, ExplorationID: expID, IntentID: intent, Found: true},        // two calls
		{Skill: skillOther, AgentKey: "worker", TaskID: 1, ExplorationID: expID, IntentID: otherIntent, Found: true}, // different intent -> excluded
		{Skill: skillMiss, AgentKey: "worker", TaskID: 1, ExplorationID: expID, IntentID: intent, Found: false},      // miss -> excluded
	}
	for _, r := range rows {
		if err := d.InsertSkillUsage(r); err != nil {
			t.Fatalf("insert %s: %v", r.Skill, err)
		}
	}

	got, err := d.SkillsForFindingNode(finding)
	if err != nil {
		t.Fatalf("SkillsForFindingNode: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("want exactly the producing intent's one resolved skill, got %+v", got)
	}
	if got[0].Skill != skillHit || got[0].Calls != 2 {
		t.Errorf("want %s with 2 calls, got %+v", skillHit, got[0])
	}

	// A finding with no producing intent (no yields edge) attributes nothing.
	orphan, err := es.AddNode("finding", map[string]any{"vulnclass": "xss"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatalf("add orphan finding: %v", err)
	}
	empty, err := d.SkillsForFindingNode(orphan)
	if err != nil {
		t.Fatalf("SkillsForFindingNode(orphan): %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("finding with no yields edge must attribute no skills, got %+v", empty)
	}
}
