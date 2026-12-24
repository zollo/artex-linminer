package server

import (
	"testing"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

func toolKeySet(tools []actool.CoreTool) map[string]bool {
	m := make(map[string]bool, len(tools))
	for _, t := range tools {
		m[t.Name()] = true
	}
	return m
}

// Invariant 3 (authorize a persistent change) at the provenance boundary: the
// platform-management tools — create/edit a skill, a custom tool, or an MCP server — make
// persistent, cross-task changes. They are bound to the operator-facing Auto agent only
// (platformToolKeys). The worker and planner are the agents that read target-derived
// content, so a persistent change must never be reachable from them, or injected target
// content could author one. This asserts no platform-management key appears in either
// target-reading agent's tool set.
func TestPersistentChangeToolsNotBoundToTargetReadingAgents(t *testing.T) {
	ts := agent.NewToolSet(nil, "")
	worker := toolKeySet(ts.WorkerTools())
	planner := toolKeySet(ts.PlannerTools())

	for _, key := range platformToolKeys {
		if worker[key] {
			t.Errorf("persistent-change tool %q must not be bound to the worker (invariant 3)", key)
		}
		if planner[key] {
			t.Errorf("persistent-change tool %q must not be bound to the planner (invariant 3)", key)
		}
	}

	// Control: the platform tools really are defined (guards against the list going empty
	// and the assertion passing vacuously).
	if len(platformToolKeys) == 0 {
		t.Fatal("control: platformToolKeys should enumerate the persistent-change tools")
	}
}
