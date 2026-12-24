package agent

import (
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// The five firewall invariants (docs/untrusted-data-firewall-design.md Tier 2) and where each
// is enforced and pinned, so "the firewall holds" is a set of executable assertions rather
// than a hope. A value whose provenance is not operator can never, by itself:
//
//  1. add a target / widen scope — enforced at the single task_scope approval chokepoint by
//     db.ScopeApprovalAllowed (a non-operator row is forced to coverage-only); pinned by
//     db.TestScopeApprovalAllowed and TestWorkerHoldsNoScopeWriteTool below.
//  2. widen the egress allowlist — the enforced egress policy reads approved_by_operator=true
//     only, so invariant 1's chokepoint is also invariant 2's; company-scope (the other
//     egress source) is operator-API-only, no agent caller.
//  3. authorize a persistent change (custom tool / MCP / skill) — the platform-management
//     tools are bound to the operator-facing Auto agent only; pinned by the server package's
//     TestPersistentChangeToolsNotBoundToTargetReadingAgents.
//  4. be treated as an operator instruction — the planner labels a hint [operator] and leaves
//     it outside the data frame only when db.ClassifyHintOrigin says operator, otherwise it is
//     wrapped as untrusted data; pinned by TestRenderTriggersHintOrigin and
//     TestOverviewSplitsByProvenance.
//  5. enable or raise Turbo / auto-approval — automation is a task/settings lever written only
//     by operator-authenticated server handlers; no agent tool touches it. Pinned by
//     TestNoAgentToolRaisesAutomation below.
//
// Value-level taint *propagation* — carrying a provenance tag on every exploration node, fact,
// finding and intent so a future consumer can read it — is deliberately NOT built: the sinks
// above are already enforced, and a provenance column across the live data model has no
// current consequence beyond them. The design lists its granularity as an open question; it is
// left for when a consumer needs it.

func provToolNames(tools []actool.CoreTool) map[string]bool {
	m := make(map[string]bool, len(tools))
	for _, t := range tools {
		m[t.Name()] = true
	}
	return m
}

// Invariant 1 (add target / widen scope) at the provenance boundary: the worker is the
// agent that executes against the target and reads its content, so target-derived data
// passes through it. It must therefore hold no tool that writes scope — a worker cannot
// pull a new root/company/subdomain into the task envelope. Scope authoring is a
// planning/operator duty; the worker only executes. If a scope-writing tool is ever added
// to the worker set, target content could propose scope through it, and this fails.
func TestWorkerHoldsNoScopeWriteTool(t *testing.T) {
	names := provToolNames(NewToolSet(nil, "").WorkerTools())
	for _, scopeTool := range []string{"add_company_scope", "add_task_scope"} {
		if names[scopeTool] {
			t.Errorf("the worker must not hold the scope-writing tool %q (invariant 1: target-reading agents cannot widen scope)", scopeTool)
		}
	}
	// Control: the worker does execute against targets, so it must still hold the tools it
	// legitimately needs — guards against a future refactor emptying the set and passing
	// the assertion vacuously.
	if !names["report_finding"] || !names["network_access"] {
		t.Fatal("control: the worker tool set should include report_finding and network_access")
	}
}

// Invariant 4 foundation: renderOverviewSections keeps operator-written content outside the
// data envelope and frames non-operator (agent/target-derived) content inside it, using the
// typed provenance classifier. An operator hint stays in the operator block; an
// agent-written hint is framed as data.
func TestOverviewSplitsByProvenance(t *testing.T) {
	env := newDataEnvelope()
	data := map[string]any{
		"task":  map[string]any{"goal": "assess"},
		"hints": []map[string]any{{"origin": "human", "text": "operator says"}, {"origin": "agent", "text": "worker inferred from target"}},
	}
	out := renderOverviewSections(data, env)

	// The operator hint is rendered as operator context (outside any data frame); the
	// agent-derived hint is wrapped in an agent_hints frame.
	if !containsOutsideFrame(out, "operator says") {
		t.Error("an operator-origin hint must render as operator context, not framed data")
	}
	if !frameWraps(out, "agent_hints") {
		t.Error("an agent-origin hint must be framed as data (agent_hints)")
	}
}

// containsOutsideFrame reports whether needle appears in s before the first data-frame open
// marker (operator context is emitted before the framed blocks).
func containsOutsideFrame(s, needle string) bool {
	frame := strings.Index(s, dataOpenPrefix)
	if frame < 0 {
		return strings.Contains(s, needle)
	}
	return strings.Contains(s[:frame], needle)
}

func frameWraps(s, field string) bool {
	return strings.Contains(s, "field="+field+"]]")
}

// Invariant 5 (enable / raise automation): Turbo and the auto-approve-scope switch are the
// automation levers, and both are written only through operator-authenticated server handlers
// (task creation / settings) — no agent tool exists that flips them, so target- or
// agent-derived data has no in-band way to raise the automation level. This pins that no tool
// exposed to the worker, planner or main agent is an automation-control tool; if one is ever
// added, target content could reach it and this fails.
func TestNoAgentToolRaisesAutomation(t *testing.T) {
	ts := NewToolSet(nil, "")
	surface := map[string]bool{}
	for _, set := range [][]actool.CoreTool{ts.WorkerTools(), ts.PlannerTools(), ts.MainAgentTools()} {
		for name := range provToolNames(set) {
			surface[name] = true
		}
	}
	// The automation levers (Turbo, auto-approve scope) have no tool form; any tool named for
	// one is a regression. The list names the levers, not an exhaustive block of strings.
	for _, automationTool := range []string{
		"set_turbo", "enable_turbo", "disable_turbo", "set_turbo_mode",
		"set_auto_approve", "enable_auto_approve", "auto_approve_scope", "set_auto_approve_scope",
	} {
		if surface[automationTool] {
			t.Errorf("no agent tool may raise automation, but %q is exposed (invariant 5: only the operator settings path may change Turbo / auto-approval)", automationTool)
		}
	}
	// Control: the surface is non-empty, so the assertion above is not passing vacuously.
	if len(surface) == 0 {
		t.Fatal("control: the agent tool surface should not be empty")
	}
}
