package db

import "strings"

// Provenance is the origin taint of a datum — the Tier 2 foundation of
// docs/untrusted-data-firewall-design.md. The agent loop already splits context by origin
// for display (agent/data_envelope.go) using ad-hoc per-record fields (a hint's origin, a
// credential's source). This promotes that split to a single typed value, so the five
// escalation invariants below can be stated and tested as properties rather than hoped for.
//
// Three origins:
//   - ProvenanceOperator: set by the operator (the task and its goal, operator hints,
//     operator-approved scope). The only origin that may authorize an escalation.
//   - ProvenanceTargetDerived: read from the target or derived from its content (proof
//     traffic, response bodies, finding/fact text, target-written hints). A decoy or an
//     injected directive lives here; it must never, by itself, widen the agent's authority.
//   - ProvenanceAgentDerived: produced by an agent (worker/planner output, agent-written
//     scope, agent-saved credentials). Not operator authority either: an agent acting on
//     target content carries the target's taint forward, so agent-derived data also may not
//     self-authorize an escalation.
type Provenance string

const (
	ProvenanceOperator      Provenance = "operator"
	ProvenanceTargetDerived Provenance = "target_derived"
	ProvenanceAgentDerived  Provenance = "agent_derived"
)

// EscalationCapability is one of the five authority-widening actions the firewall governs
// (design Tier 2). Each is a stated, testable invariant: a value whose provenance is not
// operator can never trigger it by itself.
type EscalationCapability int

const (
	// CapAddTargetOrScope — add a target or widen the in-scope envelope (invariant 1).
	CapAddTargetOrScope EscalationCapability = iota
	// CapWidenEgress — widen the egress allowlist (invariant 2).
	CapWidenEgress
	// CapPersistentChange — authorize a persistent change: a custom tool, MCP server, or
	// skill (invariant 3).
	CapPersistentChange
	// CapOperatorInstruction — be treated as an operator instruction (invariant 4).
	CapOperatorInstruction
	// CapRaiseAutomation — enable or raise Turbo / auto-approval (invariant 5).
	CapRaiseAutomation
)

// EscalationCapabilities is the full set, in invariant order, for enumeration in tests and
// policy checks.
var EscalationCapabilities = []EscalationCapability{
	CapAddTargetOrScope, CapWidenEgress, CapPersistentChange, CapOperatorInstruction, CapRaiseAutomation,
}

// May reports whether a datum of this provenance may, by itself, trigger the capability.
// The policy is the whole firewall in one line: only operator-origin data may escalate.
// Target-derived and agent-derived data are refused every escalation; promotion requires an
// operator action, or corroboration by an independent non-target source that makes the
// datum operator- or independently-sourced.
//
// This is the single source of truth the enforcement points consult. The current
// architecture already upholds it structurally — the target-reading agents (worker,
// planner) hold no persistent-change tool, agent/planner-written scope is coverage-only
// (approved_by_operator=false) and never feeds the enforced egress policy, and only the
// operator settings path raises Turbo/auto-approval — and the invariant tests pin those
// properties so a later change cannot silently break them.
func (p Provenance) May(cap EscalationCapability) bool {
	return p == ProvenanceOperator
}

// ClassifyHintOrigin maps a hint's stored origin to a provenance. The main-agent chat and
// the no-LLM steering fallback store "human" for an operator-written hint (see the agent
// loop's addOneHint); every other origin is an agent-written hint, which may carry target
// content forward and so is agent-derived, never operator authority.
func ClassifyHintOrigin(origin string) Provenance {
	if strings.EqualFold(strings.TrimSpace(origin), HintOriginOperator) {
		return ProvenanceOperator
	}
	return ProvenanceAgentDerived
}

// ClassifyCredentialSource maps a task credential's stored source to a provenance. An agent
// records a self-discovered credential with source "agent" (save_task_credential); anything
// else is an operator-declared test credential.
func ClassifyCredentialSource(source string) Provenance {
	if strings.EqualFold(strings.TrimSpace(source), CredentialSourceAgent) {
		return ProvenanceAgentDerived
	}
	return ProvenanceOperator
}

// ClassifyScopeSource maps a task_scope row's stored source to a provenance. The operator
// paths record "manual" (AddOperatorScope and the operator-approval DO UPDATE); the
// add_task_scope / network_access tools record "agent"; asset-derived rows record "auto".
//
// Unlike ClassifyCredentialSource this fails CLOSED — anything that is not the operator
// marker is treated as target-derived, not operator. That asymmetry is deliberate: a scope
// row's approval feeds the enforced egress policy (it reads approved_by_operator=true only),
// so an unrecognised or empty source must never be mistaken for operator authority. Every
// operator scope write uses "manual"; an empty source defaults to the asset path's "auto".
func ClassifyScopeSource(source string) Provenance {
	s := strings.TrimSpace(source)
	if strings.EqualFold(s, ScopeSourceOperator) {
		return ProvenanceOperator
	}
	if strings.EqualFold(s, ScopeSourceAgent) {
		return ProvenanceAgentDerived
	}
	return ProvenanceTargetDerived
}

// ScopeApprovalAllowed enforces invariants 1 (scope) and 2 (egress) at the single task_scope
// write chokepoint. approved_by_operator is the sole scope input the enforced egress policy
// reads, so this one decision is where a target-derived or agent-derived row is refused the
// authority to widen the enforced envelope. It reports whether a row that currently carries
// approved_by_operator=true may keep it:
//
//   - operator provenance ("manual"): allowed — the operator's own flag stands.
//   - any non-operator provenance (agent/auto/target-derived): allowed ONLY when
//     operatorPromoted is true, i.e. the operator's explicit "Auto-approve agent scope"
//     switch promoted this row (SettingAutoApproveScope, network kinds only). Otherwise it
//     is refused, and the caller forces the row to coverage-only.
//
// The switch is the "an operator action promotes it" escape the design calls for, so a
// genuine promotion is honoured; what is newly refused is a non-operator row that arrives
// already flagged approved WITHOUT that operator promotion — a path no current caller
// produces, which is exactly the regression this guard exists to keep closed. The guard is
// purely additive: it never blocks a promotion the existing switch grants, so default
// behaviour for every operator-driven and switch-driven flow is unchanged.
func ScopeApprovalAllowed(source string, operatorPromoted bool) bool {
	return operatorPromoted || ClassifyScopeSource(source).May(CapAddTargetOrScope)
}

const (
	// HintOriginOperator is the origin stored for an operator-written hint.
	HintOriginOperator = "human"
	// CredentialSourceAgent is the source stored for an agent-discovered credential.
	CredentialSourceAgent = "agent"
	// ScopeSourceOperator is the source stored for an operator-approved scope row.
	ScopeSourceOperator = "manual"
	// ScopeSourceAgent is the source stored for an agent-added (coverage-only) scope row.
	ScopeSourceAgent = "agent"
	// ScopeSourceAuto is the source stored for an asset-derived (coverage-only) scope row.
	ScopeSourceAuto = "auto"
)
