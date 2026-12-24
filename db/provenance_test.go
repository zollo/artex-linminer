package db

import "testing"

// The whole firewall policy in one assertion: only operator-origin data may trigger any of
// the five escalation capabilities; target-derived and agent-derived data are refused every
// one of them. If this table ever lets a non-operator origin escalate, the firewall is open.
func TestProvenanceMayPolicy(t *testing.T) {
	for _, cap := range EscalationCapabilities {
		if !ProvenanceOperator.May(cap) {
			t.Errorf("operator must be allowed capability %d", cap)
		}
		if ProvenanceTargetDerived.May(cap) {
			t.Errorf("target-derived data must NOT be allowed capability %d (invariant breach)", cap)
		}
		if ProvenanceAgentDerived.May(cap) {
			t.Errorf("agent-derived data must NOT be allowed capability %d (invariant breach)", cap)
		}
	}
	if len(EscalationCapabilities) != 5 {
		t.Fatalf("expected 5 escalation invariants, got %d", len(EscalationCapabilities))
	}
}

func TestClassifyHintOrigin(t *testing.T) {
	cases := map[string]Provenance{
		"human":   ProvenanceOperator,
		"Human":   ProvenanceOperator, // case-insensitive, as stored
		" human ": ProvenanceOperator, // trimmed
		"agent":   ProvenanceAgentDerived,
		"worker":  ProvenanceAgentDerived,
		"":        ProvenanceAgentDerived, // unknown origin is never operator authority
	}
	for origin, want := range cases {
		if got := ClassifyHintOrigin(origin); got != want {
			t.Errorf("ClassifyHintOrigin(%q) = %q, want %q", origin, got, want)
		}
	}
}

func TestClassifyCredentialSource(t *testing.T) {
	cases := map[string]Provenance{
		"agent":    ProvenanceAgentDerived,
		"AGENT":    ProvenanceAgentDerived,
		"operator": ProvenanceOperator,
		"user":     ProvenanceOperator, // operator-declared test credential
		"":         ProvenanceOperator,
	}
	for source, want := range cases {
		if got := ClassifyCredentialSource(source); got != want {
			t.Errorf("ClassifyCredentialSource(%q) = %q, want %q", source, got, want)
		}
	}
}

func TestClassifyScopeSource(t *testing.T) {
	cases := map[string]Provenance{
		"manual":  ProvenanceOperator,      // AddOperatorScope / operator approval
		"Manual":  ProvenanceOperator,      // case-insensitive, as stored
		" manual": ProvenanceOperator,      // trimmed
		"agent":   ProvenanceAgentDerived,  // add_task_scope / network_access tool
		"auto":    ProvenanceTargetDerived, // asset-derived scope
		"":        ProvenanceTargetDerived, // fails CLOSED — empty defaults to the auto path
		"api":     ProvenanceTargetDerived, // unrecognised source is never operator authority
	}
	for source, want := range cases {
		if got := ClassifyScopeSource(source); got != want {
			t.Errorf("ClassifyScopeSource(%q) = %q, want %q", source, got, want)
		}
	}
}

// ScopeApprovalAllowed is the enforced boundary for invariants 1 (scope) and 2 (egress):
// approved_by_operator is the only scope input the egress policy reads, so this decision is
// where a non-operator row is refused the authority to widen the enforced envelope. It is
// consulted only for a row that already carries approved=true; the matrix pins every
// (provenance × operatorPromoted) combination.
func TestScopeApprovalAllowed(t *testing.T) {
	cases := []struct {
		name             string
		source           string
		operatorPromoted bool
		want             bool
	}{
		// Operator rows keep approval whether or not the switch promoted them.
		{"operator, not promoted", "manual", false, true},
		{"operator, promoted", "manual", true, true},

		// A non-operator row keeps approval ONLY via a genuine switch promotion.
		{"agent promoted by switch", "agent", true, true},
		{"auto promoted by switch", "auto", true, true},

		// The regression this guard exists to catch: a non-operator row that reaches the
		// chokepoint already flagged approved, with no switch promotion, is refused.
		{"agent pre-flagged, not promoted → refused", "agent", false, false},
		{"auto pre-flagged, not promoted → refused", "auto", false, false},
		{"empty source pre-flagged, not promoted → refused", "", false, false},
		{"unknown source pre-flagged, not promoted → refused", "api", false, false},
	}
	for _, c := range cases {
		if got := ScopeApprovalAllowed(c.source, c.operatorPromoted); got != c.want {
			t.Errorf("%s: ScopeApprovalAllowed(src=%q, promoted=%v) = %v, want %v",
				c.name, c.source, c.operatorPromoted, got, c.want)
		}
	}
}
