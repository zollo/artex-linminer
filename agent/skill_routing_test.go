package agent

import (
	"strings"
	"testing"
)

func TestSkillRoutingBlock_RoutesVisibleSkills(t *testing.T) {
	block := SkillRoutingBlock([]string{"api-recon", "exploit-sqli", "exploit-xss"})
	for _, want := range []string{"sqli → exploit-sqli", "xss → exploit-xss"} {
		if !strings.Contains(block, want) {
			t.Fatalf("routing misses %q:\n%s", want, block)
		}
	}
	// The hint must tell the agent to prove, not stop at the lead.
	if !strings.Contains(block, "lead is not a finding") {
		t.Fatalf("routing misses the prove-it rule:\n%s", block)
	}
	// Deterministic order (sorted): sqli before xss.
	if strings.Index(block, "exploit-sqli") > strings.Index(block, "exploit-xss") {
		t.Fatalf("routing pairs not sorted:\n%s", block)
	}
}

func TestSkillRoutingBlock_FiltersInvisible(t *testing.T) {
	// A routed skill the agent cannot see must not be routed to.
	block := SkillRoutingBlock([]string{"exploit-sqli"})
	if !strings.Contains(block, "exploit-sqli") {
		t.Fatalf("visible skill must be routed:\n%s", block)
	}
	if strings.Contains(block, "exploit-xss") {
		t.Fatalf("invisible skill must not be routed:\n%s", block)
	}
}

func TestSkillRoutingBlock_EmptyWhenNoRoutedSkillVisible(t *testing.T) {
	if got := SkillRoutingBlock([]string{"api-recon", "nuclei-scan"}); got != "" {
		t.Fatalf("no routed skill visible must render nothing, got %q", got)
	}
	if got := SkillRoutingBlock(nil); got != "" {
		t.Fatalf("no skills must render nothing, got %q", got)
	}
}

// Every routed skill name must be a plausible skill directory token (lowercase,
// hyphenated), so a typo here cannot silently point the agent at a skill that can
// never exist. (Visibility filtering already drops names no agent can see.)
func TestSkillRouting_TokensWellFormed(t *testing.T) {
	for _, r := range skillRouting {
		if r.class == "" || r.skill == "" {
			t.Fatalf("empty routing entry: %+v", r)
		}
		if strings.ToLower(r.skill) != r.skill || strings.Contains(r.skill, " ") {
			t.Fatalf("skill token not a clean directory name: %q", r.skill)
		}
	}
}
