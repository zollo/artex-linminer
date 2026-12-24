package agent

import (
	"sort"
	"strings"
)

// skillRouting maps a vulnerability-class token to the skill that PROVES that class,
// so the agent turns a detection lead, a finding, or a discovered sink of that class
// into a bound-evidence finding instead of leaving the matching exploitation skill
// unread — the same "the listing sat unread" failure SkillIndexBlock documents, but
// aimed at the exploit step rather than discovery.
//
// Class tokens are the WAFIR RepresentableClasses vocabulary (wafir/types.go) where
// one applies, so a proven finding also lines up with signed-rule synthesis. This is
// the minimal "lead class → skill name" routing from docs/exploit-skills-design.md;
// extend it by one line as each exploitation skill lands. A routed skill that an
// agent cannot see is filtered out at render time (SkillRoutingBlock), so listing a
// not-yet-shipped or not-yet-enabled skill here is harmless — the Phase-2 rows below
// stay inert (their skills aren't on disk / visible yet) until those skills ship, so
// a Phase-2 skills PR need not touch this file.
var skillRouting = []struct {
	class string
	skill string
}{
	// Phase 1 (shipped).
	{"sqli", "exploit-sqli"},
	{"xss", "exploit-xss"},
	// Phase 2 (forward entries; inert until the skills ship + are visible).
	{"command_injection", "exploit-cmdi"},
	{"ssti", "exploit-ssti"},
	{"template_injection", "exploit-ssti"},
	{"path_traversal", "exploit-traversal-lfi"},
	{"lfi", "exploit-traversal-lfi"},
	// Phase 3 (forward entries; inert until the skills ship + are visible).
	{"ssrf", "exploit-ssrf"},
	{"deserialization", "exploit-deser"},
	{"header_injection", "exploit-header-injection"},
}

// SkillRoutingBlock renders a class→skill routing hint for the agent's VISIBLE skills
// only — `names` is the loaded skill set (reg.List()), the same list SkillIndexBlock
// gets. It is additive to SkillIndexBlock and shares its home in the session-fixed,
// cached system prompt. Returns "" when none of the routed skills are visible, so an
// agent with no exploitation skill enabled keeps its prompt byte-for-byte unchanged
// (the cache-breakpoint invariant the skill-index tests guard).
func SkillRoutingBlock(names []string) string {
	if len(names) == 0 {
		return ""
	}
	visible := make(map[string]bool, len(names))
	for _, n := range names {
		visible[n] = true
	}
	var pairs []string
	for _, r := range skillRouting {
		if visible[r.skill] {
			pairs = append(pairs, r.class+" → "+r.skill)
		}
	}
	if len(pairs) == 0 {
		return ""
	}
	sort.Strings(pairs)
	return "\n\n**Lead → exploitation routing** — when a detection lead, finding, or discovered sink matches one of these classes, open the skill that proves it (a lead is not a finding — prove it with bound evidence): " +
		strings.Join(pairs, ", ") + "."
}
