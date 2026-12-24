package db

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Root-cause clusterer, prompt half (Phase B).
//
// Phase A stored clusters and assembled the candidate digest. This file is the
// transport-independent half of the LLM pass: the system prompt that groups findings by
// shared ROOT CAUSE (not vulnclass-string overlap), the per-corpus prompt builder (the
// candidate digest plus confirmed-edge hints from the adjudicated graph), the tolerant
// reply parser, and the ref→id resolution that turns a parsed proposal into a saveable
// ClusterProposal. The provider-agnostic LLM call lives in the server layer; this half
// unit-tests with a canned reply, and the markers below are asserted by a prompt test.

// clusterPromptMarkers are load-bearing phrases the system prompt must keep: cluster by
// root cause (not surface similarity), one cluster per finding, precision over recall,
// and the confirmed-edge hint framing. Asserted by a prompt-marker test so a prompt
// upgrade can't quietly drop the discipline.
var clusterPromptMarkers = []string{
	"shared ROOT CAUSE",
	"NOT by surface similarity",
	"at most one cluster",
	"Prefer precision over recall",
}

// clusterSystemPrompt instructs the model to collapse a finding corpus into root-cause
// families and emit them as a bare JSON array. It is strict about grouping on the
// underlying defect, using only the supplied ref codes, and leaving unrelated findings
// unclustered.
const clusterSystemPrompt = `You are a penetration-test lead reviewing the confirmed findings of one engagement. A mature corpus explodes a few dozen real defects across many endpoints — one flawed design (a forgeable signing scheme, a single missing authorization check, one injection sink reached many ways) surfaces as dozens of separate findings on different assets. Collapse the list into ROOT-CAUSE families.

Group findings by their shared ROOT CAUSE — the same underlying defect regardless of which endpoint or asset it manifests on — NOT by surface similarity (do not group merely because two findings share a vulnclass string or a word in their name). Read each finding's root-cause/evidence excerpt and decide whether the SAME defect produced them.

Rules:
- A cluster is a real family of 2+ findings that share one underlying defect. Prefer precision over recall: leave a finding UNCLUSTERED rather than forcing it into a weak family. Do not invent a defect the evidence does not support.
- Each finding belongs to at most one cluster. Identify findings by the ref code shown in brackets (e.g. ARTEX-F-000073); reference only findings in the list.
- CONFIRMED CONNECTIONS below (findings an evidence-grounded judge confirmed are causally linked) are a STRONG co-cluster hint — findings in one confirmed chain, or sharing one confirmed credential source, usually share a root cause — but they are a hint, not a rule; judge the defect yourself.
- For each cluster give: a short "title", the shared "root_cause" (one or two sentences naming the defect), "severity" (the family's aggregate severity), the "members" (ref codes), and a brief "remediation" (the single fix that closes the whole family).

Output ONLY a JSON array, no prose, each element exactly:
{"title":"<short>","root_cause":"<the shared defect>","severity":"critical|high|medium|low","members":["<ref>","<ref>"],"remediation":"<the single fix>","blast_radius":{"endpoints":0,"assets":0}}
"blast_radius" is optional free-form JSON. If you find no real root-cause families, output [].`

// BuildClusterPrompt renders the system prompt and the corpus digest. The user message
// lists one line per candidate (ref, severity, class, name, assets) with its truncated
// summary/evidence beneath, then a "CONFIRMED CONNECTIONS" section naming the pairs an
// adjudicated edge confirmed (omitted when the graph is un-adjudicated). confirmedPairs
// are ref-code pairs the server resolved from the confirmed effective edges among these
// candidates.
func BuildClusterPrompt(cands []ClusterCandidate, confirmedPairs [][2]string) (system, user string) {
	fr := NewUntrustedFrame()
	var b strings.Builder
	b.WriteString(fr.Note())
	b.WriteString("\n\n")
	b.WriteString("Findings under review:\n\n")
	for _, c := range cands {
		ref := c.RefCode
		if ref == "" {
			ref = fmt.Sprintf("ARTEX-F-%06d", c.ID)
		}
		fmt.Fprintf(&b, "[%s] severity=%s class=%q name=%q",
			ref, nonEmpty(c.Severity, "unknown"), nonEmpty(c.VulnClass, "?"), nonEmpty(c.Name, "?"))
		if c.Assets != "" {
			fmt.Fprintf(&b, " assets=%s", c.Assets)
		}
		b.WriteByte('\n')
		if c.Summary != "" {
			fmt.Fprintf(&b, "    root-cause/evidence: %s\n", fr.Wrap("summary", c.Summary))
		}
		if c.Evidence != "" {
			fmt.Fprintf(&b, "    evidence: %s\n", fr.Wrap("evidence", c.Evidence))
		}
	}
	if len(confirmedPairs) > 0 {
		b.WriteString("\nCONFIRMED CONNECTIONS (an evidence-grounded judge confirmed these are causally linked):\n")
		for _, p := range confirmedPairs {
			fmt.Fprintf(&b, "  %s <-> %s\n", p[0], p[1])
		}
	}
	return clusterSystemPrompt, b.String()
}

// ParsedCluster is one cluster the model proposes, members named by ref code or id. The
// server resolves the refs (ResolveClusterProposals) into a saveable ClusterProposal.
type ParsedCluster struct {
	Title       string          `json:"title"`
	RootCause   string          `json:"root_cause"`
	Severity    string          `json:"severity"`
	Members     []string        `json:"members"`
	Remediation string          `json:"remediation"`
	BlastRadius json.RawMessage `json:"blast_radius"`
}

// ParseClusterProposals pulls the cluster array out of a model reply, tolerating prose,
// code fences, and a {"clusters": [...]} wrapper (same shape as ParseChainProposals). A
// reply with no array returns a nil slice (not an error): "no families found" is not a
// failure.
func ParseClusterProposals(raw string) ([]ParsedCluster, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	var arr []ParsedCluster
	if err := json.Unmarshal([]byte(s), &arr); err == nil {
		return arr, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(s), &obj); err == nil {
		for _, v := range obj {
			var a []ParsedCluster
			if json.Unmarshal(v, &a) == nil && len(a) > 0 {
				return a, nil
			}
		}
	}
	if i, j := strings.IndexByte(s, '['), strings.LastIndexByte(s, ']'); i >= 0 && j > i {
		if err := json.Unmarshal([]byte(s[i:j+1]), &arr); err == nil {
			return arr, nil
		}
	}
	if !strings.ContainsAny(s, "[{") {
		return nil, nil
	}
	return nil, fmt.Errorf("no parseable cluster array in model reply")
}

// ResolveClusterProposals turns parsed proposals (members by ref/id) into saveable
// ClusterProposals (members by finding id), resolving each ref via FindingIDByRef and
// dropping any that names no finding. A proposal that resolves to fewer than two members
// is kept as-is — SaveClusters applies the min-size rule — so counts stay honest. model
// is stamped on each (the backend that produced them).
func (d *DB) ResolveClusterProposals(parsed []ParsedCluster, model string) ([]ClusterProposal, error) {
	out := make([]ClusterProposal, 0, len(parsed))
	for _, p := range parsed {
		ids := make([]int64, 0, len(p.Members))
		for _, ref := range p.Members {
			id, err := d.FindingIDByRef(ref)
			if err != nil {
				return nil, err
			}
			if id > 0 {
				ids = append(ids, id)
			}
		}
		out = append(out, ClusterProposal{
			Title:             p.Title,
			RootCause:         p.RootCause,
			SynthesizedReport: strings.TrimSpace(p.Remediation),
			Severity:          p.Severity,
			BlastRadius:       p.BlastRadius,
			MemberFindingIDs:  ids,
			Model:             model,
		})
	}
	return out, nil
}
