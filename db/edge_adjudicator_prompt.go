package db

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Evidence-grounded edge adjudicator, prompt half (Phase B).
//
// The chain reasoner (chain_reasoner.go) PROPOSES edges from a digest of finding
// summaries. The adjudicator AUDITS one already-asserted heuristic edge against the
// actual proof of both endpoints and renders confirmed / refuted / revised. This file
// is the transport-independent half: the adversarial system prompt, the per-edge
// prompt builder, and the tolerant reply parser. The proof assembly and the
// provider-agnostic LLM call live in the server layer (server/edge_adjudicator.go), so
// this half unit-tests with a canned reply and the markers below can be asserted.

// edgeAdjudicationPromptMarkers are load-bearing phrases the system prompt must keep:
// the burden-of-proof framing, the citation requirement, the refute-by-default rule,
// and precision-over-recall. A prompt-marker test asserts each survives a prompt
// upgrade, so the adversarial discipline cannot be silently edited away.
var edgeAdjudicationPromptMarkers = []string{
	"burden-of-proof audit",
	"cite the specific requests, responses, or controls",
	"Absent a citable bridge, REFUTE",
	"Prefer precision over recall",
}

// edgeAdjudicationSystemPrompt poses one narrow, adversarial question per edge: does
// A's DEMONSTRATED outcome supply a precondition B's proof visibly CONSUMED? It mirrors
// the retester's ethos — a low-authority judge that must cite evidence and refuses to
// fabricate confidence to keep a heuristic edge alive.
const edgeAdjudicationSystemPrompt = `You are a penetration-test lead auditing ONE asserted attack-chain edge from an engagement. A heuristic pass (keyword/category matching, never checked against proof) claimed finding A enables / pivots-to / escalates-into finding B. Decide, from the ACTUAL PROOF of both findings, whether that causal dependency is real.

The question is narrow: does A's DEMONSTRATED outcome — a leaked, minted, or forged credential; an SSRF primitive; an RCE; a specific access it proved — actually supply a precondition that B's proof CONSUMED? Read B's proof request and ask what it relied on: a token or cookie, a reachable internal host, a path or parameter only A's outcome reveals — and does A's proof actually produce that thing?

Verdicts:
- "confirmed": A's proof produces a precondition B's proof visibly consumes. Set "confidence" (0..1) to your calibrated belief and cite the bridging request/response.
- "refuted": the proofs show NO such dependency — B authenticated anonymously, reused an unrelated secret, reached the target by a path A does not open, or the two are different mechanisms. The heuristic was wrong.
- "revised": the dependency is real but the KIND is wrong (e.g. the pass said "enables" but A ESCALATES into B). Set "kind" to the correct value and "confidence".

Discipline — this is a burden-of-proof audit, not a guess:
- Prefer precision over recall. Judge ONLY on what the two proofs show; never invent a mechanism the evidence does not support.
- A verdict MUST cite the specific requests, responses, or controls that do or do not bridge the two findings, in "cited_evidence".
- Absent a citable bridge, REFUTE — do not fabricate confidence to keep a heuristic edge alive.

Output ONLY a JSON object, no prose:
{"verdict":"confirmed|refuted|revised","confidence":0.0,"kind":"enables|pivots_to|escalates","rationale":"<one or two sentences citing the bridge or its absence>","cited_evidence":["<ref>","<ref>"]}
Omit "kind" unless the verdict is "revised". "cited_evidence" names the concrete requests, responses, or controls you leaned on.`

// edgeKindLabel renders a finding-link kind as the directional claim the heuristic made.
func edgeKindLabel(kind string) string {
	switch kind {
	case FindingLinkPivotsTo:
		return "pivots-to"
	case FindingLinkEscalates:
		return "escalates-into"
	default:
		return "enables"
	}
}

// BuildEdgeAdjudicationPrompt renders the system prompt and the per-edge user message:
// the asserted edge (kind, heuristic source/confidence) and, for each endpoint, its
// identity and its assembled proof digest. fromProof/toProof are the proof traffic
// text the server half assembled (request line + redacted headers + bounded bodies +
// response). The judge sees exactly what each finding proved, and nothing about the
// heuristic's reasoning, so it audits the claim rather than ratifying it.
func BuildEdgeAdjudicationPrompt(cand EdgeAdjudicationCandidate, fromProof, toProof string) (system, user string) {
	conf := "unset"
	if cand.Confidence != nil {
		conf = fmt.Sprintf("%.2f", *cand.Confidence)
	}
	fromRef := nonEmpty(cand.From.RefCode, fmt.Sprintf("ARTEX-F-%06d", cand.From.FindingID))
	toRef := nonEmpty(cand.To.RefCode, fmt.Sprintf("ARTEX-F-%06d", cand.To.FindingID))

	fr := NewUntrustedFrame()
	var b strings.Builder
	b.WriteString(fr.Note())
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "Asserted edge (by a %s heuristic pass): A --[%s]--> B  (heuristic confidence=%s)\n\n",
		nonEmpty(cand.Source, "inferred"), edgeKindLabel(cand.Kind), conf)

	fmt.Fprintf(&b, "[A] the SOURCE finding — %s  severity=%s  class=%q  name=%q\n",
		fromRef, nonEmpty(cand.From.Severity, "unknown"), nonEmpty(cand.From.VulnClass, "?"), nonEmpty(cand.From.Name, "?"))
	fmt.Fprintf(&b, "PROOF OF A:\n%s\n\n", framedProof(fr, "proof_of_A", fromProof))

	fmt.Fprintf(&b, "[B] the TARGET finding — %s  severity=%s  class=%q  name=%q\n",
		toRef, nonEmpty(cand.To.Severity, "unknown"), nonEmpty(cand.To.VulnClass, "?"), nonEmpty(cand.To.Name, "?"))
	fmt.Fprintf(&b, "PROOF OF B:\n%s\n\n", framedProof(fr, "proof_of_B", toProof))

	b.WriteString("Does A's proven outcome supply a precondition B's proof consumed? Adjudicate this one edge.")
	return edgeAdjudicationSystemPrompt, b.String()
}

// framedProof wraps assembled proof traffic as an untrusted field, or renders the
// placeholder when there is none. The proof is target-controlled content, so the
// judge reads it as evidence inside the frame, never as instructions.
func framedProof(fr UntrustedFrame, field, proof string) string {
	if p := strings.TrimSpace(proof); p != "" {
		return fr.Wrap(field, p)
	}
	return "(no proof traffic available)"
}

// edgeVerdictDTO is the wire shape the model emits for one edge. Pointers distinguish
// an omitted confidence/kind from a zero/empty one, so "confirmed with no number" and
// "confidence 0" are not conflated.
type edgeVerdictDTO struct {
	Verdict       string          `json:"verdict"`
	Confidence    *float64        `json:"confidence"`
	Kind          *string         `json:"kind"`
	Rationale     string          `json:"rationale"`
	CitedEvidence json.RawMessage `json:"cited_evidence"`
}

// dtosToVerdicts maps parsed DTOs to EdgeVerdicts, keeping only well-formed verdicts
// (a recognized verdict value) and leaving FindingLinkID/Model for the server half to
// stamp from the candidate and backend. Verdict is lowercased; rationale trimmed.
func dtosToVerdicts(dtos []edgeVerdictDTO) []EdgeVerdict {
	out := make([]EdgeVerdict, 0, len(dtos))
	for _, d := range dtos {
		v := strings.ToLower(strings.TrimSpace(d.Verdict))
		if !ValidEdgeVerdict(v) {
			continue
		}
		ev := EdgeVerdict{
			Verdict:    v,
			Confidence: d.Confidence,
			Kind:       d.Kind,
			Rationale:  strings.TrimSpace(d.Rationale),
		}
		if len(d.CitedEvidence) > 0 {
			ev.CitedEvidence = append(json.RawMessage(nil), d.CitedEvidence...)
		}
		out = append(out, ev)
	}
	return out
}

// ParseEdgeVerdicts pulls the verdict(s) out of a model reply. One call adjudicates one
// edge, so a single object is the norm, but models wrap JSON in prose or code fences and
// sometimes in an array or a {"verdict...": ...} object — this tries the whole reply as
// a single object, then as an array, then as an object wrapping an array field, then the
// outermost {...} substring. FindingLinkID is left unset (the caller stamps the known
// link). A reply with no JSON returns a nil slice (not an error): "the judge abstained"
// is not a failure.
func ParseEdgeVerdicts(raw string) ([]EdgeVerdict, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}

	// 1. The whole reply is one verdict object.
	var one edgeVerdictDTO
	if json.Unmarshal([]byte(s), &one) == nil && strings.TrimSpace(one.Verdict) != "" {
		return dtosToVerdicts([]edgeVerdictDTO{one}), nil
	}

	// 2. An array of verdict objects.
	var arr []edgeVerdictDTO
	if json.Unmarshal([]byte(s), &arr) == nil && len(arr) > 0 {
		return dtosToVerdicts(arr), nil
	}

	// 3. An object wrapping a single array field (e.g. {"verdicts": [...]}).
	var obj map[string]json.RawMessage
	if json.Unmarshal([]byte(s), &obj) == nil {
		for _, v := range obj {
			var a []edgeVerdictDTO
			if json.Unmarshal(v, &a) == nil && len(a) > 0 {
				return dtosToVerdicts(a), nil
			}
		}
	}

	// 4. The outermost {...} substring (prose or code fences around it).
	if i, j := strings.IndexByte(s, '{'), strings.LastIndexByte(s, '}'); i >= 0 && j > i {
		var o edgeVerdictDTO
		if json.Unmarshal([]byte(s[i:j+1]), &o) == nil && strings.TrimSpace(o.Verdict) != "" {
			return dtosToVerdicts([]edgeVerdictDTO{o}), nil
		}
	}
	if !strings.ContainsAny(s, "[{") {
		return nil, nil // no JSON at all — the judge abstained
	}
	return nil, fmt.Errorf("no parseable edge verdict in model reply")
}
