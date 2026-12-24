package db

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Attack-path chaining (slice 5): the LLM chain reasoner, data layer.
//
// The DAG and lateral passes find chains from structure — shared lineage, shared
// network segment. They cannot see a chain whose mechanism is semantic: an info
// leak that yields a token used by an RCE two subnets away, a readable config that
// names an admin endpoint. The reasoner hands an LLM a digest of the findings and
// asks it, from the attacker's view, which findings enable which others; its
// proposals become source='inferred_llm' links that flow into the same graph (and
// so into the chain-risk uplift) as every other edge, but stay marked as model
// hypotheses an operator can confirm or dismiss.
//
// This file is the transport-independent half: assembling the candidate digest a
// prompt is built from (ChainReasonCandidates), parsing the model's reply
// (ParseChainProposals), and persisting accepted edges (SaveLLMChainLinks). The
// prompt construction and the provider-agnostic LLM call live in the server layer,
// so the reasoning can be pointed at any configured backend and this half can be
// unit-tested with a canned reply.

// chainCandidateSummaryMax bounds each finding's summary in the digest, keeping the
// whole prompt’s token cost bounded even across hundreds of findings.
const chainCandidateSummaryMax = 400

// defaultChainCandidates caps how many findings the digest carries when the caller
// passes no limit; the query orders by severity so the most important survive the cap.
const defaultChainCandidates = 300

// llmChainConfidence is stamped on an LLM-proposed link when the model gives no
// usable confidence of its own: a mid value, marking it a hypothesis worth
// surfacing but not asserted.
const llmChainConfidence = 0.5

// ChainCandidate is one finding as the reasoner sees it: enough to reason about a
// chain (class, severity, where it sits on the network, what it is) without the full
// report. Assets is a human-readable, ' | '-joined list of the finding's asset
// identifiers (url/domain/ip), so the model can judge network reachability itself.
type ChainCandidate struct {
	ID         int64    `json:"id"`
	RefCode    string   `json:"ref_code"`
	Severity   string   `json:"severity"`
	VulnClass  string   `json:"vulnclass"`
	Name       string   `json:"name"`
	Summary    string   `json:"summary"`
	Assets     string   `json:"assets"`
	Categories []string `json:"categories"`
}

// ChainReasonCandidates returns the active findings (closed-out dispositions
// excluded) the reasoner should consider, most-severe first and capped at limit
// (defaultChainCandidates when limit <= 0). Each carries a truncated summary and a
// readable asset list; categories are derived like the badges.
func (d *DB) ChainReasonCandidates(limit int) ([]ChainCandidate, error) {
	if limit <= 0 {
		limit = defaultChainCandidates
	}
	const q = `
SELECT f.id, COALESCE(f.ref_code, ''), COALESCE(f.severity, ''), COALESCE(f.vulnclass, ''),
       COALESCE(f.name, ''), COALESCE(f.summary, ''),
       COALESCE((
         SELECT string_agg(label, ' | ')
         FROM (
           SELECT COALESCE(NULLIF(a.url, ''), NULLIF(a.domain, ''), NULLIF(a.ip, ''), a.type) AS label
           FROM assets a
           WHERE a.id IN (
             SELECT val::bigint
             FROM jsonb_array_elements_text(
               CASE WHEN jsonb_typeof(f.asset_ids) = 'array' THEN f.asset_ids ELSE '[]'::jsonb END
             ) AS val
             WHERE val ~ '^[0-9]+$'
           )
         ) s
       ), '') AS assets
FROM findings f
WHERE COALESCE(f.status, 'pending') NOT IN ('resolved', 'fixed', 'false_positive', 'ignored', 'duplicate', 'risk_accepted')
ORDER BY CASE lower(COALESCE(f.severity, ''))
           WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4
         END,
         f.id
LIMIT $1`
	rows, err := d.Query(q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ChainCandidate, 0)
	for rows.Next() {
		var c ChainCandidate
		if err := rows.Scan(&c.ID, &c.RefCode, &c.Severity, &c.VulnClass, &c.Name, &c.Summary, &c.Assets); err != nil {
			return nil, err
		}
		if len(c.Summary) > chainCandidateSummaryMax {
			c.Summary = strings.TrimSpace(c.Summary[:chainCandidateSummaryMax]) + "…"
		}
		c.Categories = FindingCategoriesFor(c.VulnClass, c.Name)
		if c.Categories == nil {
			c.Categories = []string{}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// chainReasonSystemPrompt instructs the model to reason across the findings as an
// attacker and emit chain edges as a bare JSON array. It is deliberately strict
// about precision and about using only the supplied ref codes — the proposals are
// resolved against real findings and discarded when they name anything else.
const chainReasonSystemPrompt = `You are a penetration-test lead reviewing the confirmed findings of one engagement. Reason across them from an attacker's perspective and identify ATTACK CHAINS: where exploiting one finding enables or eases exploiting another — credential or token reuse, a leaked secret, a foothold that reaches an internal host, SSRF into an internal service, privilege escalation, or a network pivot.

Rules:
- Propose an edge only with a concrete, stated mechanism linking the two findings. Prefer precision over recall. Do not invent findings or capabilities the data does not support.
- Identify each finding by the ref code shown in brackets (e.g. ARTEX-F-000073). Reference only findings in the list, and never link a finding to itself.
- "kind" is one of: "enables" (A is a precondition for B), "pivots_to" (A is used to pivot to B), "escalates" (A escalates into B, e.g. creds -> RCE -> admin).
- "confidence" is 0..1: your calibrated belief the chain is real and exploitable.
- When the mechanism is CREDENTIAL OR TOKEN REUSE — the target authenticates with a credential (a JWT, session cookie, API key, OAuth token) that the source finding leaks, mints, or forges — also set "dependency":"credential" and "credential_class" to the kind of credential, as specifically as the evidence allows (e.g. "jwt:rs256:kid=<id>", "jwt:hs256", "session-cookie", "api-key", "oauth-access-token"). Omit both for any chain that is not credential/token reuse.

Output ONLY a JSON array, no prose, each element exactly:
{"from":"<ref>","to":"<ref>","kind":"enables|pivots_to|escalates","confidence":0.0,"rationale":"<one sentence>","dependency":"credential","credential_class":"<class>"}
Omit "dependency" and "credential_class" unless the edge is credential/token reuse. If you find no credible chains, output [].`

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

// BuildChainReasonPrompt renders the system prompt and the finding digest the
// reasoner sends to the model. The user message lists one line per candidate (ref,
// severity, class, name, categories, assets) with its truncated summary beneath, so
// the model can reason about reachability and capability without the full reports.
func BuildChainReasonPrompt(cands []ChainCandidate) (system, user string) {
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
		if len(c.Categories) > 0 {
			fmt.Fprintf(&b, " categories=%s", strings.Join(c.Categories, ","))
		}
		if c.Assets != "" {
			fmt.Fprintf(&b, " assets=%s", c.Assets)
		}
		b.WriteByte('\n')
		if c.Summary != "" {
			fmt.Fprintf(&b, "    %s\n", fr.Wrap("summary", c.Summary))
		}
	}
	return chainReasonSystemPrompt, b.String()
}

// ChainProposal is one edge the model proposes: From enabled To (both finding
// references — a numeric id or an ARTEX-F-xxxxxx ref_code), with a kind, a 0..1
// confidence, and a short rationale. The JSON tags match the shape the prompt asks
// the model to emit.
type ChainProposal struct {
	FromRef    string  `json:"from"`
	ToRef      string  `json:"to"`
	Kind       string  `json:"kind"`
	Confidence float64 `json:"confidence"`
	Rationale  string  `json:"rationale"`
	// Dependency, when "credential", types this edge as a credential dependency: the
	// target authenticates with a credential the source finding leaks, mints, or
	// forges. CredentialClass names that credential (e.g. "jwt:rs256:kid=<id>",
	// "session-cookie"). Both are optional and omitted for a non-credential chain.
	Dependency      string `json:"dependency,omitempty"`
	CredentialClass string `json:"credential_class,omitempty"`
}

// ParseChainProposals pulls the proposal array out of a model reply. Models wrap
// JSON in prose or code fences and sometimes in a {"chains": [...]} object, so this
// first tries the whole reply as an array, then as an object with a single array
// field, then falls back to the outermost [...] substring. It returns a nil slice
// (not an error) when the reply plainly contains no array, so "the model found no
// chains" is not a failure.
func ParseChainProposals(raw string) ([]ChainProposal, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}

	// 1. The whole reply is the array.
	var arr []ChainProposal
	if err := json.Unmarshal([]byte(s), &arr); err == nil {
		return arr, nil
	}

	// 2. An object wrapping a single array field (e.g. {"chains": [...]}).
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(s), &obj); err == nil {
		for _, v := range obj {
			var a []ChainProposal
			if json.Unmarshal(v, &a) == nil && len(a) > 0 {
				return a, nil
			}
		}
	}

	// 3. The outermost [...] substring (prose or code fences around it).
	i, j := strings.IndexByte(s, '['), strings.LastIndexByte(s, ']')
	if i >= 0 && j > i {
		if err := json.Unmarshal([]byte(s[i:j+1]), &arr); err == nil {
			return arr, nil
		}
	}
	if !strings.ContainsAny(s, "[{") {
		return nil, nil // no JSON at all — treat as "no chains proposed"
	}
	return nil, fmt.Errorf("no parseable chain-proposal array in model reply")
}

// credentialTyping reports whether a proposal types its edge as a credential
// dependency and, if so, the class to store. A proposal is credential-typed when it
// sets dependency="credential" or names a credential_class; the class is taken as
// given (normalized at persist, empty → "unknown").
func credentialTyping(p ChainProposal) (class string, ok bool) {
	if !strings.EqualFold(strings.TrimSpace(p.Dependency), "credential") && strings.TrimSpace(p.CredentialClass) == "" {
		return "", false
	}
	return strings.TrimSpace(p.CredentialClass), true
}

// SaveLLMChainLinks persists accepted proposals as source='inferred_llm' links.
// It resolves each endpoint reference to a finding id, drops a proposal whose
// endpoints are unknown or identical, normalizes the kind (an unrecognized kind
// falls back to 'enables' rather than losing the edge), and clamps confidence into
// (0,1] (llmChainConfidence when the model gave none). It only inserts and is
// idempotent — an edge the agent, a deterministic pass, or an operator already
// asserted keeps its stronger source. created is the net new links; considered is
// the number of well-formed proposals it attempted.
func (d *DB) SaveLLMChainLinks(proposals []ChainProposal) (created, considered int, err error) {
	before, err := d.countFindingLinks()
	if err != nil {
		return 0, 0, err
	}
	for _, p := range proposals {
		fromID, err := d.FindingIDByRef(p.FromRef)
		if err != nil {
			return 0, considered, err
		}
		toID, err := d.FindingIDByRef(p.ToRef)
		if err != nil {
			return 0, considered, err
		}
		if fromID == 0 || toID == 0 || fromID == toID {
			continue // unknown endpoint(s) or a self-link
		}
		kind := strings.ToLower(strings.TrimSpace(p.Kind))
		if !ValidFindingLinkKind(kind) {
			kind = FindingLinkEnables
		}
		conf := p.Confidence
		if conf <= 0 || conf > 1 {
			conf = llmChainConfidence
		}
		considered++
		linkID, err := d.AddFindingLink(fromID, &toID, nil, kind, FindingLinkSourceInferredLLM, &conf)
		if err != nil {
			return 0, considered, err
		}
		// Type the edge as a credential dependency when the model marked it one. This
		// attaches even to an edge an earlier pass already created (AddFindingLink
		// returns the existing id on conflict), and is add-only — the first typing wins.
		if class, ok := credentialTyping(p); ok {
			if err := d.UpsertLinkCredential(linkID, class, p.Rationale); err != nil {
				return 0, considered, err
			}
		}
	}
	after, err := d.countFindingLinks()
	if err != nil {
		return 0, considered, err
	}
	return after - before, considered, nil
}
