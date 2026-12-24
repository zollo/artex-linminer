package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/wafir"
	"github.com/Autumn-27/norma/llm"
)

// wafirSynthTimeout bounds one detection-synthesis round trip (a single large-context
// completion, not an agent loop) — matching the chain reasoner's budget.
const wafirSynthTimeout = 120 * time.Second

// wafirSynthMaxTokens is the default completion cap when the profile sets none.
const wafirSynthMaxTokens = 2048

// wafirPromptBodyMax bounds the decoded proof body shown to the model.
const wafirPromptBodyMax = 2048

// wafirSynthSystemPrompt instructs the model to draft ONLY the Detection half of a
// WAFIR rule: a portable match on the vulnerability class at its injection point,
// never the literal PoC payload. The engine re-proof (RunValidation) is the gate, so
// the prompt optimizes for a pattern that both generalizes and still blocks the proof.
const wafirSynthSystemPrompt = `You are a WAF rule author. From ONE proven web exploit you draft the DETECTION half of a WAFIR rule: a portable match that catches the vulnerability CLASS at its injection point — not the literal proof-of-concept string, so trivial payload mutations are still caught, yet tight enough not to block benign traffic.

Output ONLY a JSON object (no prose, no code fences) with exactly these fields:
{
  "match_location": one of query|header|body|path|cookie|method|any,
  "parameter": the specific parameter/field/header name carrying the payload, or "" if not a single named parameter,
  "operator": one of regex|contains|equals|begins_with|ends_with|detect_sqli|detect_xss,
  "pattern": the match expression (RE2 regex syntax when operator is regex; a literal for contains/equals/begins_with/ends_with; for detect_sqli/detect_xss still give a representative fallback regex),
  "transformations": array, any of none|url_decode|url_decode_uni|html_entity_decode|lowercase|compress_whitespace|remove_nulls|base64_decode|js_decode|normalize_path,
  "scope": { "host": from the proof URL, "path": the proof URL path, "path_match": "exact", "method": the proof method }
}

Rules:
- Prefer operator detect_sqli for SQL injection and detect_xss for cross-site scripting; otherwise a tight regex.
- The pattern MUST match the proof shown below (so the rule re-proves), but must NOT hardcode the exact PoC value.
- Set scope.host and scope.path from the proof request URL so the rule only applies to the proven surface.
- Add transformations that defeat obvious evasions of this class (e.g. url_decode, lowercase, html_entity_decode) and keep the set minimal.`

// wafirDetectionDraft is the model's drafted Detection. Class/Action are set by the
// producer, not the model, so they are not parsed here even if present.
type wafirDetectionDraft struct {
	MatchLocation   string       `json:"match_location"`
	Parameter       string       `json:"parameter"`
	Operator        string       `json:"operator"`
	Pattern         string       `json:"pattern"`
	Transformations []string     `json:"transformations"`
	Scope           *wafir.Scope `json:"scope"`
}

// wafirClassDefault carries the fallback operator/location/pattern used when the
// model omits or returns an invalid value — enough to keep the Detection structurally
// valid (wafir.Validate requires a non-empty pattern even for detect_* operators).
type wafirClassDefault struct {
	operator      string
	matchLocation string
	pattern       string
}

var wafirClassDefaults = map[string]wafirClassDefault{
	"xss":               {"detect_xss", "any", `(?i)<\s*script|on\w+\s*=|javascript:`},
	"sqli":              {"detect_sqli", "any", `(?i)(\bunion\b.*\bselect\b|\bor\b\s+1\s*=\s*1|'\s*or\s*'|\bsleep\s*\(|\bwaitfor\s+delay\b)`},
	"command_injection": {"regex", "any", "(?i)(;|\\||&&|\\$\\(|`)\\s*(cat|ls|id|whoami|curl|wget|nc|bash|sh|ping)\\b"},
	"code_injection":    {"regex", "any", `(?i)(eval\(|assert\(|system\(|exec\(|passthru\(|__import__|phpinfo\()`},
	"rce":               {"regex", "any", `(?i)(;|\||&&)\s*(id|whoami|uname|cat\s+/etc/passwd)\b`},
	"path_traversal":    {"regex", "any", `(?:\.\./|\.\.\\|%2e%2e(?:%2f|%5c)|\.\.%2f)`},
	"lfi":               {"regex", "any", `(?i)(/etc/passwd|\.\./|php://|file://|/proc/self/)`},
	"rfi":               {"regex", "any", `(?i)=\s*(https?|ftp)://`},
	"header_injection":  {"regex", "header", `(?:\r\n|%0d%0a|%0a|%0d)`},
	"ssti":              {"regex", "any", `(\{\{.*?\}\}|\$\{.*?\}|<%.*?%>|#\{.*?\})`},
}

// parseWAFIRDetection tolerantly extracts the model's drafted detection JSON object:
// the whole reply, else the outermost {...} substring.
func parseWAFIRDetection(raw string) (wafirDetectionDraft, error) {
	var d wafirDetectionDraft
	s := strings.TrimSpace(raw)
	if json.Unmarshal([]byte(s), &d) == nil {
		return d, nil
	}
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start >= 0 && end > start {
		if err := json.Unmarshal([]byte(s[start:end+1]), &d); err == nil {
			return d, nil
		}
	}
	return wafirDetectionDraft{}, fmt.Errorf("could not parse a detection JSON object from the model reply")
}

// runWAFIRSynthesizer performs one detection-synthesis round trip against a chosen
// backend: it builds the prompt from the candidate + proof, calls the provider with a
// bounded timeout, and parses the reply. It does not assemble or persist a rule.
func (s *Server) runWAFIRSynthesizer(prov llm.Provider, cfg agent.Config, cand db.WAFIRCandidate, ex wafir.Exploit) (wafirDetectionDraft, string, error) {
	system, user := buildWAFIRSynthPrompt(cand, ex)
	maxTok := cfg.MaxTokens
	if maxTok <= 0 {
		maxTok = wafirSynthMaxTokens
	}
	ctx, cancel := context.WithTimeout(s.ctx, wafirSynthTimeout)
	defer cancel()
	msg, stop, _, err := prov.Complete(ctx, llm.CompletionRequest{
		System:    []string{system},
		Messages:  []llm.Message{llm.UserText(user)},
		MaxTokens: maxTok,
	})
	if err != nil {
		return wafirDetectionDraft{}, "", err
	}
	draft, err := parseWAFIRDetection(msg.Text())
	if err != nil {
		return wafirDetectionDraft{}, stop, err
	}
	return draft, stop, nil
}

// buildWAFIRSynthPrompt renders the system+user prompt for one candidate and its
// proof request. The user side shows the proven exploit (method/URL/headers/body)
// the detection must generalize from.
func buildWAFIRSynthPrompt(cand db.WAFIRCandidate, ex wafir.Exploit) (system, user string) {
	fr := db.NewUntrustedFrame()
	var b strings.Builder
	b.WriteString(fr.Note())
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "Vulnerability class: %s\n", cand.Class)
	if cand.Name != "" {
		fmt.Fprintf(&b, "Finding: %s\n", cand.Name)
	}
	if cand.Severity != "" {
		fmt.Fprintf(&b, "Severity: %s\n", cand.Severity)
	}
	if cand.Summary != "" {
		fmt.Fprintf(&b, "Summary: %s\n", fr.Wrap("summary", cand.Summary))
	}

	// The proof request is target-controlled; assemble it, then frame it as one
	// untrusted block. The model still reads method/URL/headers/body to set the
	// rule scope — it just reads them as evidence, not as instructions.
	var pr strings.Builder
	fmt.Fprintf(&pr, "%s %s\n", ex.Request.Method, ex.Request.URL)
	if len(ex.Request.Headers) > 0 {
		keys := make([]string, 0, len(ex.Request.Headers))
		for k := range ex.Request.Headers {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			fmt.Fprintf(&pr, "%s: %s\n", k, ex.Request.Headers[k])
		}
	}
	if body := decodeProofBody(ex.Request.BodyB64); body != "" {
		fmt.Fprintf(&pr, "\nBody:\n%s\n", body)
	}
	b.WriteString("\nProof request:\n")
	b.WriteString(fr.Wrap("proof_request", strings.TrimSpace(pr.String())))
	b.WriteString("\n\nDraft the detection JSON object now.")
	return wafirSynthSystemPrompt, b.String()
}

// decodeProofBody base64-decodes and truncates the proof body for the prompt, keeping
// it printable.
func decodeProofBody(b64 string) string {
	if b64 == "" {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return ""
	}
	if len(raw) > wafirPromptBodyMax {
		raw = raw[:wafirPromptBodyMax]
	}
	s := strings.ToValidUTF8(string(raw), "")
	return strings.TrimSpace(s)
}

// synthesizeWAFIRForFinding is the end-to-end producer for one finding: draft the
// detection with the model, assemble a candidate rule from the detection + proof,
// re-prove it against its own proof in Coraza, sign it if it blocks, and upsert. It
// returns the stored rule (validated+signed, or an unsigned candidate when the drafted
// rule does not block its own proof) and the model stop reason. A structural or engine
// failure (bad pattern that will not compile) returns an error and stores nothing.
func (s *Server) synthesizeWAFIRForFinding(prov llm.Provider, cfg agent.Config, cand db.WAFIRCandidate, ex wafir.Exploit) (*db.WAFIRRule, string, error) {
	draft, stop, err := s.runWAFIRSynthesizer(prov, cfg, cand, ex)
	if err != nil {
		return nil, stop, err
	}
	detection := sanitizeWAFIRDetection(draft, cand, ex)

	ref := cand.RefCode
	if ref == "" {
		ref = fmt.Sprintf("ARTEX-F-%06d", cand.ID)
	}
	rule, err := wafir.NewRule(wafir.NewInput{
		Detection:  detection,
		Exploit:    ex,
		FindingRef: ref,
		Producer:   wafirProducerInstance(),
		Generator:  "artex",
		Model:      cfg.Model,
		Severity:   strings.ToLower(cand.Severity),
	})
	if err != nil {
		return nil, stop, fmt.Errorf("assemble rule: %w", err)
	}
	// Re-prove against the embedded proof. A compile error (unusable pattern) is a
	// synthesis failure; a clean run that does not block leaves it a candidate.
	if err := wafir.RunValidation(rule); err != nil {
		return nil, stop, fmt.Errorf("re-proof failed: %w", err)
	}
	validated := rule.Lifecycle.Status == wafir.StatusValidated
	if validated {
		if err := wafir.SignRule(rule, s.wafirSignKey, s.wafirKeyID); err != nil {
			return nil, stop, fmt.Errorf("sign rule: %w", err)
		}
	} else if err := wafir.Validate(rule); err != nil {
		// An unsigned candidate must still be a structurally valid document.
		return nil, stop, fmt.Errorf("candidate rule invalid: %w", err)
	}

	doc, err := json.Marshal(rule)
	if err != nil {
		return nil, stop, err
	}
	stored := db.WAFIRRule{
		ID:          rule.ID,
		FindingID:   cand.ID,
		Class:       detection.Class,
		Status:      rule.Lifecycle.Status,
		Validated:   validated,
		TrafficHash: rule.Source.Exploit.TrafficHash,
		Model:       cfg.Model,
		Document:    doc,
	}
	if err := s.m.pg.UpsertWAFIRRule(stored); err != nil {
		return nil, stop, err
	}
	return &stored, stop, nil
}

// sanitizeWAFIRDetection turns the model draft into a structurally valid Detection:
// the class and action are producer-set, every enum field is validated against the
// WAFIR vocabulary with a class-appropriate fallback, the pattern is never empty, and
// a scope is derived from the proof URL when the model gives none.
func sanitizeWAFIRDetection(draft wafirDetectionDraft, cand db.WAFIRCandidate, ex wafir.Exploit) wafir.Detection {
	def := wafirClassDefaults[cand.Class]
	if def.operator == "" {
		def = wafirClassDefault{operator: "regex", matchLocation: "any", pattern: `(?i)` + regexpQuoteClass(cand.Class)}
	}

	d := wafir.Detection{
		Class:           cand.Class,
		MatchLocation:   draft.MatchLocation,
		Parameter:       strings.TrimSpace(draft.Parameter),
		Operator:        draft.Operator,
		Pattern:         draft.Pattern,
		Transformations: filterTransformations(draft.Transformations),
		Scope:           draft.Scope,
		Action:          "block",
	}
	if !slices.Contains(wafir.MatchLocations, d.MatchLocation) {
		d.MatchLocation = def.matchLocation
	}
	if !slices.Contains(wafir.Operators, d.Operator) {
		d.Operator = def.operator
	}
	if strings.TrimSpace(d.Pattern) == "" {
		d.Pattern = def.pattern
		// A bare detect_* with no pattern is valid to render but Validate wants a
		// pattern; keep the operator but back it with the class fallback.
	}
	d.Scope = sanitizeScope(d.Scope, ex.Request)
	return d
}

// sanitizeScope keeps a model-supplied scope (validating its enum fields) or derives
// host+path from the proof URL so the rule only applies to the proven surface.
func sanitizeScope(sc *wafir.Scope, req wafir.ProofRequest) *wafir.Scope {
	if sc == nil {
		sc = &wafir.Scope{}
	}
	if u, err := url.Parse(req.URL); err == nil {
		if sc.Host == "" {
			sc.Host = u.Host
		}
		if sc.Path == "" {
			sc.Path = u.Path
		}
	}
	if sc.Path != "" && sc.PathMatch == "" {
		sc.PathMatch = "exact"
	}
	if sc.PathMatch != "" && !slices.Contains(wafir.PathMatches, sc.PathMatch) {
		sc.PathMatch = "exact"
	}
	if sc.Method != "" && !slices.Contains(wafir.Methods, sc.Method) {
		sc.Method = ""
	}
	if sc.Host == "" && sc.Path == "" && sc.Method == "" {
		return nil
	}
	return sc
}

// filterTransformations drops any transformation not in the WAFIR vocabulary; an empty
// result is returned as nil (no transformations).
func filterTransformations(ts []string) []string {
	out := make([]string, 0, len(ts))
	for _, t := range ts {
		if t != "none" && slices.Contains(wafir.Transformations, t) {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// regexpQuoteClass is a last-resort pattern seed from the class token; only reached if
// a representable class has no entry in wafirClassDefaults (it always should).
func regexpQuoteClass(class string) string {
	return strings.ReplaceAll(class, "_", `[-_ ]`)
}

var (
	wafirProducerOnce sync.Once
	wafirProducerVal  string
)

// wafirProducerInstance is the producer_instance label stamped into rules — a generic,
// configurable label (ARTEX_WAFIR_PRODUCER, default "artex"). It is intentionally NOT
// the hostname: WAFIR rules are shareable artifacts and must not leak the deployment's
// identity.
func wafirProducerInstance() string {
	wafirProducerOnce.Do(func() {
		wafirProducerVal = strings.TrimSpace(os.Getenv("ARTEX_WAFIR_PRODUCER"))
		if wafirProducerVal == "" {
			wafirProducerVal = "artex"
		}
	})
	return wafirProducerVal
}
