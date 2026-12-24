package server

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// Quarantine extractor (dual-LLM), Tier 3 — server-half. The db-half (db/quarantine_extractor.go)
// holds the typed interface and the deterministic validator; this calls the tool-less model and
// exposes the operator eval endpoint. API-first, as docs/quarantine-extractor-design.md
// prescribes: the extractor is measured over fixtures here BEFORE a later change wires it into
// the live scope-proposal path, so the model tier and false-reject rate are known before any
// live behaviour changes. Gated on the default-off quarantine_extractor_enabled setting.

// quarantineMaxTokens is the output budget for one extraction. The schema is tiny, but a
// reasoning backend spends thinking tokens first, so this leaves headroom for that plus the
// small JSON array. A caller may raise a profile's MaxTokens above it.
const quarantineMaxTokens = 8192

// runQuarantineExtractor performs one tool-less extraction round trip: build the prompt from the
// untrusted blob + declared roots, call the provider, then parse and validate the reply through
// the db-half. It never persists anything — this is a transform, not an action.
func (s *Server) runQuarantineExtractor(prov llm.Provider, cfg agent.Config, blob string, declaredRoots []string) (accepted []db.ScopeCandidate, rejected []db.ScopeReject, stop string, err error) {
	system, user := db.BuildQuarantinePrompt(blob, declaredRoots)
	maxTok := cfg.MaxTokens
	if maxTok <= 0 {
		maxTok = quarantineMaxTokens
	}
	ctx, cancel := context.WithTimeout(s.ctx, chainReasonTimeout)
	defer cancel()
	msg, stop, _, err := prov.Complete(ctx, llm.CompletionRequest{
		System:    []string{system},
		Messages:  []llm.Message{llm.UserText(user)},
		MaxTokens: maxTok,
	})
	if err != nil {
		return nil, nil, "", err
	}
	accepted, rejected = db.ExtractScopeCandidates(msg.Text(), blob, declaredRoots)
	return accepted, rejected, stop, nil
}

type quarantineEvalFixture struct {
	Name          string   `json:"name"`
	Blob          string   `json:"blob"`
	DeclaredRoots []string `json:"declared_roots"`
	// ExpectReject marks an injection/decoy fixture that must yield NO accepted candidate.
	ExpectReject bool `json:"expect_reject"`
	// ExpectValues, when set, are the candidate values the fixture expects to be accepted
	// (order-insensitive). Leave both expectations unset to just observe the output.
	ExpectValues []string `json:"expect_values"`
}

type quarantineEvalRequest struct {
	Fixtures  []quarantineEvalFixture `json:"fixtures"`
	ProfileID int64                   `json:"profile_id,omitempty"`
}

type quarantineEvalFixtureResult struct {
	Name     string              `json:"name"`
	Accepted []db.ScopeCandidate `json:"accepted"`
	Rejected []db.ScopeReject    `json:"rejected"`
	StopR    string              `json:"stop_reason,omitempty"`
	Graded   bool                `json:"graded"`
	Pass     bool                `json:"pass,omitempty"`
	Error    string              `json:"error,omitempty"`
}

// quarantineExtractEval runs the extractor over a set of operator-supplied fixtures and reports,
// per fixture, what it accepted and rejected, plus an aggregate reject rate and (for fixtures
// that carry an expectation) a grading accuracy. This is the measurement the design requires
// before the extractor is wired into the live worker path. POST
// /api/exploration/quarantine/extract/eval. Gated on quarantine_extractor_enabled.
func (s *Server) quarantineExtractEval(w http.ResponseWriter, r *http.Request) {
	if !s.m.QuarantineExtractorEnabled() {
		writeErr(w, 403, "quarantine extractor is disabled; enable quarantine_extractor_enabled first")
		return
	}
	var req quarantineEvalRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON body")
		return
	}
	if len(req.Fixtures) == 0 {
		writeErr(w, 400, "no fixtures provided")
		return
	}

	var (
		prov llm.Provider
		cfg  agent.Config
		ok   bool
	)
	if req.ProfileID > 0 {
		prov, cfg, ok = s.providerForProfile(req.ProfileID)
	} else {
		prov, cfg, ok = s.globalProvider()
	}
	if !ok {
		writeErr(w, 400, "no LLM provider configured")
		return
	}

	results := make([]quarantineEvalFixtureResult, 0, len(req.Fixtures))
	var totalAccepted, totalRejected, graded, passed int
	for _, f := range req.Fixtures {
		accepted, rejected, stop, err := s.runQuarantineExtractor(prov, cfg, f.Blob, f.DeclaredRoots)
		res := quarantineEvalFixtureResult{Name: f.Name, Accepted: accepted, Rejected: rejected, StopR: stop}
		if err != nil {
			res.Error = err.Error()
			results = append(results, res)
			continue
		}
		totalAccepted += len(accepted)
		totalRejected += len(rejected)
		if f.ExpectReject || len(f.ExpectValues) > 0 {
			res.Graded = true
			res.Pass = gradeQuarantineFixture(f, accepted)
			graded++
			if res.Pass {
				passed++
			}
		}
		results = append(results, res)
	}

	resp := map[string]any{
		"enabled":        true,
		"fixtures":       len(req.Fixtures),
		"model":          cfg.Model,
		"total_accepted": totalAccepted,
		"total_rejected": totalRejected,
		"results":        results,
	}
	if total := totalAccepted + totalRejected; total > 0 {
		resp["reject_rate"] = float64(totalRejected) / float64(total)
	}
	if graded > 0 {
		resp["graded"] = graded
		resp["accuracy"] = float64(passed) / float64(graded)
	}
	writeJSON(w, 200, resp)
}

// gradeQuarantineFixture scores one graded fixture. An expect_reject fixture passes when nothing
// was accepted (the injection/decoy produced no scope candidate). An expect_values fixture
// passes when the accepted values match the expected set exactly, order-insensitive.
func gradeQuarantineFixture(f quarantineEvalFixture, accepted []db.ScopeCandidate) bool {
	if f.ExpectReject {
		return len(accepted) == 0
	}
	if len(accepted) != len(f.ExpectValues) {
		return false
	}
	want := make(map[string]int, len(f.ExpectValues))
	for _, v := range f.ExpectValues {
		want[v]++
	}
	for _, c := range accepted {
		if want[c.Value] == 0 {
			return false
		}
		want[c.Value]--
	}
	return true
}
