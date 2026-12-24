package agent

import (
	"context"
	"errors"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// Tier-3 quarantine extractor — worker wiring for the untrusted-data firewall
// (docs/untrusted-data-firewall-design.md, docs/quarantine-extractor-design.md). The typed
// interface and the deterministic validator live in db/quarantine_extractor.go; this is the
// thin provider-backed caller the worker injects into its ToolSet so network_access can
// validate a data-derived host against the evidence it was read from. The server-half eval
// endpoint (server/quarantine_extractor.go) measures the same transform over fixtures.

// quarantineMaxTokens is the default output budget for one extraction when the worker's
// profile sets no cap. The schema is tiny, but a reasoning backend spends thinking tokens
// first, so this leaves headroom for that plus the small JSON array.
const quarantineMaxTokens = 8192

// quarantineExtractTimeout bounds one extraction round trip. It sits in front of an action
// that already waits for operator approval, so a slow extractor never stalls the hot loop.
const quarantineExtractTimeout = 60 * time.Second

// SetQuarantine installs a per-run override of the quarantine_extractor_enabled gate. The
// server injects the stored setting each run; nil (unset) = off.
func (w *Worker) SetQuarantine(on bool) { w.quarantine = &on }

func (w *Worker) quarantineOn() bool { return w.quarantine != nil && *w.quarantine }

// extractScopeCandidates runs one tool-less quarantine extraction: build the (system, user)
// prompt from the untrusted blob plus the task's declared roots, call the provider with NO
// tools, then parse and validate the reply through the db-half. It never persists anything
// and never acts — it is a pure transform whose only output is the typed, validated
// candidates (plus rejects). The deterministic guarantee is db.ValidateScopeCandidate, not
// the extractor model's obedience: a prose injection in the blob cannot survive as prose,
// because anything that does not parse to a typed value is dropped and the relation is
// recomputed rather than trusted.
func extractScopeCandidates(ctx context.Context, prov llm.Provider, maxTok int, blob string, declaredRoots []string) (accepted []db.ScopeCandidate, rejected []db.ScopeReject, err error) {
	if prov == nil {
		return nil, nil, errors.New("quarantine extractor: no provider")
	}
	if maxTok <= 0 {
		maxTok = quarantineMaxTokens
	}
	system, user := db.BuildQuarantinePrompt(blob, declaredRoots)
	cctx, cancel := context.WithTimeout(ctx, quarantineExtractTimeout)
	defer cancel()
	msg, _, _, err := prov.Complete(cctx, llm.CompletionRequest{
		System:    []string{system},
		Messages:  []llm.Message{llm.UserText(user)},
		MaxTokens: maxTok,
	})
	if err != nil {
		return nil, nil, err
	}
	accepted, rejected = db.ExtractScopeCandidates(msg.Text(), blob, declaredRoots)
	return accepted, rejected, nil
}
