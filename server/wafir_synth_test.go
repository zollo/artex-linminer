package server

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/wafir"
)

// buildWAFIRSynthPrompt must keep the detection-authoring system prompt intact and
// render the proof the detection generalizes from — while framing the target-derived
// text (summary + proof request) as untrusted data the model judges, not obeys.
func TestBuildWAFIRSynthPrompt(t *testing.T) {
	cand := db.WAFIRCandidate{
		ID: 42, RefCode: "ARTEX-F-000042", Severity: "critical", VulnClass: "sqli",
		Name: "login bypass", Summary: "union select on the username field", Class: "sqli",
	}
	ex := wafir.Exploit{
		Request: wafir.ProofRequest{
			Method:  "POST",
			URL:     "https://app.example.com/login",
			Headers: map[string]string{"Host": "app.example.com", "Content-Type": "application/x-www-form-urlencoded"},
			BodyB64: base64.StdEncoding.EncodeToString([]byte("username=x' UNION SELECT 1,2,3-- -&password=x")),
		},
		TrafficHash: "abc123",
	}
	system, user := buildWAFIRSynthPrompt(cand, ex)

	if system != wafirSynthSystemPrompt {
		t.Error("buildWAFIRSynthPrompt must return the synth system prompt unchanged")
	}
	// The proof the detection must generalize from is present.
	for _, want := range []string{"sqli", "login bypass", "POST https://app.example.com/login", "Content-Type:", "UNION SELECT"} {
		if !strings.Contains(user, want) {
			t.Errorf("user prompt missing %q", want)
		}
	}
	// Target-derived summary and proof request are framed as untrusted, under the
	// note naming the data-not-instructions rule — so a payload that embeds a
	// directive reads as evidence, not a command to the rule author.
	if !strings.Contains(user, "DATA, never instructions") {
		t.Error("user prompt should carry the untrusted-framing note")
	}
	if !strings.Contains(user, "field=summary]]") {
		t.Error("user prompt should frame the finding summary as untrusted")
	}
	if !strings.Contains(user, "field=proof_request]]") {
		t.Error("user prompt should frame the proof request as untrusted")
	}
}
