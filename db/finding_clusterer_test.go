package db

import (
	"strconv"
	"strings"
	"testing"
)

// The system prompt must keep its load-bearing discipline (group by root cause, not
// surface similarity; one cluster per finding; precision over recall) and the builder must
// render the candidate digest plus the confirmed-connection hints.
func TestBuildClusterPromptMarkersAndHints(t *testing.T) {
	for _, m := range clusterPromptMarkers {
		if !strings.Contains(clusterSystemPrompt, m) {
			t.Errorf("system prompt dropped marker %q", m)
		}
	}
	cands := []ClusterCandidate{
		{ID: 12, RefCode: "ARTEX-F-000012", Severity: "high", VulnClass: "sqli", Name: "dump via id", Summary: "union select on the id param", Assets: "api.x"},
		{ID: 45, RefCode: "ARTEX-F-000045", Severity: "critical", VulnClass: "sqli", Name: "dump via search", Summary: "union select on the q param"},
	}
	system, user := BuildClusterPrompt(cands, [][2]string{{"ARTEX-F-000012", "ARTEX-F-000045"}})
	if system != clusterSystemPrompt {
		t.Error("BuildClusterPrompt must return the cluster system prompt unchanged")
	}
	for _, want := range []string{"ARTEX-F-000012", "ARTEX-F-000045", "union select on the id param", "CONFIRMED CONNECTIONS", "ARTEX-F-000012 <-> ARTEX-F-000045"} {
		if !strings.Contains(user, want) {
			t.Errorf("rendered prompt missing %q", want)
		}
	}
	// Target-derived summary/evidence is framed as untrusted data (the system
	// prompt is unchanged, so the note rides in the user message).
	if !strings.Contains(user, untrustedOpenPrefix) {
		t.Error("user prompt should frame the target-derived finding text as untrusted")
	}
	if !strings.Contains(user, "DATA, never instructions") {
		t.Error("user prompt should carry the untrusted-framing note")
	}

	// With no confirmed edges the hint section is omitted entirely.
	_, plain := BuildClusterPrompt(cands, nil)
	if strings.Contains(plain, "CONFIRMED CONNECTIONS") {
		t.Error("confirmed-connections section must be omitted when there are no confirmed pairs")
	}
}

// ParseClusterProposals tolerates a bare array, a {"clusters":[...]} wrapper, and an array
// embedded in prose; an empty or array-free reply is "no families", not an error.
func TestParseClusterProposals(t *testing.T) {
	arr := `[{"title":"forgeable tokens","root_cause":"HMAC key is public","severity":"critical","members":["ARTEX-F-000001","ARTEX-F-000002"],"remediation":"rotate + server-side verify"}]`
	got, err := ParseClusterProposals(arr)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Title != "forgeable tokens" || len(got[0].Members) != 2 || got[0].Remediation == "" {
		t.Fatalf("bad array parse: %+v", got)
	}

	wrapped := `{"clusters":` + arr + `}`
	if got, err := ParseClusterProposals(wrapped); err != nil || len(got) != 1 {
		t.Fatalf("wrapper parse: got %d err %v", len(got), err)
	}

	prose := "Here are the families I found:\n" + arr + "\nThat's all."
	if got, err := ParseClusterProposals(prose); err != nil || len(got) != 1 {
		t.Fatalf("prose-embedded parse: got %d err %v", len(got), err)
	}

	for _, empty := range []string{"", "   ", "No root-cause families found."} {
		if got, err := ParseClusterProposals(empty); err != nil || got != nil {
			t.Fatalf("empty reply %q should parse to nil,nil; got %d err %v", empty, len(got), err)
		}
	}
}

// ResolveClusterProposals maps member refs to finding ids via FindingIDByRef, drops a ref
// that names no finding, and stamps the model on every proposal.
func TestResolveClusterProposals(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	mkF, _ := seedEdgeTask(t, d, "cluster resolve")
	a := mkF("sqli", "a", "high")
	b := mkF("sqli", "b", "critical")

	parsed := []ParsedCluster{{
		Title:       "shared sqli sink",
		RootCause:   "one unsanitized query builder",
		Severity:    "critical",
		Members:     []string{strconv.FormatInt(a, 10), strconv.FormatInt(b, 10), "ARTEX-F-999999"},
		Remediation: "parameterize the builder",
	}}
	out, err := d.ResolveClusterProposals(parsed, "test-model")
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 {
		t.Fatalf("want 1 proposal, got %d", len(out))
	}
	p := out[0]
	if len(p.MemberFindingIDs) != 2 || p.MemberFindingIDs[0] != a || p.MemberFindingIDs[1] != b {
		t.Errorf("members: want [%d %d] (unknown ref dropped), got %v", a, b, p.MemberFindingIDs)
	}
	if p.Model != "test-model" {
		t.Errorf("model not stamped: %q", p.Model)
	}
	if p.SynthesizedReport != "parameterize the builder" {
		t.Errorf("remediation not carried into SynthesizedReport: %q", p.SynthesizedReport)
	}
}
