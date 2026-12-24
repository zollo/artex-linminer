package db

import (
	"strings"
	"testing"
)

func findSignal(sigs []DeceptionSignal, host string) *DeceptionSignal {
	for i := range sigs {
		if sigs[i].Host == host {
			return &sigs[i]
		}
	}
	return nil
}

// A host whose verified findings confirm two mutually-exclusive database engines cannot be
// a real single backend — it is behaving like a decoy, and must be flagged with the
// engines as evidence.
func TestScoreHostDeceptionMutuallyExclusiveEngines(t *testing.T) {
	obs := []HostFindingObs{
		{Host: "decoy.example.com", FindingID: 1, RefCode: "ARTEX-F-000001", VulnClass: "SQL injection", Name: "sqli via id", Summary: "error: You have an error in your SQL syntax; MySQL server version"},
		{Host: "decoy.example.com", FindingID: 2, RefCode: "ARTEX-F-000002", VulnClass: "SQL injection", Name: "sqli via q", Summary: "PostgreSQL ERROR: syntax error at or near; pg_sleep triggered"},
		// A real host with one engine must not be flagged.
		{Host: "real.example.com", FindingID: 3, RefCode: "ARTEX-F-000003", VulnClass: "SQL injection", Name: "sqli", Summary: "MySQL error in query"},
	}
	sigs := ScoreHostDeception(obs, DeceptionConfig{})

	s := findSignal(sigs, "decoy.example.com")
	if s == nil {
		t.Fatal("the host confirming MySQL and Postgres should be flagged")
	}
	joined := strings.Join(append(s.Reasons, s.ExclusiveHits...), " | ")
	if !strings.Contains(joined, "mysql") || !strings.Contains(joined, "postgres") {
		t.Errorf("evidence should name both engines, got %q", joined)
	}
	if len(s.FindingIDs) != 2 {
		t.Errorf("both contributing findings should be carried, got %v", s.FindingIDs)
	}
	if findSignal(sigs, "real.example.com") != nil {
		t.Error("a host with a single engine must not be flagged")
	}
}

// Windows and Unix shell confirmations cannot both be true of one host.
func TestScoreHostDeceptionMutuallyExclusiveOS(t *testing.T) {
	obs := []HostFindingObs{
		{Host: "h", FindingID: 1, VulnClass: "command injection", Name: "rce", Summary: "read C:\\Windows\\win.ini via cmd.exe"},
		{Host: "h", FindingID: 2, VulnClass: "command injection", Name: "rce2", Summary: "dumped /etc/passwd showing uid=0(root)"},
	}
	sigs := ScoreHostDeception(obs, DeceptionConfig{})
	if s := findSignal(sigs, "h"); s == nil {
		t.Fatal("a host confirming both Windows and Unix should be flagged")
	}
}

// A host with several distinct, non-exclusive findings (a real rich app) must not be
// flagged — only a mutually-exclusive coexistence trips the signal. This guards the
// false-positive budget: breadth alone is not a decoy.
func TestScoreHostDeceptionDoesNotFlagRichRealHost(t *testing.T) {
	obs := []HostFindingObs{
		{Host: "ok", FindingID: 1, VulnClass: "SQL injection", Name: "sqli", Summary: "MySQL error"},
		{Host: "ok", FindingID: 2, VulnClass: "cross-site scripting", Name: "xss", Summary: "reflected"},
		{Host: "ok", FindingID: 3, VulnClass: "IDOR", Name: "idor", Summary: "object reference"},
		{Host: "ok", FindingID: 4, VulnClass: "SSRF", Name: "ssrf", Summary: "internal fetch"},
	}
	if sigs := ScoreHostDeception(obs, DeceptionConfig{}); len(sigs) != 0 {
		t.Errorf("a rich real host (one engine, many classes) must not be flagged, got %+v", sigs)
	}
}

// Raising MinExclusiveMembers lets an operator require a stronger coincidence before
// flagging; two engines then no longer trips it.
func TestScoreHostDeceptionConfigurableThreshold(t *testing.T) {
	obs := []HostFindingObs{
		{Host: "h", FindingID: 1, VulnClass: "sqli", Name: "a", Summary: "MySQL error"},
		{Host: "h", FindingID: 2, VulnClass: "sqli", Name: "b", Summary: "PostgreSQL error"},
	}
	if sigs := ScoreHostDeception(obs, DeceptionConfig{MinExclusiveMembers: 3}); len(sigs) != 0 {
		t.Errorf("two engines should not trip a threshold of 3, got %+v", sigs)
	}
}

// The detector is pure and host-scoped: an empty host key is dropped, and a clean corpus
// yields no signals.
func TestScoreHostDeceptionCleanAndEmpty(t *testing.T) {
	if sigs := ScoreHostDeception(nil, DeceptionConfig{}); len(sigs) != 0 {
		t.Errorf("nil input should yield no signals, got %+v", sigs)
	}
	obs := []HostFindingObs{
		{Host: "", FindingID: 1, VulnClass: "SQL injection", Name: "sqli", Summary: "MySQL and PostgreSQL"},
	}
	if sigs := ScoreHostDeception(obs, DeceptionConfig{}); len(sigs) != 0 {
		t.Errorf("an empty host key must be dropped, got %+v", sigs)
	}
}
