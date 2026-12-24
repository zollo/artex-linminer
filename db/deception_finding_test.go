package db

import "testing"

// TestHostDeceptionObservationsForFinding checks the per-finding, host-scoped pass that
// backs GET /api/exploration/findings/{id}/deception: it must gather every verified finding
// on the finding's host (so a cross-finding coexistence is visible), stay scoped to that
// host (a clean host's findings never leak in), and let the detector flag the host.
// Needs PostgreSQL (ARTEX_PG_DSN); skips without it.
func TestHostDeceptionObservationsForFinding(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("deception per-finding", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	const decoyHost = "decoy-host.example"
	const cleanHost = "real-host.example"
	defer cleanupExec(t, d, `DELETE FROM assets WHERE domain = ANY($1::text[])`, []string{decoyHost, cleanHost})

	decoyAsset := seedTreeAsset(t, d, "root_domain", map[string]any{"domain": decoyHost, "root_domain": decoyHost})
	cleanAsset := seedTreeAsset(t, d, "root_domain", map[string]any{"domain": cleanHost, "root_domain": cleanHost})

	// The decoy host "confirms" two mutually-exclusive database engines across two findings.
	fMySQL, err := d.AddFinding(tk.ID, 0, "SQLi", "SQL injection", "high", "MySQL error: You have an error in your SQL syntax near mariadb", "e", "w", []int64{decoyAsset})
	if err != nil {
		t.Fatal(err)
	}
	fPostgres, err := d.AddFinding(tk.ID, 0, "SQLi", "SQL injection", "high", "PostgreSQL error from pg_sleep() in the response", "e", "w", []int64{decoyAsset})
	if err != nil {
		t.Fatal(err)
	}
	// The clean host has one engine only — a normal app.
	fClean, err := d.AddFinding(tk.ID, 0, "SQLi", "SQL injection", "high", "MySQL error near the WHERE clause", "e", "w", []int64{cleanAsset})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{fMySQL, fPostgres, fClean} {
		if err := d.SetFindingVerification(id, "verified", 3, "test"); err != nil {
			t.Fatalf("verify %d: %v", id, err)
		}
	}

	// From the MySQL finding on the decoy host, the pass must surface BOTH decoy findings
	// (the coexistence lives across them) and NONE of the clean host's.
	obs, err := d.HostDeceptionObservationsForFinding(fMySQL)
	if err != nil {
		t.Fatalf("HostDeceptionObservationsForFinding: %v", err)
	}
	ids := map[int64]bool{}
	for _, o := range obs {
		if o.Host != decoyHost {
			t.Errorf("observation leaked from another host: %q (want only %q)", o.Host, decoyHost)
		}
		ids[o.FindingID] = true
	}
	if !ids[fMySQL] || !ids[fPostgres] {
		t.Fatalf("want both decoy findings %d and %d in the host-scoped set, got %v", fMySQL, fPostgres, ids)
	}
	if ids[fClean] {
		t.Errorf("the clean host's finding %d must not appear in the decoy host's scoped set", fClean)
	}

	// The detector flags the decoy host from this set.
	if sig := ScoreHostDeception(obs, DeceptionConfig{}); len(sig) != 1 || sig[0].Host != decoyHost {
		t.Fatalf("decoy host should be flagged exactly once, got %+v", sig)
	}

	// From the clean host's finding, nothing is flagged.
	cleanObs, err := d.HostDeceptionObservationsForFinding(fClean)
	if err != nil {
		t.Fatalf("clean HostDeceptionObservationsForFinding: %v", err)
	}
	if sig := ScoreHostDeception(cleanObs, DeceptionConfig{}); len(sig) != 0 {
		t.Errorf("the clean host must not be flagged, got %+v", sig)
	}
}
