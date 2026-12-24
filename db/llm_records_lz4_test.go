package db

import "testing"

// Phase A of the storage-efficiency design (docs/storage-efficiency-design.md):
// migration 0047 sets LZ4 TOAST compression on the four large llm_records payload
// columns. This verifies the codec is actually applied after migrations run.
//
// Needs PostgreSQL (ARTEX_PG_DSN); only safe against a throwaway Postgres, never
// the live DB. Skips cleanly when the server lacks LZ4 — there the migration
// deliberately no-ops (it degrades to the default codec rather than crash-looping),
// so there is nothing to assert.
func TestLLMRecordsPayloadColumnsUseLZ4(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	// Does this server support LZ4 at all? Probe with a temp table inside a
	// rolled-back transaction so nothing persists; skip if unsupported.
	tx, err := d.Begin()
	if err != nil {
		t.Fatalf("begin probe: %v", err)
	}
	_, probeErr := tx.Exec(`CREATE TEMP TABLE _lz4probe(x text COMPRESSION lz4)`)
	_ = tx.Rollback()
	if probeErr != nil {
		t.Skipf("server lacks LZ4 TOAST support, migration no-ops here: %v", probeErr)
	}

	for _, col := range []string{"request_body", "response_body", "raw_request", "raw_response"} {
		var codec string
		if err := d.QueryRow(
			`SELECT CASE attcompression
			          WHEN 'l' THEN 'lz4'
			          WHEN 'p' THEN 'pglz'
			          ELSE 'default'
			        END
			 FROM pg_attribute
			 WHERE attrelid = 'llm_records'::regclass AND attname = $1`, col).Scan(&codec); err != nil {
			t.Fatalf("inspect %s: %v", col, err)
		}
		if codec != "lz4" {
			t.Errorf("llm_records.%s compression = %s, want lz4", col, codec)
		}
	}
}
