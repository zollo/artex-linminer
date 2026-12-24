package db

import (
	"fmt"
	"strings"
	"testing"
)

// insertLLMRow seeds one record with the given bodies and returns its id.
func insertLLMRow(t *testing.T, d *DB, session, reqBody, respBody, rawReq, rawResp string) int64 {
	t.Helper()
	if err := d.InsertLLMRecord(&LLMRecord{
		Model: "m", SessionID: session, Status: "ok",
		RequestBody: reqBody, ResponseBody: respBody, RawRequest: rawReq, RawResponse: rawResp,
	}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	var id int64
	if err := d.QueryRow(`SELECT id FROM llm_records WHERE session_id=$1 ORDER BY id DESC LIMIT 1`, session).Scan(&id); err != nil {
		t.Fatalf("id lookup: %v", err)
	}
	return id
}

// The non-negotiable property: a payload converted to blocks reads back byte-for-byte,
// including multi-byte UTF-8 (llm_reassemble decodes the concatenation as UTF-8). After
// conversion the inline text is nulled and the block arrays are set.
func TestLLMBlockDedupRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	req := strings.Repeat(`{"role":"user","content":"probe ☃ é 你好"}`+"\n", 4000) // ~160 KB, many chunks, multi-byte
	resp := strings.Repeat("response-body-line\n", 3000)
	rawReq := strings.Repeat(`{"system":"you are a tool","tools":[...]}`+"\n", 5000)
	rawResp := strings.Repeat("data: {\"delta\":\"x\"}\n", 2000)
	id := insertLLMRow(t, d, fmt.Sprintf("rt-%d", id0()), req, resp, rawReq, rawResp)

	// Drain the backlog so our just-inserted (newest-ts) row is converted even when the
	// full suite has left older candidate rows ahead of it (the pass is oldest-first).
	drainDedup(t, d)

	// Inline text is gone, block arrays are present.
	var inlineLeft int
	if err := d.QueryRow(`SELECT count(*) FROM llm_records
		WHERE id=$1 AND (request_body IS NOT NULL OR response_body IS NOT NULL
		                 OR raw_request IS NOT NULL OR raw_response IS NOT NULL)`, id).Scan(&inlineLeft); err != nil {
		t.Fatalf("inline check: %v", err)
	}
	if inlineLeft != 0 {
		t.Errorf("inline text still present after dedup")
	}

	got, err := d.GetLLMRecord(id)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.RequestBody != req {
		t.Errorf("request_body round trip mismatch (got %d bytes want %d)", len(got.RequestBody), len(req))
	}
	if got.ResponseBody != resp || got.RawRequest != rawReq || got.RawResponse != rawResp {
		t.Errorf("response/raw round trip mismatch")
	}
}

// The payoff: two records whose requests share a long prefix (call N and call N+1 of a
// task) store the shared chunks once, so the block count is far below the naive total.
func TestLLMBlockDedupSharesChunks(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	prefix := strings.Repeat(`{"turn":"shared conversation history line"}`+"\n", 8000) // ~320 KB
	grown := prefix + strings.Repeat(`{"turn":"one more turn"}`+"\n", 400)

	s := id0()
	idA := insertLLMRow(t, d, fmt.Sprintf("share-a-%d", s), prefix, "", "", "")
	idB := insertLLMRow(t, d, fmt.Sprintf("share-b-%d", s), grown, "", "", "")
	drainDedup(t, d) // convert our rows regardless of any suite backlog ahead of them

	// Measure the blocks referenced by THESE two rows (not a global count delta, which the
	// rest of the suite perturbs): the shared prefix must be stored once, so the distinct
	// block count across both rows is far below the naive per-row sum.
	var distinct int64
	if err := d.QueryRow(`
		SELECT count(DISTINCT h) FROM (
		  SELECT unnest(request_body_blocks) AS h FROM llm_records WHERE id IN ($1, $2)
		) t`, idA, idB).Scan(&distinct); err != nil {
		t.Fatalf("distinct block count: %v", err)
	}
	chunksPrefix := len(cdcChunk([]byte(prefix)))
	chunksGrown := len(cdcChunk([]byte(grown)))
	// Without dedup we'd reference chunksPrefix+chunksGrown distinct blocks; with it, the
	// shared prefix collapses to one copy, so distinct must be well under the naive sum.
	if distinct >= int64(chunksPrefix+chunksGrown) {
		t.Errorf("no dedup: %d distinct blocks across the two rows, naive total %d", distinct, chunksPrefix+chunksGrown)
	}
	if distinct < int64(chunksPrefix) {
		t.Errorf("suspiciously few blocks: %d distinct, prefix alone is %d chunks", distinct, chunksPrefix)
	}
}

// GC removes only blocks no record references. A referenced block survives; once the
// referencing record is deleted, the block becomes collectable.
func TestLLMBlockGCOnlyOrphans(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	task := fmt.Sprintf("gc-task-%d", id0())
	if err := d.InsertLLMRecord(&LLMRecord{Model: "m", SessionID: task, TaskID: task, Status: "ok",
		RequestBody: strings.Repeat("unique-gc-content-line\n", 3000)}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	drainDedup(t, d) // ensure this task's row is converted even behind a suite backlog

	// A GC now must NOT drop this task's still-referenced blocks.
	if _, err := d.GCOrphanLLMBlocks(100000); err != nil {
		t.Fatalf("gc: %v", err)
	}
	var refd int
	if err := d.QueryRow(`SELECT count(*) FROM llm_records WHERE task_id=$1 AND request_body_blocks IS NOT NULL`, task).Scan(&refd); err != nil {
		t.Fatalf("ref check: %v", err)
	}
	if refd != 1 {
		t.Fatalf("expected the deduped record intact, got %d", refd)
	}
	got, err := d.GetLLMRecord(recordID(t, d, task))
	if err != nil || !strings.HasPrefix(got.RequestBody, "unique-gc-content-line") {
		t.Fatalf("referenced blocks were lost: err=%v body=%q", err, truncate(got))
	}

	// Delete the record, then GC must reclaim its now-orphaned blocks.
	beforeOrphan := blockCount(t, d)
	if _, err := d.DeleteLLMRecords(task); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := d.GCOrphanLLMBlocks(100000); err != nil {
		t.Fatalf("gc 2: %v", err)
	}
	if after := blockCount(t, d); after >= beforeOrphan {
		t.Errorf("orphaned blocks not reclaimed: before=%d after=%d", beforeOrphan, after)
	}
}

// drainDedup converts every eligible inline row to block form, so a test's own rows are
// deduped regardless of how many older candidate rows the rest of the suite left ahead of
// them (the pass is oldest-ts-first). Capped so a bug can't spin forever.
func drainDedup(t *testing.T, d *DB) {
	t.Helper()
	for i := 0; i < 1000; i++ {
		n, err := d.DedupLLMRecordsBatch(0, 1000)
		if err != nil {
			t.Fatalf("dedup: %v", err)
		}
		if n == 0 {
			return
		}
	}
	t.Fatalf("dedup did not drain within the cap")
}

func blockCount(t *testing.T, d *DB) int64 {
	t.Helper()
	var n int64
	if err := d.QueryRow(`SELECT count(*) FROM llm_blocks`).Scan(&n); err != nil {
		t.Fatalf("block count: %v", err)
	}
	return n
}

func recordID(t *testing.T, d *DB, task string) int64 {
	t.Helper()
	var id int64
	if err := d.QueryRow(`SELECT id FROM llm_records WHERE task_id=$1 ORDER BY id DESC LIMIT 1`, task).Scan(&id); err != nil {
		t.Fatalf("record id: %v", err)
	}
	return id
}

func truncate(r *LLMRecord) string {
	if r == nil {
		return "<nil>"
	}
	if len(r.RequestBody) > 40 {
		return r.RequestBody[:40]
	}
	return r.RequestBody
}

// id0 returns a process-unique-ish suffix so parallel/repeated runs don't collide on
// session/task keys.
var idSeq int64

func id0() int64 {
	idSeq++
	return idSeq
}
