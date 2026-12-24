package db

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

// uniqueContentToken returns a token unique across separate `go test` runs as well as within
// one (id0 resets per process, so it alone is not enough): the persisted test DB would
// otherwise hold blocks from a prior run with identical content, already compacted to codec 1,
// leaving a compaction pass nothing fresh to do. A nanosecond clock plus id0 disambiguates.
func uniqueContentToken() int64 { return time.Now().UnixNano()*1000 + id0() }

// compactAllBlocks zstd-compacts every eligible raw block, draining the cursor the way the
// sweeper does. Returns how many blocks it actually compressed. Capped so a bug can't spin.
func compactAllBlocks(t *testing.T, d *DB) int {
	t.Helper()
	var cursor []byte
	compressed := 0
	for i := 0; i < 1000; i++ {
		scanned, c, last, err := d.CompressLLMBlocksBatch(cursor, 1000)
		if err != nil {
			t.Fatalf("compact: %v", err)
		}
		compressed += c
		cursor = last
		if scanned < 1000 {
			return compressed
		}
	}
	t.Fatalf("compaction did not drain within the cap")
	return compressed
}

// Pure (no Postgres): the codec round-trips bytes exactly, and an unknown codec is rejected
// rather than returning garbage.
func TestBlockZstdCodecUnit(t *testing.T) {
	for _, raw := range [][]byte{
		nil,
		[]byte(""),
		[]byte("short"),
		[]byte(strings.Repeat(`{"turn":"history ☃ é 你好"}`+"\n", 2000)),
		bytes.Repeat([]byte{0x00, 0x01, 0x02, 0xff, 0xfe}, 5000), // binary, non-UTF8
	} {
		z := compressBlockBytes(raw)
		back, err := decompressBlockBytes(z)
		if err != nil {
			t.Fatalf("decompress: %v", err)
		}
		if !bytes.Equal(back, raw) {
			t.Fatalf("zstd round trip mismatch for %d bytes", len(raw))
		}
		got, err := decodeBlock(blockCodecZstd, z)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("decodeBlock zstd = %q, %v", got, err)
		}
		if got, err := decodeBlock(blockCodecRaw, raw); err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("decodeBlock raw = %q, %v", got, err)
		}
	}
	if _, err := decodeBlock(99, []byte("x")); err == nil {
		t.Fatal("unknown codec must error")
	}
}

// The non-negotiable property: a payload stored as zstd (codec 1) blocks reads back
// byte-for-byte, including multi-byte UTF-8, and at least one block actually became zstd.
func TestLLMBlockZstdRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	u := uniqueContentToken()                                                                       // fresh codec-0 blocks each run (persisted test DB)
	req := strings.Repeat(fmt.Sprintf(`{"role":"user","content":"probe-%d ☃ é 你好"}`, u)+"\n", 4000) // ~160 KB, multi-byte
	resp := strings.Repeat(fmt.Sprintf("response-body-line-%d\n", u), 3000)
	rawReq := strings.Repeat(fmt.Sprintf(`{"system":"you are a tool-%d","tools":[...]}`, u)+"\n", 5000)
	rawResp := strings.Repeat(fmt.Sprintf("data: {\"delta\":\"x-%d\"}\n", u), 2000)
	id := insertLLMRow(t, d, fmt.Sprintf("zstd-rt-%d", u), req, resp, rawReq, rawResp)

	drainDedup(t, d)                 // inline -> raw blocks
	if compactAllBlocks(t, d) == 0 { // raw blocks -> zstd
		t.Fatal("no blocks were compacted; expected the large payloads to compress")
	}

	// At least one block the record references is now codec 1.
	var zstdRefd int
	if err := d.QueryRow(`
		SELECT count(*) FROM llm_blocks b
		 WHERE b.codec = 1 AND EXISTS (
		   SELECT 1 FROM llm_records r WHERE r.id=$1 AND (
		     b.hash = ANY(r.request_body_blocks) OR b.hash = ANY(r.response_body_blocks)
		     OR b.hash = ANY(r.raw_request_blocks) OR b.hash = ANY(r.raw_response_blocks)))`, id).
		Scan(&zstdRefd); err != nil {
		t.Fatalf("zstd ref check: %v", err)
	}
	if zstdRefd == 0 {
		t.Fatal("record references no zstd block after compaction")
	}

	got, err := d.GetLLMRecord(id)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.RequestBody != req || got.ResponseBody != resp || got.RawRequest != rawReq || got.RawResponse != rawResp {
		t.Errorf("payload round trip mismatch after zstd compaction")
	}
}

// The compaction pass is idempotent and resumable: a second full pass compresses nothing
// (every eligible block is already codec 1), and never inflates a block (each stored zstd
// block is strictly smaller than the raw chunk it decodes to).
func TestLLMBlockZstdIdempotentAndNeverInflates(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	u := uniqueContentToken()
	body := strings.Repeat(fmt.Sprintf(`{"turn":"shared conversation history line %d"}`, u)+"\n", 9000)
	id := insertLLMRow(t, d, fmt.Sprintf("zstd-idem-%d", u), body, "", "", "")
	drainDedup(t, d)

	first := compactAllBlocks(t, d)
	if first == 0 {
		t.Fatal("first pass compacted nothing")
	}
	if second := compactAllBlocks(t, d); second != 0 {
		t.Fatalf("second pass compacted %d blocks; expected 0 (idempotent)", second)
	}

	// Every zstd block this record references decodes to strictly more bytes than it stores.
	rows, err := d.Query(`
		SELECT octet_length(b.bytes), b.bytes FROM llm_blocks b
		 WHERE b.codec = 1 AND EXISTS (
		   SELECT 1 FROM llm_records r WHERE r.id=$1 AND b.hash = ANY(r.request_body_blocks))`, id)
	if err != nil {
		t.Fatalf("size query: %v", err)
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var stored int
		var raw []byte
		if err := rows.Scan(&stored, &raw); err != nil {
			t.Fatalf("scan: %v", err)
		}
		decoded, err := decompressBlockBytes(raw)
		if err != nil {
			t.Fatalf("decompress: %v", err)
		}
		if stored >= len(decoded) {
			t.Errorf("block inflated: stored %d >= decoded %d", stored, len(decoded))
		}
		seen++
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	if seen == 0 {
		t.Fatal("no zstd blocks to check")
	}
}

// GC is codec-agnostic (it matches on the raw-content hash, unchanged by zstd): a referenced
// zstd block survives GC and the record still reads back; once the record is deleted the block
// becomes collectable.
func TestLLMBlockGCAfterZstd(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	u := uniqueContentToken()
	task := fmt.Sprintf("zstd-gc-%d", u)
	body := strings.Repeat(fmt.Sprintf("unique-zstd-gc-content-line-%d\n", u), 4000)
	if err := d.InsertLLMRecord(&LLMRecord{Model: "m", SessionID: task, TaskID: task, Status: "ok", RequestBody: body}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	drainDedup(t, d)
	if compactAllBlocks(t, d) == 0 {
		t.Fatal("expected blocks to compact")
	}

	if _, err := d.GCOrphanLLMBlocks(100000); err != nil {
		t.Fatalf("gc: %v", err)
	}
	got, err := d.GetLLMRecord(recordID(t, d, task))
	if err != nil || got.RequestBody != body {
		t.Fatalf("referenced zstd blocks lost after GC: err=%v len=%d want=%d", err, len(got.RequestBody), len(body))
	}

	before := blockCount(t, d)
	if _, err := d.DeleteLLMRecords(task); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := d.GCOrphanLLMBlocks(100000); err != nil {
		t.Fatalf("gc 2: %v", err)
	}
	if after := blockCount(t, d); after >= before {
		t.Errorf("orphaned zstd blocks not reclaimed: before=%d after=%d", before, after)
	}
}

// The archive is byte-for-byte identical whether a task's payloads are stored as raw or zstd
// blocks: the codec-aware streaming path reproduces exactly what the pure-SQL path produced.
func TestArchiveLLMRecordsCodecParity(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}

	task, err := d.CreateTaskWithOptions("zstd archive parity", "snapshot identical under both codecs", TaskCreateOptions{Name: "parity task"})
	if err != nil {
		t.Fatal(err)
	}
	taskStr := fmt.Sprint(task.ID)
	defer func() {
		_, _ = d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, taskStr)
		_ = d.DeleteTask(task.ID)
	}()

	// A record with one inline-eligible payload plus a large one, and one empty payload, so the
	// parity check covers inline text, block reassembly, AND the JSON-null (empty) case.
	u := uniqueContentToken()
	rawReq := strings.Repeat(fmt.Sprintf(`{"system":"tools-%d","msg":"turn ☃ 你好"}`, u)+"\n", 6000)
	reqBody := strings.Repeat(fmt.Sprintf("normalized-view-line-%d\n", u), 3000)
	if err := d.InsertLLMRecord(&LLMRecord{
		TaskID: taskStr, Model: "archive-model", SessionID: "parity-session", Status: "ok",
		RequestBody: reqBody, RawRequest: rawReq, // response_body / raw_response left empty -> NULL
	}); err != nil {
		t.Fatal(err)
	}
	drainDedup(t, d) // -> raw blocks

	var rawBuf bytes.Buffer
	if _, err := d.SnapshotTaskArchiveWithLLMRecords(task.ID, &rawBuf); err != nil {
		t.Fatalf("snapshot (raw blocks): %v", err)
	}

	// Sanity: before compaction the task references no zstd block; after, it does.
	if ref, err := taskReferencesZstdBlocks(d, taskStr); err != nil || ref {
		t.Fatalf("unexpected zstd reference before compaction: %v, %v", ref, err)
	}
	if compactAllBlocks(t, d) == 0 {
		t.Fatal("expected blocks to compact")
	}
	if ref, err := taskReferencesZstdBlocks(d, taskStr); err != nil || !ref {
		t.Fatalf("expected a zstd reference after compaction: %v, %v", ref, err)
	}

	var zBuf bytes.Buffer
	if _, err := d.SnapshotTaskArchiveWithLLMRecords(task.ID, &zBuf); err != nil {
		t.Fatalf("snapshot (zstd blocks): %v", err)
	}

	if !bytes.Equal(rawBuf.Bytes(), zBuf.Bytes()) {
		t.Fatalf("archive ndjson differs between raw and zstd block storage:\n raw=%q\nzstd=%q", rawBuf.String(), zBuf.String())
	}
	if rawBuf.Len() == 0 {
		t.Fatal("empty archive stream")
	}
}
