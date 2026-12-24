package db

// Content-addressed block storage for llm_records payloads — the reclaim-time side of
// Phases D+E of the storage-efficiency design (docs/storage-efficiency-design.md).
//
// Deliberately NOT on the write hot path. The recorder (llmrec) keeps writing payloads
// inline as text, exactly as before; a background pass (DedupLLMRecordsBatch) converts
// aged inline rows into content-defined blocks, and the reader reassembles transparently
// (COALESCE(text_column, llm_reassemble(blocks_column))). Keeping the transform off the
// recorder means an LLM call is never slowed or risked by block logic, and the feature
// can be enabled, paused, or rolled back by simply running or not running the pass.
//
// Safety model: a block is content-addressed (sha256) and immutable; GC is mark-and-sweep
// (GCOrphanLLMBlocks deletes only blocks no record references), so there is no code path
// that can drop a block a live record still needs. Reassembly is byte-identical.

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
)

// storeBlocks splits payload into content-defined chunks, ensures each distinct chunk is
// present in llm_blocks (content-addressed, so a chunk an earlier call already stored —
// the shared conversation prefix — is not written again), and returns the ordered array
// of chunk hashes to record. An empty payload returns (nil, nil): the caller leaves the
// block column NULL. All distinct blocks go in one multi-row INSERT to bound the cost.
func storeBlocks(tx *sql.Tx, payload string) ([][]byte, error) {
	if payload == "" {
		return nil, nil
	}
	chunks := cdcChunk([]byte(payload))
	hashes := make([][]byte, len(chunks))
	seen := make(map[string]struct{}, len(chunks))
	var distinctHashes, distinctBytes [][]byte
	for i, c := range chunks {
		sum := sha256.Sum256(c)
		h := sum[:]
		hashes[i] = h
		key := string(h)
		if _, ok := seen[key]; !ok {
			seen[key] = struct{}{}
			cp := make([]byte, len(c))
			copy(cp, c)
			distinctHashes = append(distinctHashes, h)
			distinctBytes = append(distinctBytes, cp)
		}
	}
	// Upsert the distinct blocks; duplicates across records collapse via the PK conflict.
	if _, err := tx.Exec(
		`INSERT INTO llm_blocks(hash, bytes)
		 SELECT u.h, u.b FROM unnest($1::bytea[], $2::bytea[]) AS u(h, b)
		 ON CONFLICT (hash) DO NOTHING`, distinctHashes, distinctBytes); err != nil {
		return nil, fmt.Errorf("store blocks: %w", err)
	}
	return hashes, nil
}

// inlineRow is one llm_records row still carrying inline payload text.
type inlineRow struct {
	id                                         int64
	requestBody, responseBody, rawReq, rawResp sql.NullString
}

// DedupLLMRecordsBatch converts up to batch of the oldest llm_records rows that still
// carry inline payload text (and are older than olderThanMinutes) into block form: each
// payload is chunked into content-addressed blocks, the row's block-reference arrays are
// set, and the inline text columns are nulled. Returns the number of rows converted.
//
// Per-row transaction so locks and WAL stay small (the retention/reclaim ethos: many
// small commits, never one giant lock over the whole table). A row is a candidate only
// while it has non-null inline text, so a converted row (all text nulled) is never picked
// again and the pass is naturally resumable. olderThanMinutes avoids touching a live
// task's most recent calls, which may still be actively read.
func (d *DB) DedupLLMRecordsBatch(olderThanMinutes, batch int) (int, error) {
	if batch < 1 {
		return 0, nil
	}
	if olderThanMinutes < 0 {
		olderThanMinutes = 0
	}
	rows, err := d.Query(`
SELECT id, request_body, response_body, raw_request, raw_response
  FROM llm_records
 WHERE (request_body IS NOT NULL OR response_body IS NOT NULL
        OR raw_request IS NOT NULL OR raw_response IS NOT NULL)
   AND ts < now() - make_interval(mins => $1)
 ORDER BY ts
 LIMIT $2`, olderThanMinutes, batch)
	if err != nil {
		return 0, err
	}
	var candidates []inlineRow
	for rows.Next() {
		var r inlineRow
		if err := rows.Scan(&r.id, &r.requestBody, &r.responseBody, &r.rawReq, &r.rawResp); err != nil {
			rows.Close()
			return 0, err
		}
		candidates = append(candidates, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	converted := 0
	for _, r := range candidates {
		if err := d.dedupOneRecord(r); err != nil {
			return converted, err
		}
		converted++
	}
	return converted, nil
}

func (d *DB) dedupOneRecord(r inlineRow) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // rolled back unless Commit succeeds

	reqB, err := storeBlocks(tx, r.requestBody.String)
	if err != nil {
		return err
	}
	respB, err := storeBlocks(tx, r.responseBody.String)
	if err != nil {
		return err
	}
	rawReqB, err := storeBlocks(tx, r.rawReq.String)
	if err != nil {
		return err
	}
	rawRespB, err := storeBlocks(tx, r.rawResp.String)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`
UPDATE llm_records SET
  request_body = NULL,  request_body_blocks  = $2,
  response_body = NULL, response_body_blocks = $3,
  raw_request = NULL,   raw_request_blocks   = $4,
  raw_response = NULL,  raw_response_blocks  = $5
 WHERE id = $1`, r.id, reqB, respB, rawReqB, rawRespB); err != nil {
		return err
	}
	return tx.Commit()
}

// GCOrphanLLMBlocks deletes up to batch blocks that no llm_records row references through
// any of its four block-reference arrays (the GIN indexes make the reference test cheap).
// Mark-and-sweep: a block is removed only once genuinely unreferenced, so a block a live
// record still needs can never be collected. Returns rows deleted. Runs after a prune or
// a task delete has orphaned blocks; bounded per call so it drains in small commits.
func (d *DB) GCOrphanLLMBlocks(batch int) (int64, error) {
	if batch < 1 {
		return 0, nil
	}
	res, err := d.Exec(`
DELETE FROM llm_blocks b
 WHERE b.hash IN (
   SELECT hash FROM llm_blocks
    WHERE NOT EXISTS (SELECT 1 FROM llm_records r WHERE r.request_body_blocks  @> ARRAY[hash])
      AND NOT EXISTS (SELECT 1 FROM llm_records r WHERE r.response_body_blocks @> ARRAY[hash])
      AND NOT EXISTS (SELECT 1 FROM llm_records r WHERE r.raw_request_blocks   @> ARRAY[hash])
      AND NOT EXISTS (SELECT 1 FROM llm_records r WHERE r.raw_response_blocks  @> ARRAY[hash])
    LIMIT $1
 )`, batch)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// LLMBlocksSize returns the total on-disk size of the llm_blocks table (heap + TOAST +
// indexes) in bytes, for the reclaim UI's before/after accounting.
func (d *DB) LLMBlocksSize() (int64, error) {
	var n int64
	err := d.QueryRow(`SELECT pg_total_relation_size('llm_blocks')`).Scan(&n)
	return n, err
}
