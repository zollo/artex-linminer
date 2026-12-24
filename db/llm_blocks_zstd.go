package db

// App-side zstd codec for the content-addressed block store — Phase C of the storage-
// efficiency design (docs/storage-efficiency-design.md). Phase D stored each distinct
// payload chunk once, raw, and leaned on TOAST LZ4 so a payload reassembles in pure SQL.
// zstd gets a further ~1.4-1.6x over LZ4 on prompt/JSON text, but Postgres has no zstd
// TOAST codec, so the compression and decompression live here, in the application.
//
// SAFETY — every Phase-D invariant is preserved (see migration 0050):
//   - Content-addressing is on the RAW chunk (sha256 of plaintext), never the compressed
//     bytes, so a chunk is the same block whatever its codec: dedup and the mark-and-sweep
//     GC (which match on hash references) are untouched.
//   - The recorder and the Phase-D dedup write path are NOT changed — new blocks are still
//     born raw (codec 0). Only CompressLLMBlocksBatch (gated by the opt-in
//     llm_block_zstd_enabled setting) ever writes codec 1, and only when zstd is strictly
//     smaller, so a block is never inflated.
//   - Reassembly here is codec-aware and byte-identical to the SQL path for codec-0 blocks.

import (
	"bytes"
	"database/sql"
	"fmt"

	"github.com/klauspost/compress/zstd"
)

// Block codecs: how llm_blocks.bytes is physically stored.
const (
	blockCodecRaw  = 0 // raw chunk bytes (LZ4-TOAST compressed by Postgres)
	blockCodecZstd = 1 // zstd-compressed chunk bytes (decoded by the application)
)

// llmBlockZstdMinBytes is the smallest (logical) block the compaction pass bothers to
// zstd-compress. Below it, frame overhead dominates and the win is noise, so the block
// stays raw. Blocks this size are essentially always prompt/JSON text, which zstd shrinks.
const llmBlockZstdMinBytes = 256

// Package zstd codec, built once. EncodeAll/DecodeAll on an encoder/decoder created with a
// nil destination are safe for concurrent use (each guards an internal pool). Level 3
// (SpeedDefault) is the design's pick — most of the ratio at negligible CPU — and this runs
// off the write path regardless.
var (
	blockZstdEncoder *zstd.Encoder
	blockZstdDecoder *zstd.Decoder
)

func init() {
	blockZstdEncoder, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	blockZstdDecoder, _ = zstd.NewReader(nil)
}

// compressBlockBytes zstd-compresses a raw chunk. decompressBlockBytes is its inverse.
func compressBlockBytes(raw []byte) []byte {
	return blockZstdEncoder.EncodeAll(raw, make([]byte, 0, len(raw)/2))
}

func decompressBlockBytes(z []byte) ([]byte, error) {
	return blockZstdDecoder.DecodeAll(z, nil)
}

// decodeBlock returns the raw chunk bytes for a stored block given its codec.
func decodeBlock(codec int, stored []byte) ([]byte, error) {
	switch codec {
	case blockCodecRaw:
		return stored, nil
	case blockCodecZstd:
		return decompressBlockBytes(stored)
	default:
		return nil, fmt.Errorf("llm_blocks: unknown codec %d", codec)
	}
}

// blockColumns is the whitelist of llm_records block-reference columns. reassembleRecordColumn
// interpolates the column name into SQL, so it MUST come from this set, never from input.
var blockColumns = map[string]struct{}{
	"request_body_blocks":  {},
	"response_body_blocks": {},
	"raw_request_blocks":   {},
	"raw_response_blocks":  {},
}

// blockQuerier is the read surface reassembly needs — satisfied by *DB and *sql.Tx.
type blockQuerier interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

// reassembleRecordColumn reconstructs one block-stored payload of one record, decoding each
// referenced block per its codec and concatenating in array order. It is the codec-aware
// counterpart of the SQL llm_reassemble(): for an all-raw (codec 0) column it returns
// byte-identical text, and it additionally handles zstd (codec 1) blocks, which SQL cannot
// decode. The unnest happens server-side so only scalar (codec, bytes) rows cross the wire —
// the driver never has to decode a bytea[] into Go. An inner join (like llm_reassemble) means
// a missing block drops its position, matching the existing reader's behavior exactly.
//
// blockCol must be one of blockColumns (it is interpolated into the query); callers pass a
// constant. An empty result (no referenced blocks) yields "".
func reassembleRecordColumn(q blockQuerier, id int64, blockCol string) (string, error) {
	if _, ok := blockColumns[blockCol]; !ok {
		return "", fmt.Errorf("llm_blocks: refusing to reassemble unknown column %q", blockCol)
	}
	rows, err := q.Query(fmt.Sprintf(`
SELECT b.codec, b.bytes
  FROM llm_records r
  CROSS JOIN LATERAL unnest(r.%s) WITH ORDINALITY AS u(h, ord)
  JOIN llm_blocks b ON b.hash = u.h
 WHERE r.id = $1
 ORDER BY u.ord`, blockCol), id)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var buf bytes.Buffer
	for rows.Next() {
		var codec int
		var stored []byte
		if err := rows.Scan(&codec, &stored); err != nil {
			return "", err
		}
		raw, err := decodeBlock(codec, stored)
		if err != nil {
			return "", err
		}
		buf.Write(raw)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// CompressLLMBlocksBatch zstd-compresses up to batch raw (codec 0) blocks whose logical size
// is worth it, in hash order starting after afterHash. It returns how many it scanned, how
// many it actually compressed (zstd was strictly smaller), and the last hash it looked at —
// the caller threads that back as afterHash to advance a cursor across the table within a
// sweep. scanned < batch means no candidates remain past the cursor (caught up).
//
// Only codec-0 blocks are touched and each UPDATE is guarded `WHERE hash=$ AND codec=0`, so
// the pass is idempotent and resumable: a block already converted (now codec 1) is never
// re-selected, and a crash mid-sweep simply resumes from the cursor next time. A block whose
// zstd form is not smaller is left raw (never inflated); such blocks are rare on this text
// corpus and are the only ones a later full sweep may re-examine. Per-row autocommit keeps
// locks and WAL small, matching the reclaim ethos of the other storage passes.
func (d *DB) CompressLLMBlocksBatch(afterHash []byte, batch int) (scanned, compressed int, lastHash []byte, err error) {
	if batch < 1 {
		return 0, 0, afterHash, nil
	}
	var after any
	if len(afterHash) > 0 {
		after = afterHash
	}
	rows, err := d.Query(`
SELECT hash, bytes
  FROM llm_blocks
 WHERE codec = 0
   AND octet_length(bytes) >= $1
   AND ($2::bytea IS NULL OR hash > $2)
 ORDER BY hash
 LIMIT $3`, llmBlockZstdMinBytes, after, batch)
	if err != nil {
		return 0, 0, afterHash, err
	}
	type cand struct {
		hash []byte
		raw  []byte
	}
	var cands []cand
	for rows.Next() {
		var h, raw []byte
		if err := rows.Scan(&h, &raw); err != nil {
			rows.Close()
			return scanned, compressed, lastHash, err
		}
		cands = append(cands, cand{hash: h, raw: raw})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return scanned, compressed, lastHash, err
	}
	rows.Close()

	lastHash = afterHash
	for _, c := range cands {
		scanned++
		lastHash = c.hash
		z := compressBlockBytes(c.raw)
		if len(z) >= len(c.raw) {
			continue // zstd did not help; leave the block raw
		}
		if _, err := d.Exec(
			`UPDATE llm_blocks SET bytes = $1, codec = $2 WHERE hash = $3 AND codec = 0`,
			z, blockCodecZstd, c.hash); err != nil {
			return scanned, compressed, lastHash, err
		}
		compressed++
	}
	return scanned, compressed, lastHash, nil
}

// LLMBlocksCodecCounts returns how many blocks are stored raw vs zstd — for the reclaim
// accounting surface and tests. A zero/zero result means the block store is empty or the
// zstd pass has not run.
func (d *DB) LLMBlocksCodecCounts() (raw, zstd int64, err error) {
	err = d.QueryRow(`
SELECT
  COUNT(*) FILTER (WHERE codec = 0),
  COUNT(*) FILTER (WHERE codec = 1)
FROM llm_blocks`).Scan(&raw, &zstd)
	return raw, zstd, err
}

// taskReferencesZstdBlocks reports whether any llm_record of the task references a zstd
// (codec 1) block. The archive snapshot uses it to decide between its unchanged pure-SQL
// path (no zstd blocks — always true when the feature is off) and the codec-aware Go path.
func taskReferencesZstdBlocks(q interface {
	QueryRow(query string, args ...any) *sql.Row
}, taskID string) (bool, error) {
	var exists bool
	err := q.QueryRow(`
SELECT EXISTS (
  SELECT 1
    FROM llm_records r
   WHERE COALESCE(r.task_id,'') = $1
     AND EXISTS (
       SELECT 1 FROM llm_blocks b
        WHERE b.codec = 1
          AND (b.hash = ANY(r.request_body_blocks)
            OR b.hash = ANY(r.response_body_blocks)
            OR b.hash = ANY(r.raw_request_blocks)
            OR b.hash = ANY(r.raw_response_blocks))))`, taskID).Scan(&exists)
	return exists, err
}
