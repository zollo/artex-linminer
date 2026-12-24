-- Content-addressed block storage for llm_records payloads (Phase D of the
-- storage-efficiency design, docs/storage-efficiency-design.md). Default-OFF.
--
-- THE PROBLEM. An agent loop is a growing conversation: call N sends turns 1..N,
-- call N+1 sends turns 1..N+1. With each call's whole prompt stored inline, a task
-- with N calls stores ~N^2/2 copies of its own early turns — the measured cause of
-- average request size climbing 67 KB -> 369 KB as a task runs. llm_records is 95% of
-- the database for this reason.
--
-- THE FIX. Split each payload into content-defined chunks (db/cdc.go) and store each
-- DISTINCT chunk once, keyed by its sha256. A record then references an ordered array
-- of chunk hashes instead of carrying the bytes. The system prompt, tool schemas, and
-- every prior turn — re-sent on every call today — collapse to one stored copy.
--
-- DESIGN CHOICES THAT MAKE THIS SAFE ON A 150 GB AUDIT TABLE:
--  * Blocks are stored RAW and compressed by TOAST LZ4 (same codec as migration 0047),
--    so a payload reassembles in pure SQL (string_agg) — no application decompression,
--    and the archive/export paths keep working unchanged.
--  * Reassembly is byte-identical by construction (concatenation of the exact chunks).
--  * GC is MARK-AND-SWEEP, never refcount decrement: a block is deleted only when NO
--    record references it (gc_orphan query below). A missed dereference merely delays
--    reclaim; there is no code path that can drop a block a live record still needs.
--  * Reads ALWAYS fall back to the inline text column, so old rows, un-backfilled rows,
--    and rows written while the feature is off all read correctly. Writing in block form
--    is gated by the llm_block_dedup_enabled setting (default off); this migration only
--    adds the capacity, it moves no data.
--
-- Idempotent (IF NOT EXISTS / OR REPLACE), per the repo convention.

CREATE TABLE IF NOT EXISTS llm_blocks (
	hash  BYTEA PRIMARY KEY,  -- sha256 of the raw chunk
	bytes BYTEA NOT NULL      -- the exact chunk bytes (TOAST-compressed, see below)
);

-- Compress the block payload with LZ4 where the server supports it; degrade to the
-- default codec rather than failing the migration (same guard as 0047).
DO $$
BEGIN
	ALTER TABLE llm_blocks ALTER COLUMN bytes SET COMPRESSION lz4;
EXCEPTION
	WHEN feature_not_supported OR invalid_parameter_value THEN
		RAISE NOTICE 'lz4 TOAST compression unavailable; leaving llm_blocks.bytes on the default codec';
END $$;

-- Ordered chunk-hash references, one array per payload column. NULL = the payload is
-- stored inline in the matching text column (the default / un-migrated form).
ALTER TABLE llm_records
	ADD COLUMN IF NOT EXISTS request_body_blocks  BYTEA[],
	ADD COLUMN IF NOT EXISTS response_body_blocks BYTEA[],
	ADD COLUMN IF NOT EXISTS raw_request_blocks   BYTEA[],
	ADD COLUMN IF NOT EXISTS raw_response_blocks  BYTEA[];

-- GIN indexes power the mark-and-sweep GC's "is this block still referenced?" test
-- (b.hash = ANY(col)  <=>  col @> ARRAY[b.hash]) without scanning every record.
CREATE INDEX IF NOT EXISTS idx_llm_records_request_body_blocks  ON llm_records USING GIN (request_body_blocks);
CREATE INDEX IF NOT EXISTS idx_llm_records_response_body_blocks ON llm_records USING GIN (response_body_blocks);
CREATE INDEX IF NOT EXISTS idx_llm_records_raw_request_blocks   ON llm_records USING GIN (raw_request_blocks);
CREATE INDEX IF NOT EXISTS idx_llm_records_raw_response_blocks  ON llm_records USING GIN (raw_response_blocks);

-- llm_reassemble reconstructs a payload from its ordered chunk hashes: concatenate the
-- referenced block bytes in array order (ordinality carries order AND duplicate hashes)
-- and decode as UTF-8. Returns NULL for a NULL array, so a reader can
-- COALESCE(text_column, llm_reassemble(blocks_column)) and get the inline text for
-- un-migrated rows and the reassembled text for block-stored rows. STABLE + SQL so the
-- planner can inline it; used by both the record reader and the archive snapshot.
CREATE OR REPLACE FUNCTION llm_reassemble(blocks BYTEA[]) RETURNS TEXT AS $$
	SELECT CASE
		WHEN blocks IS NULL THEN NULL
		ELSE convert_from(
			(SELECT string_agg(b.bytes, ''::bytea ORDER BY u.ord)
			   FROM unnest(blocks) WITH ORDINALITY AS u(h, ord)
			   JOIN llm_blocks b ON b.hash = u.h),
			'UTF8')
	END
$$ LANGUAGE sql STABLE;
