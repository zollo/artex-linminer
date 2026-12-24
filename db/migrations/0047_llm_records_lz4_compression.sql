-- LZ4 TOAST compression for the llm_records payload columns (Phase A of the
-- storage-efficiency design, docs/storage-efficiency-design.md).
--
-- llm_records is by far the largest table — the LLM-call recorder, every call's
-- prompt and response. Its four large text columns (request_body, response_body,
-- raw_request, raw_response) hold highly compressible JSON/prompt text but used the
-- default TOAST codec, pglz, which manages only ~2-3x. LZ4 is faster and compresses
-- at least as well, so switching the codec shrinks every value compressed AFTER this
-- runs, with no application change.
--
-- Metadata-only and non-rewriting: SET COMPRESSION changes the codec for future
-- toasted values; existing rows keep their current pglz encoding until they are next
-- rewritten (e.g. by the Phase E backfill / reclaim re-encode). So this is instant and
-- safe on the live 150 GB table — it slows the growth, it does not reclaim the standing
-- data by itself.
--
-- Wrapped in a DO block with an exception handler so a PostgreSQL server built WITHOUT
-- --with-lz4 degrades to a logged NOTICE instead of a boot-time crash-loop (a published
-- migration that fails on apply bricks startup; see the migration-checksum rule). The
-- dev/prod image (PostgreSQL 16) has LZ4. Idempotent: re-running SET COMPRESSION to the
-- same codec is a no-op, matching the repo convention (replay tests re-apply migrations
-- over an already-migrated schema).
DO $$
BEGIN
	ALTER TABLE llm_records
		ALTER COLUMN request_body  SET COMPRESSION lz4,
		ALTER COLUMN response_body SET COMPRESSION lz4,
		ALTER COLUMN raw_request   SET COMPRESSION lz4,
		ALTER COLUMN raw_response  SET COMPRESSION lz4;
EXCEPTION
	WHEN feature_not_supported OR invalid_parameter_value THEN
		RAISE NOTICE 'lz4 TOAST compression unavailable on this server; leaving llm_records payload columns on the default codec';
END $$;
