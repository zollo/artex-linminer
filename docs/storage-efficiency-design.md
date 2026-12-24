# Storage efficiency for the evidence corpus — dedup, compression, and obligation tiering

ARTEX is built on a premise that makes retention non-negotiable: **every verified finding is a
standing obligation** — it must stay retestable and keep its discovery context indefinitely, because
every issue is one that has to be fixed at some point. So the usual answer to a growing database —
age it out — is the wrong frame here. The problem is not that we keep too much; it is that we store
what we keep inefficiently. This document specifies how to cut the on-disk footprint 5–10× **without
losing a single finding, its proof, its retestability, or its reasoning trail.**

## Where the bytes are (measured 2026-12-23, live `:8787` box)

The database is 158 GB and the panel data volume is 160 GB. Two artifacts dominate; everything we are
actually obligated to keep is a rounding error beside them.

| Store | Size | What it is |
| --- | --- | --- |
| `llm_records` (in `pgdata`) | **150 GB** | every LLM call's prompt + response — the reasoning trail |
| `data/tasks/` (panel volume) | **112 GB** | per-task working directories: scratch, extracted rootfs, tool output |
| `data/{traffic,sessions,transcripts,exec-home}` | ~40 GB | captured traffic, session logs, transcripts |
| findings + `finding_retests` + `exploration_nodes` + `assets` + evidence | **< 1 GB** | the retest-critical corpus |

`llm_records` grows ~**11 GB/day** and is accelerating — not because call volume is rising, but because
average row size is. Sampled recent rows: `raw_request` averages **369 KB** and `request_body` **312 KB**,
versus **67 KB / 56 KB** when the table was characterized on 2026-12-17. That 5–6× growth in bytes-per-call
is the signature of the real problem (see Lever 2).

## The severability finding — what is load-bearing for retest

The single fact that makes aggressive efficiency safe: **retest does not read `llm_records`.**

Grepping every reader of the table, its only consumers are `db/task_archives.go` (the archive snapshot)
and `db/commands.go` `ListLLMRecords` (the operator's LLM-record browser). No retest, finding, or
evidence path reads it. A retest re-runs the exploit against the live target from the finding's own
proof (`finding_retests`, evidence blobs, traffic bindings, the PoC-replay path); it never replays the
LLM conversation that originally discovered the finding.

So `llm_records` is **observability, not a retest dependency.** We can compress and de-duplicate it as
hard as we like with zero risk to the obligation. The reasoning trail stays fully readable in the UI;
it just stops costing 150 GB.

## The model: tier storage by obligation

Rather than one retention policy over everything, classify every artifact into one of three tiers and
give each the policy its obligation actually demands.

- **Tier 1 — Evidence (keep forever, verbatim).** Findings, retest snapshots, the proof request/response
  to the *target*, exploration nodes, assets, WAFIR rules. This is the obligation. It is under 1 GB and
  grows slowly. Nothing in this design touches it except to make the boundary explicit.
- **Tier 2 — Reasoning trail (keep, store efficiently).** `llm_records`, transcripts, session logs. High
  value for audit and context, severable from retest. Target: dedup + strong compression, 5–15× smaller.
- **Tier 3 — Scratch (reproducible, discard or compress on task-terminal).** `data/tasks/` working
  directories, extracted rootfs trees, tool caches, downloaded corpora. Not evidence — the evidence has
  already been lifted into Tier 1. Keep what a finding references; drop or compress the rest.

The levers below implement Tiers 2 and 3. They are independent and shippable in any order; the ordering
given is bang-for-effort.

## Lever 1 — Strong compression on the payload columns

**Problem.** The four large `llm_records` columns (`request_body`, `response_body`, `raw_request`,
`raw_response`) are `text` with the default TOAST codec, **pglz** (`attcompression` is blank on all four).
pglz achieves roughly 2–3× on prompt/JSON text. zstd achieves 5–10× on the same content.

**Change.** Two options, not mutually exclusive:

1. **TOAST-level LZ4** (Postgres 14+): `ALTER TABLE llm_records ALTER COLUMN request_body SET COMPRESSION lz4`
   (and the other three). New rows compress with LZ4 — faster than pglz, similar-to-better ratio. Zero
   application change. This is the cheapest possible win and should ship first.
2. **Application-level zstd** (the bigger ratio): compress the payload in the recorder before the insert
   and decompress in the reader. This needs a format marker (store codec + a `bytea` column, or a
   one-byte prefix) and touches exactly two call sites: `InsertLLMRecord` and `ListLLMRecords`
   (`db/commands.go`), plus the archive snapshot/restore (`db/task_archives.go`,
   `db/task_archives_restore.go`). zstd at a low level (level 3) gets most of the ratio at negligible CPU.

**Impact.** LZ4 alone: existing 150 GB is unchanged until rewritten (see Backfill), new rows ~1.5–2×
smaller than pglz. App-side zstd: 4–6× on the payloads, and it stacks with Lever 2.

**Migration.** `0047_llm_records_compression.sql` sets the column codec (no rewrite — applies to new TOAST
values). The zstd variant is additive: a nullable `codec smallint` column, default 0 = plain/pglz, so old
rows read back unchanged.

## Lever 2 — Stop re-storing the shared conversation (the O(N²) fix)

**Problem — this is the dominant one.** An agent loop is a growing conversation. Call *N* sends turns
1…*N*; call *N+1* sends turns 1…*N+1*. Because each record stores the **entire prompt** inline, a task
with *N* calls stores roughly *N²/2* copies of its own early turns. That is why average request size
climbed 67 KB → 369 KB as tasks ran longer: most of each 369 KB is a re-copy of context already stored
in earlier rows of the same task. `RawRequest` additionally carries the full tool schemas on every call
(the `LLMRecord` doc comment notes `RequestBody` drops them) — a large, near-constant blob repeated
per call.

**Change — content-addressed message blocks.** Decompose each request into its constituent blocks
(system prompt, tool-schema set, each prior message/turn) and store each distinct block **once**, keyed
by its content hash. A record then references an ordered list of block hashes plus only the genuinely
new turn(s).

```
-- 0048_llm_blocks.sql
CREATE TABLE llm_blocks (
  hash   bytea PRIMARY KEY,          -- sha256 of the canonicalized block
  codec  smallint NOT NULL DEFAULT 0,-- 0 plain, 1 zstd
  bytes  bytea    NOT NULL,          -- the (compressed) block
  refcnt bigint   NOT NULL DEFAULT 0 -- for GC when a task is deleted
);
ALTER TABLE llm_records ADD COLUMN request_blocks bytea[];  -- ordered block hashes
-- request_body/raw_request become derivable: kept nullable for back-compat, dropped after backfill.
```

The recorder (`InsertLLMRecord`) splits the request, upserts each block
(`INSERT … ON CONFLICT (hash) DO UPDATE SET refcnt = refcnt+1`), and writes the hash list. The reader
(`ListLLMRecords`) reassembles the request by joining `request_blocks` → `llm_blocks` in order. The
operator UI is unchanged — it still shows the full prompt; the full prompt is just reconstructed on read
instead of stored per row.

**Impact.** The system prompt and tool schemas (tens of KB, repeated on every one of a task's calls)
collapse to one copy. Each conversation turn is stored once instead of once per subsequent call. For a
long-running task this is the difference between quadratic and linear — realistically **10×+** on
`llm_records`, and it flattens the growth curve so unbounded retention stops being unbounded cost.

**Cost.** This is the one lever with real engineering weight: a new table, a split/canonicalize step in
the recorder, a reassembly step in the reader, and refcount GC wired into `DeleteTaskCascade` and the
archive path. It is worth it — it is the structural fix, not a one-time reclaim.

## Lever 3 — Collapse the request double-store

`RawRequest` (untouched wire body, with tool schemas) and `RequestBody` (normalized view, tool schemas
and `tool_use` blocks dropped) overlap in their bulk: both carry the full message history. Once Lever 2
stores message blocks once, the remaining question is whether we need both *views*. Options, cheapest
first:

- Keep only `RawRequest` (the faithful wire record) and **derive** the normalized view on read for the
  UI, dropping the `request_body` column after backfill. Saves ~300 KB/row of overlap.
- Or keep only the normalized `request_body` and record a small, deduped tool-schema reference for the
  raw view, reconstructing `raw_request` on demand.

Either removes ~40% of the request-side bytes with no loss — one view is mechanically derivable from the
other plus the deduped tool-schema block. There is precedent for `raw_*` being optional: they were added
after the fact (empty on older rows) and the test suite already exercises dropping them
(`db/llm_records_migrate_test.go`).

## Lever 4 — Scratch GC for `data/tasks/` (the 112 GB)

**Problem.** Per-task working directories accumulate forever and are never collected. They hold
extracted rootfs trees (hard-linked zoneinfo etc.), tool output, downloaded corpora, and scratch — all
**reproducible**, none of it the finding evidence (which was already lifted into Tier 1 at report time).

**Change.** On task-terminal (the point `db/task_retention.go` already hooks for archive):

1. Identify the artifacts a finding actually references (evidence paths, PoC inputs) and keep those,
   compressed.
2. Discard the reproducible scaffolding (extracted rootfs, package caches, re-downloadable corpora).
3. zstd-compress whatever is retained (traffic captures and transcripts compress extremely well).

This is gated by the existing `task_retention_days` setting (currently off on the box) extended to cover
workspace scratch, not just the DB snapshot. Active tasks (currently 1, 5, 15) are never touched.

**Impact.** Most of the 112 GB is Tier 3. Keeping only referenced artifacts, compressed, should reclaim
the large majority while preserving everything a retest or audit needs.

## Backfilling the existing 150 GB safely

New-row changes do not shrink what is already stored. To reclaim the standing 150 GB **online, without a
world-stopping lock:**

- **Do not** `VACUUM FULL` the live table (it takes an ACCESS EXCLUSIVE lock for the whole rewrite).
  Prefer `pg_repack` (brief locks only) or a chunked rewrite.
- **Chunked re-encode.** Walk `llm_records` oldest-first in batches (e.g. by `id` range), re-encode each
  row into the new block/codec representation in a transaction, and let autovacuum reclaim. This is what
  the existing LLM-records reclaim feature (`LLMRecordsReclaimStatus`) should drive — extend it to
  re-encode rather than only delete-and-vacuum. Bounded, resumable, pausable, and it never holds a long
  lock.
- **Return space to the host.** Reclaim inside Postgres frees pages for reuse but the `Docker.raw` sparse
  file does not auto-shrink; a one-time Docker Desktop "Reclaim space" (VM TRIM) returns it to the Mac
  filesystem. Document this as the final step, not a surprise.

## Rollout

| Phase | Ships | Risk | Reclaims |
| --- | --- | --- | --- |
| **A** | Lever 1 TOAST-LZ4 codec on the four columns (`0047`) | trivial, new-rows only | slows growth now |
| **B** | Lever 4 scratch GC on task-terminal, behind `task_retention_days` | medium; never touches active tasks or referenced evidence | most of 112 GB |
| **C** | Lever 1 app-side zstd + Lever 3 double-store collapse (`codec` column) | low; two call sites + archive path | 4–6× on new payloads |
| **D** | Lever 2 content-addressed blocks (`0048`) + refcount GC | higher; the structural change | 10×+, flattens the curve |
| **E** | Backfill: extend the reclaim job to re-encode oldest-first; then VM TRIM | bounded/resumable | the standing 150 GB |

Phases A–C are independently valuable and low-risk; D is the one that makes unbounded retention
sustainable rather than merely cheaper.

## Verification

- A fixture task's reconstructed request (post-Lever-2 reassembly, post-codec decode) is **byte-identical**
  to what the recorder was handed — golden-file test over the split→store→reassemble round trip.
- Archive snapshot/restore (`db/task_archives_test.go`) round-trips a record through the new
  representation with no field loss.
- `refcnt` GC: deleting a task drops exactly the blocks no surviving record references, and never one that
  is still referenced (concurrency-safe decrement).
- The reclaim/backfill job is resumable: killed mid-run, it restarts without double-encoding or data loss,
  and reports progress via the existing reclaim-status surface.
- A retest of a pre-existing finding still passes end-to-end after its task's `llm_records` are re-encoded
  — proving the severability claim in practice, not just on paper.

## Explicit non-goals

- **Not deleting any finding, proof, retest, or reasoning trail.** This design changes representation, not
  retention. Age-out of Tier 1 is out of scope by definition.
- **Not changing what the operator sees.** The LLM-record browser still shows the full prompt and response;
  they are reconstructed on read.
- **Not touching the sandbox/egress posture** or the evidence/provenance path.
- **Not a schema redesign of findings or evidence** — Tier 1 is already small and is left as-is.
