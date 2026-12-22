# ARTEX HTTP API Integration Guide

This guide is for teams who host ARTEX in an isolated environment and drive it
**API-first** from their own tooling and workflows, across the whole engagement
lifecycle: start tests, watch them run, read and export findings, trigger and
read retests, and walk attack paths.

It documents the **real** routes as registered in
[`server/server.go`](../server/server.go) (each one is a
`s.handle(mux, "<METHOD> /api/...", perm.<X>, s.<handler>)` line), cross-referenced
against the typed frontend client [`web/src/lib/api.ts`](../web/src/lib/api.ts),
which is the most faithful human-readable map of each endpoint's purpose and its
request/response shapes. The browser UI is a client of exactly these routes — there
is no hidden control plane.

> [`docs/openapi.yaml`](./openapi.yaml) is the OpenAPI 3.0 description of every
> route: parameters, bodies, responses and permissions. It is generated from the
> handlers (`go run ./cmd/openapi-gen`) and tests fail when it is out of date. This
> guide explains how the operations fit together. See
> [`docs/api-gaps.md`](./api-gaps.md) for a full headless-integration gap analysis.

---

## 1. Conventions

- **Base path:** every route is under `/api`. In a reverse-proxy deploy the Go
  backend serves both the UI and the API on one port, so `https://<host>/api/...`
  is the only thing integrators need to reach (the raw backend port, `7878` by
  default, need not be exposed).
- **Content type:** request and response bodies are JSON unless noted (exports,
  uploads, and SSE streams differ). Send `Content-Type: application/json` on any
  request with a JSON body.
- **IDs:** task ids and finding ids are passed as path segments. `finding_id` /
  `task_id` are positive integers; findings also carry a stable human reference
  `ref_code` of the form `ARTEX-F-000123`.
- **Timestamps:** RFC3339 strings, often with a parallel `*_unix` seconds field.
- **Errors:** non-2xx responses carry `{"error": "<message>"}`. The frontend
  surfaces that string directly. Status codes used by the auth/permission layer
  are described below.
- **Empty success:** some mutating endpoints answer `204 No Content`.

### Permission levels

Every route is registered with one of three permission levels
([`server/perm/perm.go`](../server/perm/perm.go), enforced in
[`server/routes.go`](../server/routes.go) `requirePerm`):

| Level | Meaning | Failure |
| --- | --- | --- |
| `Public` | No session required (sign-in, health, readiness, OIDC). | — |
| `Authenticated` | Valid session bearer token required. | `401 Unauthorized` |
| `Manager` | Valid session **and** the user's role must be `manager` (user admin, OIDC/SSO config, LLM-record reclaim). | `401` without a session, `403 Forbidden` with the wrong role |

A route that is reachable by pattern but has no recorded permission answers
`403` by design — there is no unauthenticated surface beyond the `Public` routes.

---

## 2. Authentication for machine clients

ARTEX uses **bearer-token** auth. A token is a signed session JWT (HS256). The
frontend stores it as `localStorage["artex_token"]` and sends it on every request
as `Authorization: Bearer <token>` (see
[`web/src/lib/api-fetch.ts`](../web/src/lib/api-fetch.ts)). Machine clients do the
same — hold the token in your secret store and set the header on every call.

### Endpoints (`/api/auth/*`, all `Public`)

| Method & path | Purpose | Request | Response |
| --- | --- | --- | --- |
| `GET /api/auth/status` | Is the instance initialized? Is SSO on/enforced? | — | `{ "initialized": bool, "sso_enabled": bool, "sso_enforced": bool }` |
| `POST /api/auth/init` | First-run: set the initial password using the one-time setup token. | `{ "password": "...", "setup_token": "..." }` | `{ "token": "<jwt>" }` |
| `POST /api/auth/login` | Exchange credentials for a token. | `{ "username": "...", "password": "..." }` | `{ "token": "<jwt>" }` |
| `POST /api/auth/change-password` | Rotate the current user's password (invalidates existing tokens for that user). | `{ "old_password": "...", "new_password": "..." }` | `{ "ok": true }` |
| `POST /api/auth/logout` | Revoke the current session (deletes its session row). | — (bearer header) | `204` |
| `GET /api/auth/me` | Authoritative current identity + role (role is read fresh, never cached in the token). | — (bearer header) | `{ "id", "username", "display_name", "email", "role" }` |
| `GET /api/auth/oidc/start`, `GET /api/auth/oidc/callback` | Browser OIDC/SSO sign-in flow. | — | redirect flow |

### Token lifetime, refresh, and revocation

- **Lifetime:** tokens are valid for **7 days** from issue (`jwtTTL = 7 * 24h` in
  [`server/auth.go`](../server/auth.go)). The `exp` claim is enforced on every
  request.
- **No refresh endpoint.** There is no refresh-token or renew call. A long-running
  machine client must **re-authenticate with `POST /api/auth/login`** before (or on
  the first `401` after) the 7-day expiry, and swap in the new token.
- **Revocation:** each token is backed by a server-side session row. `logout`
  deletes it; `change-password` bumps the user's password version so older tokens
  stop verifying; a manager can revoke a specific session via
  `DELETE /api/users/{id}/sessions/{sid}`. Revoked/expired tokens then answer `401`.
- **401 handling:** treat any `401` (except on `/api/auth/login`, where `401` means
  bad credentials) as "session gone" → re-login and retry.
- **Rate limiting:** `POST /api/auth/login` and `POST /api/auth/change-password`
  are rate-limited and answer **`429`** with a retry-after message when tripped.
  Don't hammer `login` in a reconnect loop; back off.

### curl: obtain and use a token

```bash
# 1. Log in (store the token securely; do not echo it in CI logs)
TOKEN=$(curl -sS -X POST https://<host>/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"<user>","password":"<password>"}' | jq -r .token)

# 2. Use it
curl -sS https://<host>/api/auth/me \
  -H "Authorization: Bearer $TOKEN" | jq
```

### MCP alternative

For IDE / MCP-client integration there is a first-party stdio MCP server,
`cmd/artex-mcp-server` (see [`docs/MCP_SERVER.md`](./MCP_SERVER.md)). It wraps this
same HTTP API with `ARTEX_URL` + `ARTEX_TOKEN` and exposes read tools plus
`artex_create_task` and `artex_start_finding_retest`. Approval-gated actions are
intentionally **not** exposed over MCP.

---

## 3. Tasks (tests)

A **task** is one test/engagement run. The autonomous engine explores the target,
registers findings, and stops on goal completion or timeout.

### Core endpoints

| Method & path | Purpose |
| --- | --- |
| `GET /api/tasks` | List tasks (optional `?company=<id>`). Returns `{ tasks: Task[], active }`. Not paginated. |
| `POST /api/tasks` | Create (and queue) a task. Returns the created `Task`. |
| `GET /api/tasks/{id}` | Full task record incl. live status, severity finding counts, planner state. |
| `PATCH /api/tasks/{id}` | Update metadata (`name`, `pinned`, `target_gate`, `turbo`). |
| `POST /api/tasks/{id}/control` | `{ "action": "pause" | "resume" | "resume_planning" }`. |
| `POST /api/tasks/control/batch` | `{ "task_ids": [...], "action": "pause" | "resume" }`. |
| `POST /api/tasks/{id}/extend` | `{ "seconds": N }` — add runtime to a task's deadline. |
| `POST /api/tasks/{id}/retarget` | Re-point / re-scope a running task. |
| `GET /api/tasks/{id}/outcome` | Terminal outcome summary. |
| `GET /api/tasks/{id}/goals`, `POST`, `PATCH /{gid}`, `DELETE /{gid}` | Manage goals (adding/editing a goal revives a finished task). |
| `GET /api/tasks/{id}/scope`, `POST`, `DELETE /{sid}` | Task network scope — the operator-approved egress allowlist (critical under sandbox `required`, see §8). |
| `GET /api/tasks/{id}/credentials`, `POST`, `DELETE /{cid}` | Test accounts the agent may use. |
| `DELETE /api/tasks/{id}` | Delete a task (body is `DeleteTaskOptions`). |

Lifecycle-adjacent reads: `GET /api/tasks/{id}/egress` (enforced allowlist + recent
egress decisions), `/coverage`, `/coverage/frontier`, `/coverage-graph`,
`/lessons`, `/intercept-rules`, `/target-pins`. Archival:
`POST /api/tasks/{id}/archive`, `GET /api/task-archives`,
`POST /api/task-archives/{id}/restore`.

### `POST /api/tasks` request body

Field names are the JSON keys the backend reads (the TS client camelCases its
inputs). Only `description` and `goal` are essential.

| JSON key | Type | Notes |
| --- | --- | --- |
| `description` | string | What/where to test (free text). **Required.** |
| `goal` | string | The objective the engine works toward. **Required.** |
| `name` | string | Optional display name (empty = untitled). |
| `category_id` | int/null | Optional task category. |
| `company_ids` | int[] | Associate company scopes; their assets join the task. |
| `source_task_ids` | string[] | Related tasks inherited as read-only context. |
| `llm_profile_ids` | int[] | Ordered LLM failover chain; empty = default profile. |
| `llm_rotate` | bool | Rotate across the profile chain. |
| `timeout_seconds` | int | `0` = backend default. |
| `seed_first_intent` | bool | Seed an initial exploration intent immediately. |
| `plan_heartbeat_seconds` | int | `0` = backend default (600s). |
| `task_mode` | `"goal"` \| `"coverage"` | Omit = `goal`. `coverage` is frontier/Active-SLAM mode. |
| `coverage_enabled` | bool | Compute/show asset coverage (default on). |
| `coverage_profile` | string | Built-in coverage profile name (coverage mode only). |
| `intercept_rules` | object[] | Task-level asset interception rules. |
| `credentials` | object[] | Test accounts (`{ username, password, ... }`; empty password = agent generates & records it). |
| `target_gate` | bool | Target-approval gate. **Omit** for the default (on for scoped tasks); `false` = explicit opt-out. |
| `turbo` | bool | Omit = off. Turbo auto-accepts this task's approvals (block rules and network controls still apply). |

The response is a `Task` object; `task.id` (a string) is the handle for everything
that follows. `task.status` is one of
`created | queued | running | paused | done | failed | timeout`, and
`task.findings` carries `{ critical, high, medium, low }` live counts.

> **Target gate / Turbo:** with `target_gate` on (the default for scoped tasks),
> the engine pauses for operator approval before hitting new network targets. A
> fully headless run either pre-approves scope (`POST /api/tasks/{id}/scope`) and
> handles the intercept queue (§7), or sets `turbo: true`. Under sandbox `required`,
> scope approval is still required for egress even in Turbo (see §8).

---

## 4. Watching a task run

Two ways to follow progress: **poll** or **stream (SSE)**.

### Poll

- `GET /api/tasks/{id}` — status, severity counts, `planning` state.
- `GET /api/exploration/activity?task={id}&since={cursor}&limit=N` — the activity
  feed; returns `{ items: Activity[], cursor }`. Pass the returned `cursor` back as
  `since` to page forward.
- `GET /api/exploration/findings?task={id}` — findings so far (see §5).
- `GET /api/stats`, `GET /api/exploration/tokens?task={id}` — throughput / token
  burn.

### Stream (SSE)

SSE endpoints emit `text/event-stream`. Because `EventSource` cannot set an
`Authorization` header, ARTEX's own client uses a fetch-based reader
([`web/src/lib/sse.ts`](../web/src/lib/sse.ts)); a machine client does the same —
send `Authorization: Bearer <token>` and `Accept: text/event-stream`.

| Stream | Scope |
| --- | --- |
| `GET /api/exploration/activity/stream?task={id}` | Per-task live activity. Each frame is `id: <seq>\ndata: <activityDTO JSON>`. |
| `GET /api/logs/stream?since=0` | Server logs. |
| `GET /api/side-questions/{requestID}/events` | The answer to one side question. |
| `GET /api/browser/stream` | The shared browser's status and frames. |

The activity stream is **resumable**: it emits an SSE `id:` line per event, and on
reconnect you send `Last-Event-ID: <id>` (or `?since=<id>`) to resume exactly where
you dropped — the backend replays the DB backlog after that cursor before tailing
live. This makes a poll-free integration viable for watching one task.

```bash
# Follow a task's activity feed as SSE (resumable via Last-Event-ID)
curl -sS -N https://<host>/api/exploration/activity/stream?task=$TASK \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Accept: text/event-stream'
```

---

## 5. Findings

Findings are first-class, cross-task objects (the standalone findings table). A
finding carries `finding_id` (the row-id handle for mutations), `ref_code`,
`vulnclass`, `severity` (`critical|high|medium|low`), triage `status`, an
automated `verification_status`, `summary`, `evidence`, optional `report`
(Markdown, detail endpoint only), bound `assets`, and its most recent retest
outcome (`last_retest_verdict`). See `Finding` in
[`web/src/lib/types.ts`](../web/src/lib/types.ts).

`status` ∈ `pending | in_progress | confirmed | resolved | fixed |
false_positive | ignored | duplicate | risk_accepted`.

### Read

| Method & path | Purpose |
| --- | --- |
| `GET /api/exploration/findings?task={id}` | Flat list for a task (`?company={id}` also). |
| `GET /api/exploration/findings?page=N&limit=M&...` | Server-paginated page (`FindingsPage`: `items, total, page, page_size`). Supports rich filter params (severity, status, vulnclass, verification, etc.). |
| `GET /api/exploration/findings/groups?...` | Findings grouped by task. |
| `GET /api/exploration/findings/stats?company={id}` | Severity tiles / counts. |
| `GET /api/exploration/findings/{id}` | One finding, full detail (`?context_task={id}`). |
| `GET /api/exploration/findings/{id}/lineage` | How the finding was derived. |
| `GET /api/exploration/findings/{id}/attack-path` | This finding's attack path. |
| `GET /api/exploration/findings/{id}/traffic` | Bound HTTP evidence. |
| `GET /api/exploration/findings/remediation` | Remediation worklist (findings with guidance). |

### Mutate / triage

| Method & path | Purpose |
| --- | --- |
| `PATCH /api/exploration/findings/{id}` | Update fields (status, report_state, affected_party, etc.). |
| `POST /api/exploration/findings/bulk-status` | Bulk triage status change. |
| `POST /api/exploration/findings/bulk-report-state` | Bulk report-stage change. |
| `POST /api/exploration/findings/bulk-affected-party` | Bulk owner classification. |
| `POST /api/exploration/findings/bulk-delete` | Bulk delete. |
| `DELETE /api/exploration/findings/{id}` | Delete one finding (and its source node). |
| `POST /api/exploration/findings/dedupe` | Collapse cross-task duplicates. |
| `POST /api/exploration/findings/{id}/deepen` | Ask the engine to dig deeper on a finding. |

### Export & import

- `GET /api/exploration/findings/export?format={md-single|md-zip|csv|json}&scope={filtered|all|selected}`
  — downloads a file (honours `Content-Disposition`). `scope=selected` takes
  `&ids=<comma-separated finding_ids>`; `scope=filtered` takes the same filter
  params as the list; `scope=all` ignores filters. **This is the bulk
  machine-readable export (use `format=json`).**
- `POST /api/exploration/findings/import` — multipart upload (repeatable `file`
  field) of exported "Vulnerability Findings Summary Report" markdown from another
  ARTEX instance; optional `company_id`. Creates a **new** holder task and returns
  `ImportFindingsResult` (`task_id`, `imported`, `skipped`, `rejected`, `warnings`).
  Import covers the findings summary; attack-paths/remediation are not re-imported.

```bash
# Export all findings as JSON
curl -sS "https://<host>/api/exploration/findings/export?format=json&scope=all" \
  -H "Authorization: Bearer $TOKEN" -o findings.json
```

### Push on finding events (notifications)

ARTEX can **push** on finding events rather than requiring you to poll findings.
Configure a notification channel and it delivers on `finding_created` and
`finding_status_changed` (see [`notify/notify.go`](../notify/notify.go)):

| Method & path | Purpose |
| --- | --- |
| `GET /api/notify/meta` | Channel kinds available on this instance, enablement, stats. |
| `GET /api/notify/channels`, `POST`, `PATCH /{id}`, `DELETE /{id}` | Manage channels (each has a `kind`, `mode: realtime|digest`, a `filter`, and `rate_per_min`). |
| `POST /api/notify/channels/{id}/test` | Send a test delivery. |
| `GET /api/notify/deliveries`, `POST /api/notify/deliveries/{id}/retry` | Delivery history + retry. |

Channel kinds (and their required secret keys) are reported by `/api/notify/meta`
— the frontend hardcodes no channel knowledge. This is an **outbound** push for
findings; there is no generic webhook for arbitrary task-lifecycle events (see
`docs/api-gaps.md`).

---

## 6. Retests

A retest re-verifies a specific finding and produces a **verdict**. Retests are
always anchored to the original finding and run through a concurrency-gated queue.
The verdict is `reproduced` (still vulnerable), `fixed`, or `inconclusive`; the
`kind` is `agentic` (the LLM retester ran) or `replay` (cheap byte-replay tier).

| Method & path | Purpose |
| --- | --- |
| `POST /api/exploration/findings/{id}/retests` | Start a retest for one finding. Body `{ "notes": "..." }`. Returns `{ retest, created, skipped? }` (`skipped:"remediated"` when the finding is already fixed/resolved and is never retested). |
| `GET /api/exploration/findings/{id}/retests` | All retests for a finding → `{ retests: FindingRetest[] }`. |
| `GET /api/exploration/findings/retests/active` | Active (pending/running) retests across findings. |
| `GET /api/exploration/retests?page=N&limit=M&scope=&sort=&dir=&hide_verdicts=` | Global paginated retest list (`RetestsPage`: `items, total, queue, metrics`). |
| `POST /api/exploration/findings/retests/batch` | Launch retests for many findings: `{ "finding_ids": [...], "notes": "..." }` → `BatchRetestResponse` (per-finding `outcome`, plus a tracked `batch_id`). |
| `POST /api/exploration/findings/retests/resolve` | Read-only preview: resolve a pasted blob of finding references to ids before launching. |
| `GET /api/exploration/retests/batches`, `DELETE /{id}` | Tracked batch management. |
| `POST /api/exploration/retests/pause` / `resume` / `cancel-pending` | Queue controls. |
| `POST /api/exploration/findings/{id}/retest-chain` | Retest a finding together with its dependency chain. |

`FindingRetest`: `status` ∈ `pending | running | completed | failed | stopped`;
`verdict` ∈ `"" | reproduced | fixed | inconclusive`; plus `kind`, `summary`,
`evidence`, `error`, and timestamps. **Poll `status` until it is `completed`
(or `failed`/`stopped`), then read `verdict`.**

---

## 7. Attack paths & finding-graph intelligence

| Method & path | Purpose |
| --- | --- |
| `GET /api/exploration/attack-path/paths` | Enumerated end-to-end attack paths across the finding-link graph (`AttackPathReport`: `paths`, `keystones`, `truncated`). |
| `POST /api/exploration/attack-path/infer` | Backfill heuristic finding-link edges from the exploration DAG (idempotent). |
| `POST /api/exploration/attack-path/infer-llm` | LLM chain inference. |
| `POST /api/exploration/edges/adjudicate` | Run one LLM adjudication pass over heuristic edges (opt-in; gated on `edge_adjudication_enabled`). |
| `GET /api/exploration/edges/adjudications` | Edges beside the judge's verdict (`confirmed|refuted|revised`). |
| `POST /api/exploration/findings/cluster` | Root-cause clustering pass (opt-in; `root_cause_clustering_enabled`). |
| `GET /api/exploration/clusters`, `PATCH /{id}`, `POST /{id}/synthesize` | Cluster read / vet / synthesize. |
| `GET /api/exploration/wafir`, `POST /wafir/generate`, `.../findings/{id}/wafir` | WAFIR virtual-patch (WAF rule) generation from proven exploits (opt-in `wafir_enabled`). |

The edge-adjudication, clustering, and WAFIR features are **opt-in and default-off**;
enable them via settings before the generate/adjudicate endpoints do real work.

### Operator intercept queue (for gated headless runs)

When `target_gate` is on (or under sandbox `required`), the engine parks actions
awaiting human approval. To clear them programmatically:

| Method & path | Purpose |
| --- | --- |
| `GET /api/intercept/pending` | Actions awaiting decision. |
| `POST /api/intercept/pending/{id}/decide` | Approve/deny one. |
| `POST /api/intercept/pending/batch-decide` | Approve/deny many. |
| `GET /api/intercept/history` | Past decisions. |

> Approval is a privileged, deliberately human-in-the-loop control. Automating it
> defeats the safety gate — do it only in environments where that is an accepted
> policy. The MCP server does **not** expose approval for this reason.

---

## 8. Isolated-hosting notes

- **Sandbox modes** (`ARTEX_SANDBOX`, see [`docs/SANDBOX.md`](./SANDBOX.md)):
  `required` (default) runs each task's commands in a disposable per-task worker
  container behind a deny-by-default egress proxy; `off` explicitly degrades
  isolation and runs on the host. **`ARTEX_SANDBOX=required` needs a native Linux
  Docker engine** — it does not work under Docker Desktop's VM (host-bind vs
  named-volume constraints). Plan isolated hosting on native Linux if you need
  `required`.
- **Egress under `required`:** worker network egress is deny-by-default. Even with
  the target gate approved, egress still requires an operator-approved **Task Scope**
  entry (`POST /api/tasks/{id}/scope`) or a task allow rule. A headless runner must
  seed scope before/at task start.
- **Reverse proxy & SSE:** the backend sets `X-Accel-Buffering: no` on streams; make
  sure your proxy does not buffer `text/event-stream` responses or SSE will appear
  to hang.
- **Health/readiness:** `GET /api/health` (version, build, isolation self-test),
  `GET /api/ready` — both `Public`, suitable for load-balancer probes.

---

## 9. Worked end-to-end example (curl)

Start a test → poll progress → list findings → retest → read the verdict. Requires
`jq`. `$TOKEN` from §2.

```bash
HOST=https://<host>
AUTH=(-H "Authorization: Bearer $TOKEN")

# 1. Start a test (a task). Returns the created task; capture its id.
TASK=$(curl -sS "${AUTH[@]}" -X POST "$HOST/api/tasks" \
  -H 'Content-Type: application/json' \
  -d '{
        "name": "nightly-api-check",
        "description": "Authenticated API surface of the staging app",
        "goal": "Find access-control and injection flaws in the API",
        "seed_first_intent": true,
        "turbo": false
      }' | jq -r .id)
echo "task=$TASK"
```

```bash
# 2. Poll progress until the task leaves the running/queued state.
while :; do
  STATUS=$(curl -sS "${AUTH[@]}" "$HOST/api/tasks/$TASK" | jq -r .status)
  echo "status=$STATUS"
  case "$STATUS" in done|failed|timeout) break;; esac
  sleep 30
done
```

```bash
# 3. List this task's findings. Capture the first finding's row-id handle.
curl -sS "${AUTH[@]}" "$HOST/api/exploration/findings?task=$TASK" \
  | jq -r '.[] | [.ref_code, .severity, .status, .vulnclass] | @tsv'

FINDING=$(curl -sS "${AUTH[@]}" "$HOST/api/exploration/findings?task=$TASK" \
  | jq -r '[.[] | (.finding_id // .id)][0]')
echo "finding=$FINDING"
```

```bash
# 4. Trigger a retest for that finding.
RETEST=$(curl -sS "${AUTH[@]}" -X POST \
  "$HOST/api/exploration/findings/$FINDING/retests" \
  -H 'Content-Type: application/json' \
  -d '{"notes":"nightly re-verification"}')
echo "$RETEST" | jq
# -> { "retest": { "id": ..., "status": "pending", ... }, "created": true }
```

```bash
# 5. Poll the retest list for that finding until the retest completes, then read
#    its verdict (reproduced | fixed | inconclusive).
while :; do
  ROW=$(curl -sS "${AUTH[@]}" \
    "$HOST/api/exploration/findings/$FINDING/retests" \
    | jq '.retests | sort_by(.id) | last')
  RSTATUS=$(echo "$ROW" | jq -r .status)
  echo "retest status=$RSTATUS"
  case "$RSTATUS" in completed|failed|stopped) break;; esac
  sleep 20
done
echo "$ROW" | jq '{status, verdict, kind, summary}'
```

```bash
# 6. (Optional) Export all findings for downstream ingestion.
curl -sS "${AUTH[@]}" \
  "$HOST/api/exploration/findings/export?format=json&scope=all" \
  -o findings.json
```

For a batch retest instead of one finding:

```bash
curl -sS "${AUTH[@]}" -X POST \
  "$HOST/api/exploration/findings/retests/batch" \
  -H 'Content-Type: application/json' \
  -d '{"finding_ids":[101,102,103],"notes":"weekly sweep"}' | jq
# -> BatchRetestResponse: per-finding outcome + a tracked batch_id you can watch.
```

---

## 10. Route reference by lifecycle area

The full surface is about 375 routes; this guide covers the lifecycle path end to end.
The remaining areas (each a block in `server/server.go`, with a matching section in
`web/src/lib/api.ts`) include: companies & assets (`/api/companies`, `/api/assets`),
workspace files (`/api/workspace/*`), traffic capture / replay / HAR import-export
(`/api/traffic/*`), intercept, rewrite, tamper-hook and proxy-pool rules, agents &
prompts (`/api/agents/*`), tools & MCP (`/api/tools/*`, `/api/mcp/*`), LLM profiles
& retry policy (`/api/llm/*`), skills (`/api/skills/*`), users & SSO
(`/api/users/*`, `/api/settings/oidc` — `Manager`), notifications & chat bridges,
and token/usage telemetry (`/api/tokens/*`). [`docs/openapi.yaml`](./openapi.yaml)
describes all of them; open it in any OpenAPI viewer, or generate a client from it.
