# ARTEX API Gap Analysis — Headless & External-Workflow Integration

**Question:** Is the HTTP API sufficient to drive the *entire* engagement lifecycle
headless (tests → retests → findings) and integrate ARTEX into external workflows,
and what is missing?

**Short answer:** **Yes for the core lifecycle.** Every lifecycle verb an operator
performs in the UI — create/run/pause/extend a task, approve its gated actions,
read/triage/export findings, start/batch/read retests, walk attack paths — has a
real HTTP route (the UI is a pure client of those routes; see
[`docs/api-integration-guide.md`](./api-integration-guide.md)). The gaps are in
**integration ergonomics**, not lifecycle coverage: there is no generic event/webhook
bus for task-lifecycle events, no token refresh, and uneven pagination/idempotency.
None blocks a headless integration; several mean more polling and defensive client
code than a webhook-first design would need.

Assessed against [`server/server.go`](../server/server.go),
[`web/src/lib/api.ts`](../web/src/lib/api.ts),
[`web/src/lib/api-fetch.ts`](../web/src/lib/api-fetch.ts), and
[`web/src/lib/sse.ts`](../web/src/lib/sse.ts).

---

## 1. UI-only operations with no API equivalent

**Finding: essentially none for the lifecycle.** The frontend reaches the backend
only through `web/src/lib/api.ts` / `api-fetch.ts`, and every method there maps to a
`s.handle(...)` route. There is no private/undocumented control channel. A headless
client can do anything the console can.

Two qualifications:

- **Human-in-the-loop approvals are *exposed* but *intended* to stay human.**
  `POST /api/intercept/pending/{id}/decide` (and batch-decide), target-gate
  approval, and command-intercept decisions all have routes, so they *can* be
  automated — but they are the safety gate. The first-party MCP server deliberately
  omits them. Treat "automate approvals" as a policy decision for the hosting
  environment, not a missing capability.
- **Browser-driven / interactive surfaces** (the shared browser pane
  `/api/browser/*`, side-questions `/api/side-questions/{id}/events`) are built for
  an interactive operator. They have routes but are awkward to drive headless; they
  are not on the test→finding→retest critical path.

---

## 2. Push vs. poll (events)

There **is** a push mechanism, but it is **partial and finding-scoped**, not a
general lifecycle event bus.

| Mechanism | Covers | Direction | Gap |
| --- | --- | --- | --- |
| **SSE streams** (`/api/exploration/activity/stream`, `/api/logs/stream`) | Live activity **per task**, logs | Server→client, long-lived connection | Activity stream is per-task (`?task={id}`), so there is **no single "all tasks" firehose**; you open one stream per task. Resumable via `Last-Event-ID`/`since`. |
| **Notification channels** (`/api/notify/*`) | Finding events only: `finding_created`, `finding_status_changed` | Outbound delivery (channel kinds reported by `/api/notify/meta`; realtime or digest, filterable, rate-limited) | **Finding-only.** No channel event for task started/finished/failed/timeout, for a retest completing, or for an approval becoming pending. |

**What's missing:** a **generic, registerable webhook** for arbitrary lifecycle
events — specifically *task completion*, *retest verdict ready*, and *intercept
pending*. Today an integrator learns these by polling (`GET /api/tasks/{id}` status,
retest `status`, `GET /api/intercept/pending`) or by holding a per-task SSE
connection. For a few tasks that is fine; for a fleet it means N SSE connections or
a polling loop.

**Recommendation for integrators:** use SSE per active task for progress; poll task
`status` and retest `status` for terminal transitions; configure a notification
channel for new/changed findings. If a webhook on task/retest completion is needed,
it is a backend feature request, not a client workaround.

---

## 3. Auth lifecycle for long-running machine clients

| Concern | State | Gap / action |
| --- | --- | --- |
| Token issue | `POST /api/auth/login` → `{ token }` (HS256 session JWT). | — |
| Token lifetime | **7 days** (`jwtTTL` in [`server/auth.go`](../server/auth.go)); `exp` enforced per request. | Client must track expiry. |
| **Refresh** | **None.** No refresh-token or renew endpoint. | **Re-login** before expiry or on the first `401`, then swap the token. Build this into the client. |
| Revocation | Server-side session rows: `logout` deletes; `change-password` bumps password version (invalidates prior tokens); manager `DELETE /api/users/{id}/sessions/{sid}`. | Good — revocation is real, not just expiry. |
| 401 semantics | Any `401` except on `/auth/login` = session gone. `/auth/login` `401` = bad credentials. | Don't auto-retry a credential `401`. |
| Rate limiting | `login` and `change-password` are rate-limited → **`429`** with retry-after. | A reconnect storm will be throttled; **back off** on `429`. |
| Service accounts | No distinct "API key" / non-expiring service-token concept — a machine client uses a normal user's credentials. | Provision a dedicated low-privilege user for automation; rotate its password out-of-band. Manager-only routes need a `manager` user. |

**Net:** usable for long-running clients, but the client **owns** re-login logic;
there is no hands-off long-lived credential.

---

## 4. Isolated-hosting constraints

| Constraint | Detail | Implication |
| --- | --- | --- |
| **Sandbox requires native Linux** | `ARTEX_SANDBOX=required` (the default) needs a native Linux Docker engine; it does **not** run under Docker Desktop's VM (host-bind vs named-volume catch-22). | If the isolated host is Docker Desktop, you run `ARTEX_SANDBOX=off` (degraded isolation) or move to native Linux. Decide this before committing to `required`. |
| **Egress is deny-by-default under `required`** | Even with the target gate approved, worker egress needs an operator-approved Task Scope entry (`POST /api/tasks/{id}/scope`) or a task allow rule. | A headless runner must **seed scope at task start**, or workers can't reach the target. |
| **Approval gates** | `target_gate` (default on for scoped tasks) parks actions for human approval; `turbo:true` auto-accepts *this task's* approvals but block rules + network controls still apply, and scope is still required under `required`. | Fully headless = pre-seed scope + (handle intercept queue **or** use `turbo`). |
| **Reverse proxy & SSE** | Backend sets `X-Accel-Buffering: no`; same-origin `/api` serving avoids exposing the raw port. | Ensure the proxy does not buffer `text/event-stream`, or streams hang. |

See [`docs/SANDBOX.md`](./SANDBOX.md) for the full isolation model.

---

## 5. Rate limits, pagination, idempotency

### Rate limits
- Enforced on **auth only** (`login`, `change-password` → `429`). No global
  per-token API rate limit was found on the lifecycle routes. Notification
  *channels* have a `rate_per_min`, but that throttles outbound delivery, not
  inbound API calls. Integrators should still self-throttle polling loops.

### Pagination
- **Inconsistent.** Findings and retests are properly server-paginated
  (`?page=&limit=`, responses carry `total/page/page_size`); exploration nodes use
  `?page=&size=`; activity uses a `since`/`cursor` scheme. But **`GET /api/tasks`
  returns all tasks unpaginated** (`{ tasks: Task[], active }`), as do several list
  reads (e.g. notification channels, task scope). At large scale the unpaginated
  lists grow unbounded. Prefer the paginated findings/retests endpoints for volume;
  expect to pull full task lists and filter client-side.

### Idempotency
- **No idempotency keys.** There is no `Idempotency-Key` header support. A retried
  `POST /api/tasks` creates a second task; a retried `POST .../retests` is softened
  because the backend returns `created:false` / `skipped:"remediated"` and batch
  retest reports `already_active` per finding, but task creation and most POSTs are
  not idempotent. **Client must de-dupe** (track a local request id, or check
  existing tasks/retests before re-issuing) when retrying after a network error.

---

## 6. Bulk import/export coverage

| Capability | Route | Coverage |
| --- | --- | --- |
| **Findings export** | `GET /api/exploration/findings/export?format={md-single\|md-zip\|csv\|json}&scope={filtered\|all\|selected}` | **Good.** `format=json` + `scope=all` is a clean machine-readable bulk pull; `scope=selected&ids=` and `scope=filtered` give subsets. |
| Findings import | `POST /api/exploration/findings/import` (multipart markdown) | **Partial.** Imports the *summary* report into a **new holder task**; attack-paths and remediation detail are **not** re-imported. Round-trips ARTEX-to-ARTEX summaries, not a general finding-ingest API (no JSON finding-create endpoint). |
| Traffic | `GET /api/traffic/export/har`, `POST /api/traffic/import/har` | HAR in/out supported. |
| DB backup/restore | `POST /api/db-backups`, `GET /{id}`, `/{id}/download`, `POST /api/db-backups/restore` | Whole-database export/restore (operational, not per-object). |
| Bulk finding mutation | `bulk-status`, `bulk-report-state`, `bulk-affected-party`, `bulk-delete`; batch retests; batch task control/archive | **Good** bulk-write coverage for triage and retests. |

**Gap:** there is **no "create finding from JSON" endpoint** — findings originate
from the engine or from markdown-summary import. External scanners can't push
findings into ARTEX as structured JSON; they would import a summary-report markdown
or run them as a task. Export is strong; structured *ingest* is the weak side.

---

## 7. Other integration ergonomics

- **API spec.** [`docs/openapi.yaml`](./openapi.yaml) describes every route and is
  generated from the handlers, so clients can be generated from it. The server does
  not serve it.
- **Field-name skew.** The TS client camelCases its *inputs* but sends snake_case
  JSON keys (e.g. `categoryId` → `category_id`, `llmProfileIds` → `llm_profile_ids`).
  Integrators must use the **wire** (snake_case) names, documented in the
  integration guide's task-creation table — don't copy the TS input shape verbatim.
- **Versioning.** Routes are unversioned (`/api/...`, no `/v1`). `GET /api/health`
  returns the running version/build; pin behaviour to a tested ARTEX version and
  re-test on upgrade, since there is no API version negotiation.
- **MCP path exists.** `cmd/artex-mcp-server` is a ready-made integration surface for
  MCP clients (read tools + create-task + start-retest), with approvals withheld by
  design — a lower-effort option than raw HTTP for IDE/agent integrations.

---

## 8. Verdict & recommendations

**Sufficient to drive the full lifecycle headless: yes.** A client that (a) manages
its own 7-day token re-login, (b) pre-seeds task scope and uses `turbo` or drives
the intercept queue under sandbox `required`, (c) polls task/retest status for
terminal transitions while using SSE for live progress, and (d) exports findings as
JSON, can run tests → retests → findings end to end with no console.

**Highest-value additions for integrators (backend work, ranked):**
1. **Generic webhooks** for task-completed / retest-verdict-ready / intercept-pending
   events — removes the main reason to poll.
2. **A service-account / long-lived API token** (or refresh) — removes per-client
   re-login logic.
3. **A structured finding-ingest endpoint** (create finding from JSON) — lets
   external scanners feed ARTEX, closing the import side to match export.
4. **Pagination on `GET /api/tasks`** (and other currently-unbounded lists) — for
   fleet-scale deployments.
