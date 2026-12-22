# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

ARTEX070 is an LLM multi-agent autonomous penetration-testing platform for authorized targets: a Go monolith (`cmd/artex`) with an embedded Next.js UI (`web/`), backed by PostgreSQL. The agent runtime (sessions, tools, hooks, permissions) comes from the external `github.com/Autumn-27/norma` SDK.

The lineage is `BaaRai/ARTEX` → `linminer/ARTEX070` → this repo. The Go module path is still `github.com/Autumn-27/artex`; use it for imports and don't rename it.

## Commands

### Go

```bash
go build ./... && go vet ./...
gofmt -l $(git ls-files '*.go')                     # must print nothing

go test ./server -run '^TestEveryRouteHasPermission$' -count=1    # single test
go test -p 1 ./...                                  # full suite
```

Database tests **skip silently** unless a database is configured, so a green run without one proves little for `db`, `server`, `agent`, `intercept`, `guard`, `enrich`, `evidence` and `llmrec`. Point `ARTEX_PG_DSN` at a throwaway PostgreSQL 16, as a role that can create databases (each package creates its own `<dbname>_<package>`):

```bash
export ARTEX_PG_DSN='postgres://artex:testpass@localhost:5432/artextest?sslmode=disable'
```

- CI runs `go test -race -p 1` on everything except `./traffic/hookvm`, whose memory-budget test can't run under `-race`.
- Some `agent` and `server` tests run only as root. Under a plain `go test` as root, the `server` isolation tests fail with "cannot execute: Permission denied", because the unprivileged executor can't reach Go's build directory. Compile the test binary into a `0755` directory and run that, as the "root permission migration regressions" step in `ci.yml` does.
- Releases also target darwin and windows. After touching syscalls or `_unix.go` / `_linux.go` / `_other.go` files, run `GOOS=darwin go build ./...` and `GOOS=windows go build ./...`.

### Web (from `web/`, Node 22)

```bash
npm ci
npx tsc --noEmit                                    # Biome does not type-check
node --import ./scripts/register-alias.mjs --test src/lib/format.test.mjs    # single test file
npm run test:i18n                                   # one of many test:* scripts; there is no aggregate `npm test`
NEXT_PUBLIC_MOCK=1 npm run dev                      # UI on mock data, no backend
bash ../scripts/biome-ratchet.sh                    # lint gate: only diagnostics new since origin/main fail
```

A new test file must be covered by a `test:*` script in `package.json`, and a new script must be added to `ci.yml`, or CI never runs it.

### Whole repo and running the app

```bash
scripts/verify.sh [--full] [--go-only|--web-only] [--keep-going]
scripts/dev-compose.sh up -d --build                # backend :7878, recording proxy :8788
cd web && npm run dev                               # UI on :3000 (README says :5173), /api proxied to :7878
scripts/dev-compose.sh build artex && scripts/dev-compose.sh up -d artex    # after a backend change
```

- `verify.sh` is a subset of CI. It skips the i18n check, most other `test:*` scripts, the Biome ratchet and the changelog gate.
- The server is Docker-only. Startup runs an isolation self-test and exits if it fails, so don't expect `go run ./cmd/artex` to work on a host. Docker Desktop needs the `docker-compose.desktop.yml` overlay.
- The default Go build does not contain the UI. `build.sh` exports it to `server/webui/dist` and builds with `-tags embedui`.

## Architecture

### Two linked graphs in PostgreSQL

- **Asset graph** (shared across tasks): companies, domains, IPs, services, endpoints. Code computes parents and dedup keys; agents submit only raw observations.
- **Exploration graph** (per task): `goal / intent / fact / finding / hint` nodes joined by lineage edges.
- **Anchors** tie exploration nodes to the assets they touched. Coverage and evidence depend on them.

### The engine loop

`server.Manager` (`server/manager.go`) owns tasks, stores and settings. `server.Engine` (`server/engine.go`) runs one planner loop and N worker loops per task. Graph changes wake the **planner**, which emits intents; a **worker** claims one intent, executes it, and writes facts, assets and findings back, which wakes the planner again. The task ends when `prove_goal` proves the last goal. The other roles are `goals` (decomposes the request), `mainagent` (human in the loop), `retester`, and the chat agents `auto` and `pentest`.

Agents reach the graphs only through `ToolSet` (`agent/tools*.go`).

### What a tool call passes through

1. `guard` attaches to norma's `PreToolUse` hook and asks `intercept` for a decision: argv rules, the target gate, risk scoring, human approval.
2. Shell commands run in a disposable per-task worker container, created by `artex-runner` (`sandbox/`, `cmd/artex-runner`), behind a per-task egress proxy. With `ARTEX_SANDBOX=required` (the default) an unavailable runner pauses the task. There is no local fallback, and adding one would break the security model.
3. HTTP goes through the recording MITM proxy (`traffic/`), which supplies the evidence for findings. `egress/` paces requests the platform makes itself.

Scope is checked again at dial time. Platform-owned HTTP clients that contact targets must use `intercept.PinnedDialer` and `intercept.RedirectCheck`, not a bare `http.Client`.

### Code defaults versus database rows

Built-in prompts and tool descriptions are defined in `agent/` but **seeded into the database on first insert only**, after which the row wins, because operators edit it in the UI. Changing a default in code therefore doesn't reach existing installs. To ship one, add a one-time, settings-flagged reseed like `reseedGoalsPrompt` in `server/orchestration.go`.

Rules that operators must not be able to edit away belong in the code-owned tails appended after the stored prompt body (see `renderSystem` in `agent/prompt.go`).

## Rules that tests or startup enforce

- **Schema changes** go in a new `db/migrations/NNNN_slug.sql`, numbered contiguously. Never edit a published migration: startup compares checksums and refuses to run. `db/schema.sql` is the idempotent base, executed on every startup. There are no down migrations.
- **API routes** are registered with `s.handle(mux, "METHOD /path", perm.X, handler)`. Raw `HandleFunc` calls fail a test and answer 403. New public routes must also be added to `wantPublicRoutes` in `server/routes_test.go`.
- **UI strings** use `t("English source text", vars)`, where the English text is the key. Every key must exist in all files under `web/src/i18n/locales/` with matching `{placeholders}`.
- **Frontend API calls** go through `web/src/lib/api.ts`. Add a matching route in `web/src/lib/mock/handler.ts`, because unmatched mock routes return empty defaults instead of failing.
- **Secrets at rest** are sealed by `db/secrets.go`, bound to their table and column. Don't add plaintext credential columns.

## Conventions

- Optional LLM passes (edge adjudication, clustering, WAFIR) are off by default behind a setting and triggered by an operator. Edge verdicts are stored as an overlay and never overwrite the original link. `server/edge_adjudicator.go` is a good template.
- Model output is untrusted, and so is anything a target returns. Facts and findings need verbatim evidence tied to recorded traffic (`docs/vulnerability-traffic-evidence.md`).
- Changes that let ARTEX modify its own prompts, skills or tool guidance must meet the contract in `RSI.md`.
- LLM provider support stays generic: no vendor-specific endpoints, logos or environment variables.

## Pull requests and releases

- CI requires a new bullet under `## [Unreleased]` in `CHANGELOG.md` on every PR, unless the PR has the `skip-changelog` label.
- Keep to one focused change, at most about 2,500 lines and 15 files. Keep security, concurrency and database changes especially small. Follow `.github/pull_request_template.md`.
- Commit subjects follow `type(scope): summary`, for example `fix(coverage): …`.
- Versions stay on `0.13.x` permanently. Pushing an annotated `v*` tag publishes the release, so never tag or run `gh release create` unless asked. The steps are in `docs/RELEASING.md`.

## Where to read more

- `docs/ARCHITECTURE.md`: package map, execution flow, trust boundaries
- `docs/SANDBOX.md`: runner, workers, egress proxy
- `docs/OPS.md`: configuration precedence, backups, key rotation
- `docs/api-integration-guide.md`: the HTTP API
- `docs/*-design.md`: reasoning behind individual features
