<div align="center">

<img src="web/public/logo.svg" width="84" alt="ARTEX logo" />

# ARTEX

**Offensive security that produces defense — proven exploits become verified fixes and portable, signed WAF rules.**

**ARTEX070** — a verification-first, containment-hardened distribution of
[ARTEX](https://github.com/BaaRai/ARTEX), built for blue teams testing their own estate.


Self-hosted multi-agent pentesting that doesn't stop at *"it's exploitable."* It proves whether a
finding is **actually fixed**, and when it isn't, synthesizes a portable WAF rule from the exact
exploit that confirmed it — a virtual patch any WAF can run while the real fix ships.

[![Release](https://badgen.net/github/release/linminer/ARTEX070?label=release&color=6b34db)](https://github.com/linminer/ARTEX070/releases)
[![License](https://img.shields.io/github/license/linminer/ARTEX070?color=6b34db)](LICENSE)
[![CI](https://github.com/linminer/ARTEX070/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/linminer/ARTEX070/actions/workflows/ci.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/linminer/ARTEX070?color=6b34db)](go.mod)
[![Security review](https://img.shields.io/badge/security-reviewed-6b34db)](docs/security-audit-backdoor-exfil-2026-12-16.md)
[![Provenance](https://img.shields.io/badge/provenance-verifiable-6b34db)](docs/PROVENANCE.md)

[Quick start](#quick-start) · [What's different](#what-makes-artex070-different) · [WAFIR](docs/waf-rule-format/SPEC.md) · [How it works](#how-it-works) · [Install](INSTALL.md) · [Configuration](#configuration) · [Security](SECURITY.md) · [Provenance](docs/PROVENANCE.md)

</div>

---

## What makes ARTEX070 different

**The best defense is a strong offense.** ARTEX070 takes that literally. Most autonomous pentest
tools stop at one question — *can this be exploited?* — but ARTEX070 is built around the two a
defender has to answer next: *is it really fixed?* and *how do I hold the line until it is?* The
offensive run doesn't just find the hole; it produces the defenses you deploy against it.

### Exploitation that proves, not just detects

A scanner hit, a reflected error, a 500 — those are **leads, not findings**. ARTEX070 ships a set of
**black-box exploitation skills** that take a lead, or a parameter you control, and *prove* the
vulnerability with reproducible, evidence-bound proof: SQL injection, XSS, command injection,
template injection (SSTI), path traversal / LFI, SSRF, insecure deserialization, and header
injection. Each skill carries the technique playbook **and** a strict proof discipline — a
controlled true/false differential, a bounded timing delta, or a single benign marker is the
*required* proof, while destructive or data-exfiltrating payloads stay off-limits. The exit bar is a
finding whose proving exchange is bound as evidence and passes server-side verification, not a
model's say-so.

Leads route to proof automatically: the agent maps a detection lead's vulnerability class to the
skill that proves that class, so a discovered sink doesn't sit unexploited. And because that class
vocabulary is the same one WAFIR speaks, a proven finding lines up directly with signed-rule
synthesis — the exact exchange that confirms the bug is the proof that seeds the virtual patch.

### Proven exploit → portable WAF rule (WAFIR)

**There is nothing else like this.** When ARTEX070 confirms a finding, it can synthesize a **WAFIR**
document — **WAF Intermediate Representation**: a portable, signed, vendor-neutral WAF rule derived from the *exact exploit* that proved
the vulnerability. Not a scanner signature or a guessed regex: the match is built from your confirmed
exploit, validated in an in-process engine (OWASP Coraza) against the real request, and shipped with
the proof embedded so any consumer can **re-prove it before trusting it**.

Any agent — ARTEX or otherwise — can read a WAFIR rule and compile it to Cloudflare, AWS WAF, Azure
Front Door, F5, ModSecurity, or whatever runs at your edge; ARTEX deliberately stays out of the last
mile and keeps the format vendor-neutral. It is a *virtual patch*: a compensating control that holds
the line while the real fix ships, and it never pretends the finding is closed. See the
**[WAFIR spec and reference library](docs/waf-rule-format/SPEC.md)**.

### Verification-grade retests

The dedicated `retester` agent doesn't just re-ask the model. It **replays the original
proof-of-concept as its decisive first step**, then reasons about whether the exploit mechanism is
*durably* gone — using a liveness baseline so it can't call an unreachable host "fixed." Verdicts
(*Still reproducible / Fixed / Cannot confirm*) stay anchored to the original finding and its bound
traffic: no new findings are minted, the original evidence is preserved, and the prompt is
operator-tunable. That is the difference between "we think the ticket is closed" and "the exploit
path is demonstrably dead."

### Coverage that's a completeness gate, not a vibe

Testing progress is counted, not guessed. In coverage mode a task is done only when **zero frontier
cells remain uncovered** — and a blocked or denied response (401/403/429, a WAF, Cloudflare, …)
never closes a cell as *clean*. It downgrades the cell to untested and raises a gap, so a WAF in
front of a bug is never mistaken for the absence of the bug.

### Findings that travel and route

Every finding is classified by exposure category and **affected party** — self / external /
unknown — so you can tell at a glance what's yours versus a third party's. Export a findings summary
and re-import it into a fresh task to seed the next engagement: results move between tasks and
between instances, not just between tickets. A finding reaches `verified` only when bound proof
traffic and verbatim evidence quotes support it, so the report you hand an owner doesn't need
re-proving.

### A causal finding-graph that earns its conclusions

ARTEX070 links findings into a causal graph — *this leak enables that access, that access escalates to
that host* — and reasons over it: end-to-end attack paths, keystones ("fix one, break many"), and
credential-dependency-aware retests. But those links start as **heuristics** (keyword and category
matches, never checked against proof), and treating a guess as fact is how an attack-path report loses
trust. Two optional passes fix that — both evidence-grounded, non-destructive, and model-comparable,
and both **off by default**:

- **Edge adjudication.** A low-authority LLM judge reads the *actual proof of both endpoints* of a
  heuristic link and rules it **confirmed, refuted, or revised** — a non-destructive overlay that
  preserves the raw edge. A refuted link stops driving attack-path risk and the credential-dependency
  retest guard; a confirmed one carries the judge's calibrated confidence and cited evidence. Every
  verdict is visible on the Attack Paths page with its rationale, and an eval harness lets you grade
  which model judges your own edges most accurately against a labeled set before you trust any of them.
- **Root-cause clustering.** Groups verified findings that share one underlying defect — across assets,
  not just exact duplicates — and synthesizes the **single remediation that closes the whole family**,
  which leads the findings-summary export. A cluster never changes a finding; it shows where one fix
  retires many.

Alongside these, an optional **deception / decoy pass** asks whether the *target* is lying: it flags
hosts whose verified findings confirm mutually-exclusive backends — two database engines, or two
operating systems, on one host — the tell of a honeypot or decoy. It is deterministic (no model),
non-destructive, and off by default: flagged hosts surface on the Attack Paths page and a badge on the
finding itself, annotating for operator review and never changing or suppressing a verdict.

### Built to run as a standing capability

Not a one-off script: company/asset attribution with per-company scoped dashboards, a redacted
display mode for sensitive readouts, operator controls for the LLM-call recorder (a retention window
and one-click disk **reclaim** so a long-lived internal deployment doesn't grow without bound), and
optional **corpus-aware context** that grounds workers in your own environment knowledge (off by
default).

### A tool you can audit while it attacks your network

A tool that takes autonomous offensive actions inside *your* estate has to be auditable itself.
ARTEX070 ships security-reviewed and containment-hardened: **Docker-only, fail-closed isolation** (it
refuses to start unless the unprivileged executor and sandbox are active), a **default-deny egress
proxy**, a published backdoor / data-exfiltration audit, and **zero new dependencies vs upstream**
with verifiable build provenance. An optional **untrusted-data firewall** hardens the one place a
scanned target can talk back: when the agent derives a new network-scope target from untrusted data, a
**quarantine scope extractor** (off by default) forces it to cite the source text and re-derives the
target through a deterministic validator that can only *narrow* a data-derived scope, never widen it —
fail-closed, so a decoy page can't talk the agent into egressing somewhere new. If you point it at your own estate, read
[Running it against your own estate](#running-it-against-your-own-estate) for the responsibilities
that come with it.

> **The engine underneath comes from upstream [ARTEX](https://github.com/BaaRai/ARTEX).** A planner
> decomposes a goal into intents, workers execute them with real tools, and every finding is written
> back into two linked graphs — what you know about the target, and how the test is progressing —
> bound to the request/response that proves it, with every autonomous action passing through scope
> rules, approval gates and budgets. ARTEX070 keeps that evidence engine and builds the
> verification → synthesis → containment layer on top. See [How it works](#how-it-works) for the loop
> and [CHANGELOG.md](CHANGELOG.md) for everything this fork changes.

---

> **Security review & provenance.** ARTEX is an autonomous offensive-security tool, so how it
> contains itself and handles data matters — and because ARTEX070 is a fork of
> [ARTEX](https://github.com/BaaRai/ARTEX), where the code came from matters too. Both are meant to
> be *checked*, not taken on faith:
>
> - **Review** — a detailed backdoor / data-exfiltration and application-security review of the
>   codebase (agent sandbox and egress controls, dependencies and supply chain,
>   authentication / SSO / RBAC, prompt-injection containment):
>   [docs/security-audit-backdoor-exfil-2026-12-16.md](docs/security-audit-backdoor-exfil-2026-12-16.md).
> - **Provenance** — exactly what this fork changes vs upstream (**zero new dependencies**), the
>   commands to reproduce that diff, and how to verify a release's checksums, Sigstore
>   build-provenance attestation and SBOM: [docs/PROVENANCE.md](docs/PROVENANCE.md).

---

> **Installing ARTEX for the first time?** [INSTALL.md](INSTALL.md) has the three-command Docker
> setup, the first login with the setup token, and fixes for the most common installation errors.

## Quick start

```bash
git clone https://github.com/linminer/ARTEX070.git
cd ARTEX070
cp .env.example .env            # set POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN (and optionally an LLM key)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d            # starts PostgreSQL, the panel and the runner
```

The `artex-worker` and `artex-egress-proxy` images are build-only services: the runner
instantiates them per task from the Docker socket, and a plain `docker compose up -d --build`
does not build them, so the first task of a fresh install would fail with
`No such image: artex-egress-proxy:local` (#900).

Open **http://localhost:7878**. On the first visit `/setup` asks for the one-time setup token
printed at startup:

```bash
docker compose logs artex | grep "Setup token"
```

**Which interface the console listens on.** The quick-start `.env` publishes the console on
**loopback only** (`ARTEX_BIND_ADDR=127.0.0.1`), reachable only from the machine running Docker —
the default most single-operator setups want. To reach it from another device, set the interface
in `.env` **before** `docker compose up` (the published host port follows `ARTEX_BIND_ADDR`):

```bash
# .env
ARTEX_BIND_ADDR=0.0.0.0      # all interfaces — reach it at http://<this-host-ip>:7878 from your LAN
# ARTEX_BIND_ADDR=10.0.0.5   # or pin one host IP
```

The first-run setup-token and admin-login flow is the same on every interface; only who can reach
the port changes. ARTEX drives an offensive toolchain, so publish it past `127.0.0.1` only on a
network you trust — it is guarded by the setup token and your admin login, and if it sits behind a
reverse proxy also set `ARTEX_TRUSTED_PROXIES` (see [Configuration](#configuration) and
[Security](SECURITY.md)). The `./install.sh` path prompts for this choice and writes
`ARTEX_BIND_ADDR` to `.env` for you.

> **On Docker Desktop for Windows or macOS**, add the Desktop overlay so agent isolation holds:
> run the two build commands above, then start with
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d`. Without it the
> `artex` container crash-loops on the isolation self-test. See
> [Docker Desktop on Windows and macOS](#docker-desktop-on-windows-and-macos).

> Multi-arch release images (`linux/amd64`, `linux/arm64`) are published to GitHub Container
> Registry under `ghcr.io/linminer/` (`artex-panel`, `artex-runner`, `artex-worker`,
> `artex-egress-proxy`); the released images pull anonymously. ARTEX is Docker only;
> for pulling and running the images, see [Installation](#installation).

---

## Multi-provider workers

In **System → LLM**, configure the profiles you want to use. In **System → Settings**,
set the concurrent worker count to at least **2** before starting a task (the count
applies to subsequently started tasks). In **System → Agents → Worker**, leave the
model set to follow the task; a fixed Worker model takes precedence over rotation.

When creating a task, select both profiles in **LLM config chain**, arrange their
order, and enable **Enable multi-LLM worker rotation**. For an existing task, open
its LLM config control, change the switch or profile order, and save.

Rotation assigns successive worker intents A, B, A, B, regardless of completion
order. Separate intents can run concurrently on different providers; each intent
keeps its selected provider unless it fails over. Planner and other unbound roles
continue using the task's current profile. Turning rotation off restores ordered
task-level failover. An excluded provider is skipped, so an intent pinned to an
exhausted profile falls back to the task's current profile instead of retrying it;
rotation keeps cycling the whole list and does not rebalance around a dead provider.
Saving the chain resets their failure state. Changes do not interrupt in-flight
calls. The rotation cursor starts again after a server restart and saving the chain
does not reset it; the profile order and switch remain persisted.

The task creation and `PUT /api/tasks/{id}/llm` APIs accept `llm_rotate: true` alongside
the ordered `llm_profile_ids`. Omitting `llm_rotate` on an update preserves its value.

## Screenshots

| Tasks | Findings |
| :---: | :---: |
| ![Tasks](screenshots/tasks.png) | ![Findings](screenshots/findings.png) |

| Task execution: sessions and tool calls | Exploration graph |
| :---: | :---: |
| ![Execution](screenshots/sessions.png) | ![Exploration graph](screenshots/graph.png) |

| Asset coverage graph | Traffic recording |
| :---: | :---: |
| ![Asset coverage graph](screenshots/assets_test.png) | ![Traffic](screenshots/traffic.png) |

| Human-in-the-loop chat | Interception approvals |
| :---: | :---: |
| ![Chat](screenshots/chat.png) | ![Interception](screenshots/intercept.png) |

<details>
<summary>More screenshots (assets, agents, LLM, logs)</summary>

| Assets | Agent management |
| :---: | :---: |
| ![Assets](screenshots/assets.png) | ![Agent](screenshots/agents.png) |

| LLM configuration | Backend logs |
| :---: | :---: |
| ![LLM](screenshots/llm.png) | ![Logs](screenshots/logs.png) |

</details>

---

## How it works

### Dual-graph architecture: exploration graph + asset graph

ARTEX separates *what the goals are* from *how far testing has progressed* into two independent
graphs linked by anchors:

- **Asset graph (shared across tasks).** One source of truth for `root_domain / subdomain / ip /
  service / app / endpoint`, owned by companies. Parent-child relationships and deduplication keys
  are computed by the program; agents only submit raw observations.
- **Exploration graph (per task).** The task's reasoning and progress: `goal / intent / fact /
  finding / hint` nodes connected by `spawns / derived_from / yields / proves` edges into a lineage
  chain.
- **Anchors link them.** `exploration_anchors(node_id, asset_id)` ties intents, facts and findings
  to concrete assets: which assets a direction touched, and which intents tested a given asset.
  This also powers **asset test coverage** and the coverage graph.

```mermaid
flowchart LR
  subgraph EG["Exploration graph (per-task · advance chain)"]
    direction TB
    G["goal"]
    I1["intent A"]
    F1["fact"]
    I2["intent B"]
    FD["finding (vulnerability)"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["Asset graph (globally shared · source of truth)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

The **planner** reads the exploration graph, judges goals, and dispatches intents only when there
is an uncovered direction; a **worker** claims one intent, executes it, writes assets/facts/findings
back into both graphs, then stops.

### The engine loop

The engine is event-driven: any graph change wakes the planner, workers claim and execute intents,
write-back triggers the next round, until `prove_goal` closes the task.

```mermaid
sequenceDiagram
  autonumber
  participant EV as graph-change debounce
  participant P as planner
  participant FR as frontier intent queue
  participant W as worker
  participant PX as recording proxy
  participant DB as dual graphs + activity

  EV-->>P: wake up
  P->>DB: read situation (graph_overview prefetch + coverage/scope)
  P->>FR: dispatch 0..N intents (with asset_ids)
  Note over P,FR: most wake-ups dispatch 0 (no new direction means done)
  W->>FR: claimNext claims one intent
  W->>DB: fetch the raw assets of the intent's asset_ids
  W->>PX: real tool execution (Kali / Bash / HTTP)
  PX-->>W: response (fully traced + CA verified)
  W->>DB: write back fact / asset / finding + per-step activity
  DB-->>EV: graph change
  EV-->>P: wake again (closed loop)
```

### Durable attack chains, shared worker memory

Real attack chains are multi-step and ordered (find an injection → get credentials → move
laterally). The planner keeps a **todolist retained per task across wake-ups**: it records the
chain once, then dispatches the next step only when its prerequisites are satisfied by facts.

Workers can also **search each other's execution traces** (`search_all_worker_traces`,
`list_worker_traces`, `get_worker_trace`). Observations that never became formal facts (an error
message, a response snippet, a hidden parameter) are still reusable by the next worker, while each
worker remains confined to the intent it claimed.

---

## Features

### Evidence, not chat logs

- **Recording MITM proxy** (`:8788`) with a generated CA: every Bash/HTTP tool call is traced, and
  request/response evidence can be bound to a finding. In sandbox mode a worker's proxied HTTP(S)
  traffic is recorded too: the task's egress proxy checks each request against the task scope, then
  hands it to the recording proxy ([docs/SANDBOX.md](docs/SANDBOX.md#traffic-capture-of-worker-commands)).
- **Browser extension** (`extension/`) for authenticated targets: log in once (captcha, email OTP,
  2FA included), capture the session, and the requests/responses land in the same traffic store.

  <details>
  <summary>Using the traffic capture extension</summary>

  - Load the unpacked extension from `extension/` (Chrome/Edge: Developer Mode → Load unpacked);
  - In the popup, set your ARTEX URL and token, then press **Start capture** on the tab you are
    browsing;
  - Use the site normally; text requests/responses are batched to `POST /api/traffic/ingest`
    (authenticated). Binary bodies (images, fonts) are skipped, bodies are truncated at 256 KiB,
    batches are capped at 50 entries;
  - Press **Stop** when done. Everything stays in your local traffic store.

  </details>
- **Opt-in shared browser with live view and take-over** (Function → Browser): disabled by default
  (each agent run launches its own private headless browser). Opt in with `-shared-browser` or
  `ARTEX_SHARED_BROWSER=true` to view the browser live and intervene on CAPTCHAs, email/SMS codes, 2FA,
  or logins. No anti-bot stealth flags (`AutomationControlled` or `HeadlessChrome` user-agent rewriting)
  are applied: when a human verification challenge appears, acting tools are refused and the agent hands
  off via `ask_operator`; press **Take over**, complete it in the view, and **Hand back** so the agent
  continues in the same tab (an idle operator lock or `ask_operator` hold expires automatically after
  `-shared-browser-lock-timeout` / `ARTEX_SHARED_BROWSER_LOCK_TIMEOUT`, default `15m`). Profiles are
  isolated per task or chat session under `<data>/browser-profiles/<scope>`, CDP is isolated over
  `--remote-debugging-pipe` (Unix) behind a per-run token-authenticated server proxy so agent `Bash`
  cannot drive Chromium directly, and traffic capture trusts only ARTEX's recording CA SPKI pin rather
  than disabling certificate verification. Residual risk: because Playwright MCP runs under the same
  executor UID as agent `Bash`, the per-run token in Playwright MCP's `--cdp-endpoint` argv is readable
  by same-UID agent processes while the run is active; the token is revoked immediately when the run
  ends, Chromium binds no TCP port on Unix, and the server CDP proxy enforces the operator hold and
  active lease on every HTTP request and WebSocket message so operator take-over cannot be bypassed.
  Known limitation: on Linux the shared browser, like Playwright MCP and `playwright-cli`, runs
  Chromium with `--no-sandbox`. The image has no setuid sandbox helper (setuid bits are stripped and
  the panel runs with `no-new-privileges`), and Docker's default seccomp profile gives the executor no
  user namespaces. A renderer exploit is therefore contained only by the container and the executor
  uid, which can read every task's transcripts and workspaces: open only pages you are prepared to
  expose to that, and keep the image current with Chromium security releases.
- **Verified findings**: findings carry a POE level, a verification status and a note; a finding is
  `verified` only when a bound proof/response and verbatim evidence quotes support it. Gzip/deflate
  bodies are decoded before the quote check. The findings table supports bulk status updates, and
  the report and export show each finding's proof strength next to its status.
- **Traffic replay**: open a captured exchange and replay the recorded request (method, URL,
  headers and stored body) from the traffic detail; replay stays disabled while only the body
  preview is loaded.
- **Vulnerability retest loop**: a dedicated `retester` agent re-runs a finding, **replaying the
  original proof-of-concept as its first step**, and checks a liveness baseline before it will call
  a finding `Fixed`. It records `Still reproducible / Fixed / Cannot confirm` anchored to the
  original finding (no new findings are minted) and can move the finding to `Fixed` automatically;
  original evidence and reports are preserved. The retester's prompt is operator-tunable. See
  [What makes ARTEX070 different](#what-makes-artex070-different).
- **Reports and exports**: findings, evidence and task archives, with traffic snapshots kept
  encrypted at rest.

### Control without slowing down

- **Interception gate**: every tool call can require human approval, with rules by `string`,
  `regex` or **argv prefix**. An argv rule is a JSON array of 1 to 8 tokens (Bash only, for
  example `["git","push"]`); it matches only a single simple command whose parsed prefix equals
  the pattern exactly. Pipes, lists, redirections, prefix assignments, subshells, background jobs,
  wrapper programs and command/parameter substitutions do not match; flags are ignored by
  construction (`["git","push"]` covers `git push --force`, but `git -C /repo push` matches
  nothing). Each approval records who decided: `human`, `rule`, `model`, `system` or `turbo`.
- **Scope and target gate**: scope rows define the coverage denominator; assets outside the
  declared scope are not explored. The target gate (on by default for a task with a linked company
  or asset rules, off otherwise; set at creation or from the task overview) can refuse declared
  targets that were not approved. It governs the targets a tool call declares, not a sandboxed
  worker's sockets, which the sandbox egress list decides. Each flip is recorded in the task's
  activity history with the operator, the client address, and the previous and new setting.
- **Turbo mode**: a per-task switch, off by default, set at creation or from the task overview.
  While it is on, the approval requests of that task (target approvals and interception approvals)
  are accepted automatically instead of waiting for an operator. Each one goes through the decision
  an operator's click takes and is recorded with `decided_by: turbo`; a target approval pins the
  addresses for the task, as a click does, and creates no rule and no exemption. Turbo is not the
  target gate switch: the gate stays on, a target or a call that a block or deny rule refuses stays
  refused, and sandbox egress, platform exemptions and every other network control are unchanged.
  Two kinds of request still wait for an operator: the approval of a command that a deny rule
  matches or may match (the ask stands for the deny rule, or outranks it), and the built-in
  approvals of persistent changes (custom tools, MCP servers, skills).
  Switching Turbo off stops further automatic decisions; the recorded ones and their pins stay
  until revoked. Each switch is recorded in the task's activity history like a gate flip.
- **Budgets**: `ARTEX_TASK_BUDGET_TOKENS` / `ARTEX_TASK_BUDGET_TURNS` cap a whole task (planner and
  workers); `ARTEX_INTENT_BUDGET_TOKENS` / `ARTEX_INTENT_BUDGET_TURNS` cap one worker run. Near the
  limit the task enters a forced wrap-up; a worker is not started when the remaining budget cannot
  cover it. A normal planner round is only started when the remaining budget covers the planner
  estimate and the next worker; past the task budget plus the reserve the final goal judgment is
  skipped, so an over-budget task cannot spend more. Spend already in `llm_usage` is restored
  after a restart. A task that is already inside
  the wrap-up reserve only has that reserve left, so the revived run wraps up instead of starting
  another worker. The per-worker cost estimate starts again from the defaults (50,000 tokens and
  10 turns) until a worker finishes in this process.
- **Noise governor**: `ARTEX_NOISE_PROFILE=quiet|balanced|aggressive` paces requests ARTEX sends to
  targets (per-host rate, burst, in-flight limit, jitter, backoff on 429/503, short GET caching).
  With a profile set, agents also receive low-and-slow flags for the installed scanners.
- **Untrusted-output boundary (on by default)**: tool results are framed between nonce-tagged
  markers so the model treats them as data, not instructions. Disable with
  `ARTEX_UNTRUSTED_BOUNDARY=0`.

### Assets and coverage

- **Coverage ledger and force-directed coverage graph**: in-scope assets are highlighted as tested
  or untested, with linked intents, facts and findings per node.
- **Company-scoped asset graph**: shared across tasks, deduplicated by the program, with
  domain → subdomain → service → endpoint containment.
- **ScopeSentry sync**: pull asset data from a
  [ScopeSentry](https://github.com/Autumn-27/ScopeSentry) instance by project or task, merged by
  company scope into the asset graph for agents to explore.

  <details>
  <summary>Syncing from ScopeSentry</summary>

  - On the **Asset Sync** page, enter the ScopeSentry address and API key;
  - Choose the targets and asset types by **project** or **task** (domains / subdomains / IPs /
    ports / sites / endpoints…);
  - Import: rows are merged by company asset scope and become part of the asset graph.

  </details>
- **Task categories, templates, relations and archives** for repeatable engagements.

### Platform

- **LLM profiles with failover**: Anthropic, OpenAI, OpenAI-compatible relays and keyless Ollama;
  multiple profiles per task with automatic failover.
- **Token accounting**: per-task and per-session usage, cache reads/writes, and an LLM record view
  for every call.
- **MCP servers, skills, memory and a workspace**: extend the agent with remote tools and reusable
  prompt/playbook material.
- **Optional Ghidra static analysis**: a self-hosted sidecar gives the agent `ghidra_*` tools to
  decompile functions, extract strings and rank attack surface in native binaries; see
  [`docs/ghidra.md`](docs/ghidra.md).
- **Web search**: the agent's search tool uses Brave, Tavily or the opt-in Keenable backend,
  configured in **System → Settings** with the key encrypted at rest; search can also egress
  through its own proxy.
- **Single-binary image**: the Go server embeds the Next.js UI with `go:embed` and ships as the
  container image; PostgreSQL is the only external dependency.

---

## Installation

> Requires **PostgreSQL**; exploration requires an **LLM** (`ANTHROPIC_API_KEY` or
> `OPENAI_API_KEY`, also configurable in the UI).

### Option 1: one-click install script (recommended)

```bash
git clone https://github.com/linminer/ARTEX070.git
cd ARTEX070
./install.sh
```

The script detects or installs Docker, writes `.env`, builds the panel, runner and sandbox images,
and starts the stack. ARTEX runs only as containers — there is no bare-binary or local-build mode.

Open **http://localhost:7878**; `/setup` asks for the one-time setup token printed at startup
(`docker compose logs artex | grep "Setup token"`).

On a fresh all-Docker install the script now **prompts for the web-UI bind address** — localhost
only (`127.0.0.1`, the default), all interfaces (`0.0.0.0`, reachable from your LAN), or a custom
IP — and writes the choice to `.env` as `ARTEX_BIND_ADDR`. The setup token and admin login still
gate the console, but it drives an offensive tool, so expose it beyond loopback only on a trusted
network. To change it later (or from Windows when ARTEX runs inside WSL), edit `ARTEX_BIND_ADDR` in
`.env`, or keep loopback and use a reverse proxy or SSH tunnel.

The console port defaults to **7878**. It is set in one place — `ARTEX_HTTP_PORT` in `.env` —
from which Compose derives both the published host port and the in-container listen port, so you
never edit it in more than one file. (The recording proxy stays on 8788.)

### Option 2: Docker (Compose checkout build or prebuilt GHCR image)

Build from a checkout with Docker Compose:

```bash
git clone https://github.com/linminer/ARTEX070.git
cd ARTEX070
cp .env.example .env            # set POSTGRES_PASSWORD, optionally ANTHROPIC_API_KEY
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
# → http://localhost:7878
```

The two build commands are both needed: `artex-worker` and `artex-egress-proxy` are build-only
services the runner instantiates per task, and a plain `docker compose up -d --build` skips them
(the first task then fails with `No such image: artex-egress-proxy:local`, #900).

`.dockerignore` hides `.git` from the build context, so Compose can't derive the version itself and
a direct `docker compose build` bakes in `ARTEX_VERSION=dev` (or whatever is pinned in `.env`).
`install.sh` and `update.sh` stamp `ARTEX_VERSION`/`ARTEX_REVISION` from `git describe` for the full
install/upgrade flow. For the quick iterative "rebuild one service" loop, use the thin wrapper so the
console reports the real version instead of `dev`:

```bash
scripts/dev-compose.sh build artex && scripts/dev-compose.sh up -d artex
```

The checkout build needs the Docker **buildx** plugin (BuildKit). Docker Desktop and
get.docker.com include it; distro packages and Homebrew's docker CLI (Colima) may not. If
`docker buildx version` fails, install `docker-buildx-plugin` or `docker-buildx`, or on macOS
`brew install docker-buildx`. Without it the build stops at the first stage with
`failed to parse platform`.

The release workflow publishes multi-arch images (`linux/amd64`, `linux/arm64`) to GitHub
Container Registry on each `v*` tag, with tags `:latest`, `:v<version>`, and `:<version>`. The
four images — `ghcr.io/linminer/artex-panel`, `artex-runner`, `artex-worker` and
`artex-egress-proxy` — pull without GHCR credentials; the release workflow verifies that every
published image pulls anonymously and fails the job otherwise. See
[docs/PROVENANCE.md](docs/PROVENANCE.md) for the full image list and verification steps.

To run the released images without a checkout, use the **Compose stack from the prebuilt image**
below: it starts the panel, runner, worker and egress-proxy together, which a bare `docker run` of
the panel alone cannot (the runner instantiates the sandbox images per task). To point the stack at
an existing PostgreSQL instead of the bundled one, set the `ARTEX_PG_*` variables (see
[External PostgreSQL](#external-postgresql)); on native Linux Docker Engine a host database also
needs `--add-host=host.docker.internal:host-gateway`.

In `docker-compose.yml` and `docker-compose.ghcr.yml`, `POSTGRES_PASSWORD` is passed to ARTEX as
its own variable. The server percent-encodes it into the connection URL, so a password may contain
`/`, `?`, `%`, `@`, `:` or spaces. In `.env`, quote a value that contains `#`, and write `$$` for a
literal `$`. The `ARTEX_PG_*` variables take the password raw; quote it in a shell.

The image includes a scanner toolchain (`nmap`, `nuclei`, `httpx`, `katana`, `ffuf`, `dalfox`,
`sqlmap`, `ripgrep`, `curl`, `npm`, …), baked nuclei templates
(`$NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates`), bundled ffuf wordlists
(`$WORDLISTS_DIR=/opt/wordlists`: `common.txt`, `api.txt`, `subdomains.txt`,
`params.txt` — see `wordlists/README.md`; bigger upstream sets via
`wordlists/fetch-seclists.sh`) and built-in `/app/skills`. The GHCR Compose file below
persists `./keys` and `./data`; it does not mount a host `skills/` directory, so the image's
built-in skills are used.

#### Compose stack from the prebuilt image

`docker-compose.ghcr.yml` runs the same ARTEX + PostgreSQL stack from the released images, with no
checkout build. It floats on `:latest` unless `ARTEX_IMAGE_TAG` pins a version. Download the file and
`.env.example` once:

```bash
curl -fsSLO https://raw.githubusercontent.com/linminer/ARTEX070/main/docker-compose.ghcr.yml
curl -fsSLO https://raw.githubusercontent.com/linminer/ARTEX070/main/.env.example
cp .env.example .env            # set POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN (openssl rand -hex 32)
docker compose -f docker-compose.ghcr.yml --profile build-only pull
# --profile build-only also pulls artex-worker and artex-egress-proxy. The runner
# starts them per task; without them the stack looks healthy but the first task fails.
docker compose -f docker-compose.ghcr.yml up -d
# → http://localhost:7878  (docker compose -f docker-compose.ghcr.yml logs artex | grep "Setup token")
```

Update the stack without a git checkout:

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
# --profile build-only also updates artex-worker and artex-egress-proxy, which the
# runner starts per task; a plain pull leaves the old sandbox images in place.
docker compose -f docker-compose.ghcr.yml up -d
```

`ARTEX_IMAGE_TAG` defaults to `latest` in `docker-compose.ghcr.yml`; set it to a pinned tag (for
example `ARTEX_IMAGE_TAG=v0.13.10`) for a reproducible deployment. To use
custom skills, copy them into a host directory and add `- ./skills:/app/skills` to the `artex`
volumes, which overrides the built-in `/app/skills`.

#### Docker Desktop on Windows and macOS

Docker Desktop runs containers inside a Linux VM and serves the project's `./data`, `./keys` and
`./skills` host directories into the container as bind mounts the server cannot lock down. The
agent-isolation self-test (the fail-closed privilege drop) then refuses to start, so the `artex`
container crash-loops at startup with `self-test failed ... Bash can create files in /app/data`. At
startup the server runs as root and `chown`/`chmod`s those paths so the uid-10001 agent executor
cannot write to them; on Docker Desktop it cannot: Windows/WSL forces the bind mount world-writable
(`0777`) and ignores `chown`/`chmod`, while macOS serves it as a `fakeowner` filesystem that reports
`root:root 0755` inside the container but does not enforce it, so uid 10001 can still create files.
(That is also why the `chmod -R go-w` workaround helps on WSL but does nothing on a Mac.)

Layer `docker-compose.desktop.yml` over the base file to swap those three host bind mounts for
Docker-managed named volumes, which live inside the VM's own filesystem where the server's
permission hardening takes effect, so the isolation self-test passes and the server starts
(there is no bypass — ARTEX refuses to start unless it is fully isolated):

If you are migrating an **existing bind-mount deployment** whose Postgres database already holds
encrypted secrets, seed the named `keys` and `data` volumes **before the first `up`** (or set
`ARTEX_SECRET_KEY`), otherwise ARTEX will refuse to start against a database with sealed secrets and
an empty `keys` volume:

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml create artex
docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./keys/. artex:/app/keys
docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./data/. artex:/app/data
```

If that `./data` comes from an install that **had already run tasks**, a few files it copies in will
fail the isolation self-test on the first `up` (a fresh, empty `./data` never hits these). Clear them
inside the `data` volume **before starting** — each maps to a specific startup error. Replace
`artex070_data` below with your project's data volume (`docker volume ls` lists it; the name is
`<compose-project>_data`):

```bash
# 1. ".exec-permissions-v1 must be a root-owned 0700 directory"
#    Stale executor-permission cache built for the old exec identity; the server recreates it
#    root-owned on the next boot, so just remove it.
docker run --rm -v artex070_data:/d alpine rm -rf /d/.exec-permissions-v1

# 2. "/app/data/transcripts is not owned by the server's uid 0: left as it is" (and the same for noa)
#    The server will not seize ownership of another uid's private-data tree, so chown the two
#    private-data dirs to root yourself.
docker run --rm -v artex070_data:/d alpine chown -R 0:0 /d/transcripts /d/noa

# 3. "refusing to share a file with another hard link"
#    Extracted-rootfs scratch under tasks/ (e.g. /usr/share/zoneinfo) carries hard-linked files that
#    the run-directory share walk refuses. Drop the redundant names; one copy of each file's data
#    remains, so no task output is lost.
docker run --rm -v artex070_data:/d alpine sh -c 'find /d/tasks -type f -links +1 -delete'
```

Then start the stack:

```bash
# From this checkout — the build-only sandbox images need an explicit build (#900):
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
# or, from the prebuilt image (use -f docker-compose.ghcr.yml in the migration commands above too):
docker compose -f docker-compose.ghcr.yml -f docker-compose.desktop.yml up -d
```

Keep the same `-f` pair for every later `docker compose` command (`logs`, `up -d artex`, `down`,
`cp`): `-f docker-compose.yml -f docker-compose.desktop.yml` for local builds, or
`-f docker-compose.ghcr.yml -f docker-compose.desktop.yml` when running the prebuilt GHCR image. The
named volumes persist across rebuilds, but `data` and `keys` are no longer directly browsable at the
project path — inspect or back them up with
`docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data` (and
the same for `/app/keys`, substituting `-f docker-compose.ghcr.yml` for GHCR). `/app/skills` is seeded
from the image's baked skills the first time the volume is created; with a local checkout you can
refresh it with
`docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./skills/. artex:/app/skills`,
while GHCR-only installs without a checkout can either stop the stack (`down`) and remove the
`skills` volume so the next start re-seeds built-in skills from the new image, or bind-mount a host
directory of custom skills. **Native-Linux installs on a Linux filesystem do not need this overlay**
— there host bind mounts enforce POSIX ownership and modes, so the default `docker-compose.yml`
already passes the self-test and keeps `./data`, `./keys` and `./skills` on the host. (Note: Docker
Engine inside WSL2 with the repository under `/mnt/c` hits the same `0777` bind-mount limitation as
Docker Desktop — either use this overlay or move the repository onto WSL2's native Linux ext4
filesystem.)

For remote MCP you can choose `http` (Streamable HTTP) or `sse` (legacy SSE) in system settings.
Legacy SSE servers usually establish the event stream with `GET /sse` and receive JSON-RPC over
`/message?sessionId=...`; configure the URL as `/sse` and send `Authorization: Bearer <token>`.

### Optional: Ghidra static binary analysis

An optional sidecar adds Ghidra's `analyzeHeadless` behind the built-in `ghidra_*` tools and the
`ghidra` skill: upload a binary from the run directory, poll the analysis, then decompile functions,
list strings and rank the attack surface. Binaries are analyzed, never executed.

```bash
docker compose -f docker-compose.yml -f docker-compose.ghidra.yml up -d
```

The opt-in overlay starts the digest-pinned `ghidra-headless-rest` image on an isolated
`internal: true` Compose network (no host port, no outbound egress, `read_only`, `cap_drop: ALL`,
`no-new-privileges`, `pids_limit`/`mem_limit`/`cpus`) and attaches `artex` to both `default` and
`ghidra-internal` (`ARTEX_GHIDRA_URL=http://ghidra:9090`). Without the overlay nothing changes and
the tools report that the service is not configured. See [`docs/ghidra.md`](docs/ghidra.md) for the
trust boundary, tool list, resource use and troubleshooting.

> **Docker only.** ARTEX runs only as the published container images: the agent sandbox,
> egress proxy and unprivileged executor that contain it exist only there, and the server is
> fail-closed — it refuses to start without them. There is no supported bare-binary or systemd
> deployment. To verify a release's images, see [docs/PROVENANCE.md](docs/PROVENANCE.md).

---

## Configuration

**Database** (`config.json`, `ARTEX_PG_DSN`, or `ARTEX_PG_*` environment variables — see [External PostgreSQL](#external-postgresql)):

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "yourpass",
    "dbname": "artex", "sslmode": "disable"
  }
}
```

**LLM**: `export ANTHROPIC_API_KEY=sk-...` (or `OPENAI_API_KEY`), or configure it in the UI's
"LLM Configuration" page, which can also add a local Ollama server as a keyless provider (format
"Ollama", default base URL `http://127.0.0.1:11434/v1`). Optional:
`ARTEX_LLM_PROVIDER` (`anthropic | openai | openai-responses | ollama | bedrock-gateway`), `ARTEX_LLM_MODEL`,
`ARTEX_LLM_BASE_URL`, `ARTEX_LLM_PROXY`. The model list and the connection test only reach public addresses; to test a local server, add its exact `host:port` to `ARTEX_LLM_PRIVATE_ENDPOINTS` (comma-separated, for example `host.docker.internal:11434`). On a self-hosted model, see [docs/local-models.md](docs/local-models.md) for the four settings that decide whether a task can finish by proof.

**Base URL gotcha**: for the Anthropic format, enter the host **without** `/v1` (for example
`https://api.anthropic.com`); ARTEX appends `/v1/messages`. OpenAI-format providers append
`/chat/completions` (or `/responses` for `openai-responses`), so their base **does** end in `/v1`
(for example `https://api.openai.com/v1`).

**OpenAI-compatible gateways**: any provider that serves an OpenAI-style
`/v1/chat/completions` endpoint works through the **OpenAI** format — no dedicated format
needed. Create a profile with format **OpenAI**, set **Base URL** to the gateway's `/v1`
root, paste the key, then click the **↻** button next to *Model* to load the provider's
catalog (`GET /v1/models`) and pick a model; models the provider adds later appear on the
next refresh. For example, a gateway at `https://api.example.com/v1` uses an API key from its
console.

**Bedrock gateway**: select **Bedrock gateway** in System → LLM for a gateway that
exposes the Bedrock `InvokeModel` and `InvokeModelWithResponseStream` paths and accepts
bearer-token authentication. Enter the gateway's base URL (for example,
`https://gateway.example.com/bedrock`), the full Bedrock model ID, and the token
in **Bearer token**. If required, enter static headers as one `Name: Value` per line
in **Custom gateway headers**. ARTEX adds `/model/{model}/invoke` (or
`/invoke-with-response-stream`), sends `anthropic_version: bedrock-2023-05-31`,
and decodes Bedrock's binary event stream. InvokeModel may return either an
Anthropic message or an OpenAI chat completion (`choices[].message.content`,
with reasoning in `message.reasoning`); ARTEX adapts the chat completion into
the same message shape, including when it arrives as `chat.completion.chunk`
frames. If the gateway rejects the Anthropic request body with HTTP 400, ARTEX
retries once with an OpenAI chat-completion body and keeps that format for later
requests. Enter the model ID manually; this
gateway format does not have a model-list operation. The token and custom header
values are encrypted in the database and are write-only in the UI. Editing the
gateway URL requires re-entering the token, so saved credentials cannot be sent
to a different host by changing the URL. This format is for bearer-authenticated
gateways; direct AWS Bedrock with SigV4 credentials is not supported.

For environment-based setup, set `ARTEX_LLM_PROVIDER=bedrock-gateway`,
`ARTEX_LLM_BASE_URL`, `ARTEX_LLM_MODEL`, and `ARTEX_LLM_API_KEY`. Optional
`ARTEX_LLM_CUSTOM_HEADERS` uses the same newline-separated `Name: Value` format.

**Task archive storage**: local disk by default. Set `ARTEX_ARCHIVE_STORAGE=s3` to
store cold task packages in an S3-compatible bucket and release their local
package space after verification. Existing local archives remain usable. See
[Task archive storage](docs/task-archive-storage.md) for configuration, permissions,
integrity checks, temporary disk requirements and recovery.

**Concurrency**: work agents per task, in "System Settings" (default 3).

**Untrusted-output boundary (on by default)**: tool results for the worker, planner, chat and main
agent are framed between nonce-tagged markers so the model treats them as data, not instructions.
Unset or empty, the boundary is on; set `ARTEX_UNTRUSTED_BOUNDARY=0` (or `false` / `off` / `no`) to
disable it. Cost: about 154 bytes per tool result plus one system note.

**Noise profile (off by default)**: `ARTEX_NOISE_PROFILE` paces the requests ARTEX sends to targets
(WebFetch, HTTP custom tools, the enrich probe). Unset or `off` keeps today's behaviour: no limit,
no cache. `quiet` = 2 req/s per host (burst 4, 1 in flight), `balanced` = 5 req/s (burst 10, 2 in
flight), `aggressive` = 20 req/s (burst 40, 4 in flight). A profile adds jitter, backs off on
429/503 (honours `Retry-After`, bounded retries, GET/HEAD/OPTIONS only), deduplicates identical
in-flight GETs and caches them briefly (60/30/10 s; never POST/PUT/PATCH/DELETE), and logs a
per-host noise line each minute. `ARTEX_TARGET_USER_AGENT` sets a User-Agent on target requests
that carry none. With traffic capture on, Bash commands that use the proxy (curl, wget,
python-requests) are paced too, per host by the same rate and jitter, and counted in the same
per-host lines. The in-flight caps, retries and cache apply only to ARTEX's own requests. This is
best effort, not a security boundary. Raw scanners such as nmap are not paced, and neither is a
command that bypasses the proxy (`--noproxy`, a removed proxy variable). With capture off,
nothing launched from Bash is paced. The low-and-slow prompt block supplies the rate flags in
every case.
The **Target noise** card in System settings sets the profile at runtime (no restart) and shows the
per-host counters; once saved, that setting takes precedence over `ARTEX_NOISE_PROFILE`.

**DNS enrichment egress (own boundary)**: the async enrichment engine queries DNS directly, not
through the recording proxy, so a configured HTTP proxy neither carries nor hides those lookups.
`ARTEX_DNS_RESOLVERS` selects the resolvers: unset uses the deployment's `/etc/resolv.conf`,
`off` disables DNS enrichment, and a comma-separated list of `IP`, `IP:port` or `host:port`
entries restricts it to those resolvers. Without a usable resolver, enrichment stays disabled
instead of falling back to a public resolver.

**Scanner User-Agent (opt-in per task)** adds a stable ARTEX User-Agent to supported
target requests so defenders can correlate them with an approved assessment. See the
[configuration and WAF triage guide](docs/scanner-user-agent.md).

**Low-and-slow agent guidance (off by default)**: when a noise profile is set, the planner, worker,
main agent and chat agents receive a code-owned prompt block with the profile's per-host limits and
exact rate/delay flags for the installed scanners. It tells them to test one host at a time, back
off on 429/503 and never raise the rate to meet a deadline.

**Run budgets (off by default)**: `ARTEX_TASK_BUDGET_TOKENS` / `ARTEX_TASK_BUDGET_TURNS` cap a
task's total spend (planner rounds and workers); `ARTEX_INTENT_BUDGET_TOKENS` /
`ARTEX_INTENT_BUDGET_TURNS` cap one worker run. Unset or `0` means unlimited. A worker is not
started when the remaining task budget cannot cover its estimated cost (the average of finished
workers, else 50,000 tokens and 10 turns). Near the wrap-up reserve (the larger of 5% and 20,000
tokens, and 2 turns) the task enters a forced wrap-up: the planner writes a summary and final goal
judgment, and workers may only write back. The task then ends `done` if its goals are met, else
`timeout`. A normal planner round is only started when the remaining budget covers the planner
estimate and the next worker's; once spend exceeds the task budget plus the reserve, the final
planner round is skipped and the task settles without a final goal judgment (`timeout`).
Practical floor: below 50,000 tokens no worker starts; 50,000-70,000 typically gives one
worker then wrap-up; pick well above 70,000 for real exploration. Planner, worker, judge, and
compactor rows in `llm_usage` are counted back into the cap when a ledger is created, including
after a restart and after a revived run drops its ledger. A restored task already inside the
wrap-up reserve does not get another worker: only that reserve remains, and the run wraps up.
Automatic revival from agent tools (`set_goals`, `add_intent`) refuses timed-out, settling and
budget-exhausted tasks; an operator resume from the console or the chat still works while no run
budget is exhausted.
Chat, goal decomposition, and side questions are stored on the same task and are not counted.
The per-worker average is not restored (usage rows have no run boundary), so the estimate starts
from the defaults until a worker finishes in this process.

**Common flags**: the server listens on `:7878` (frontend/API, also `ARTEX_HTTP_PORT`) and runs the
traffic recording proxy on `:8788`; both are configured through the Compose file and `.env`.

### External PostgreSQL

ARTEX already supports an external PostgreSQL 16+ instance — the `postgres` service in
`docker-compose.yml` is only the bundled default. Because the database is startup configuration and
the system's single source of truth, there is no runtime database switcher in the UI: change the
environment variables and restart the server to point at another instance.

Configure the connection with either a full connection string or individual parts:

- **`ARTEX_PG_DSN`**: full PostgreSQL connection URL (for example
  `postgres://artex:pass@db.example.internal:5432/artex?sslmode=require`). When set, it takes
  precedence over the `ARTEX_PG_*` variables and you are responsible for percent-encoding any
  URL-special characters in the username or password.
- **`ARTEX_PG_*` parts** (recommended when passwords contain `/`, `?`, `%`, `@`, `:`, or spaces —
  ARTEX percent-encodes the user and password and removes `ARTEX_PG_PASSWORD` from the environment
  at startup):
  - `ARTEX_PG_HOST` — PostgreSQL host
  - `ARTEX_PG_PORT` — PostgreSQL port (default `5432`)
  - `ARTEX_PG_USER` — database user
  - `ARTEX_PG_PASSWORD` — database password (raw, not URL-encoded)
  - `ARTEX_PG_DBNAME` — database name
  - `ARTEX_PG_SSLMODE` — TLS mode (`disable`, `require`, `verify-ca`, `verify-full`)

#### Compose without the bundled `postgres` service

To run ARTEX against an external PostgreSQL server with Docker Compose, remove the `postgres`
service, the `depends_on` block, and the `pgdata` volume from `docker-compose.yml`, and point
`artex` at your database:

```yaml
services:
  artex:
    image: ghcr.io/linminer/artex-panel:latest
    security_opt:
      - "no-new-privileges:true"
    environment:
      # Option A: individual parts (recommended; percent-encodes special characters)
      ARTEX_PG_HOST: ${ARTEX_PG_HOST:?Set ARTEX_PG_HOST in .env}
      ARTEX_PG_PORT: ${ARTEX_PG_PORT:-5432}
      ARTEX_PG_USER: ${ARTEX_PG_USER:-artex}
      ARTEX_PG_PASSWORD: ${ARTEX_PG_PASSWORD:?Set ARTEX_PG_PASSWORD in .env}
      ARTEX_PG_DBNAME: ${ARTEX_PG_DBNAME:-artex}
      ARTEX_PG_SSLMODE: ${ARTEX_PG_SSLMODE:-require}
      # Option B: full DSN (overrides ARTEX_PG_* when set)
      # ARTEX_PG_DSN: ${ARTEX_PG_DSN}
      ARTEX_JWT_KEY_DIR: /app/keys
    ports:
      - "${ARTEX_BIND_ADDR:-127.0.0.1}:${ARTEX_HTTP_PORT:-7878}:${ARTEX_HTTP_PORT:-7878}"
      - "127.0.0.1:8788:8788"
    volumes:
      - ./data:/app/data
      - ./keys:/app/keys
    restart: unless-stopped
```

#### Local disk usage (`data/`)

Moving PostgreSQL to an external host does **not** move the runtime `data/` directory off local
disk. `data/` still stores spilled HTTP/TCP traffic blobs (`data/traffic/_blobs`), LLM
transcripts, task working files, and local task archives, so heavy workloads can still fill the
host disk if `data/` is on a small volume. Mount `data/` on a suitably sized volume, and consider
setting `ARTEX_ARCHIVE_STORAGE=s3` (see [Task archive storage](docs/task-archive-storage.md)) to
offload cold task archives to object storage.

### Reverse proxy deployment (HTTPS / exposing only 443)

The frontend, API and SSE stream share port 7878 (the binary listens on `127.0.0.1:7878` by
default; the Docker container publishes on `127.0.0.1`), and the activity stream is same-origin by
default, so **no `NEXT_PUBLIC_SSE_BASE` is needed**: expose 443 and keep 7878 internal.

SSE keeps a long-lived connection with continuous pushes, so the proxy **must disable buffering**;
otherwise the browser connects but never receives events.

Redirect plain HTTP first, so a bookmarked `http://` URL never reaches the app unencrypted:

```nginx
server {
    listen 80;
    server_name your.domain.com;
    return 301 https://$host$request_uri;
}
```

Then the TLS server:

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        # 512 MiB combined file limit plus 1 MiB of multipart metadata.
        client_max_body_size 513m;
        proxy_request_buffering off;

        proxy_pass http://127.0.0.1:7878;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        # SSE essentials: buffering off, long timeouts, HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

**Login rate limit behind a proxy**: login allows 10 attempts per minute per client IP. Behind a
proxy every request comes from the proxy's address, so without further setup all users share one
budget and an attacker who fails 10 logins blocks everyone, admin included, for up to 15 minutes.
Keep the `X-Forwarded-For` line and set `ARTEX_TRUSTED_PROXIES` (comma-separated CIDRs, empty by
default) to the address ARTEX sees the proxy connect from:

- **nginx on the host, ARTEX in Docker** (`docker-compose.yml`): the connection reaches the
  container from the Docker bridge gateway (a `172.x` address), not from `127.0.0.1`. Find it with
  `docker network inspect artex_default --format '{{(index .IPAM.Config 0).Gateway}}'` (the network
  is `<project directory>_default`), put `ARTEX_TRUSTED_PROXIES=<gateway>/32` in `.env`, then
  `docker compose up -d`.

For a peer in that list, ARTEX reads `X-Forwarded-For` from the right and takes the first address
that is not a trusted proxy; from any other peer the header is ignored. Trust only proxies you run:
a trusted peer can claim any client address.

**Security headers**: every response carries `X-Content-Type-Options: nosniff`, a same-origin
referrer policy and a `frame-ancestors 'self'` CSP; console documents additionally get a
`Permissions-Policy` and COOP/CORP. `Strict-Transport-Security` is sent only when the request is
known to be HTTPS: directly over TLS, or via `X-Forwarded-Proto: https` from a trusted proxy. The
same list above enables it, so with nginx in front, the 443 server answers with HSTS after you set
`ARTEX_TRUSTED_PROXIES`.

> Only when SSE needs a different origin from the page (e.g. a dedicated subdomain) should you set
> `NEXT_PUBLIC_SSE_BASE` **at build time** (it is baked into the static bundle during `next build`;
> setting it at container runtime has no effect).

---

## Operations

### Troubleshooting an empty tool call

In the task's session transcript, expand the affected tool call and compare **Command** and
**Output**. The `UNTRUSTED_OUTPUT` markers identify the boundary around tool output. They are
expected and should stay enabled while troubleshooting.

- **Command shows `{}`.** The recorded tool input is an empty JSON object. For a tool that
  requires a command, this means its command argument was missing. Check which model and version
  produced the call.
- **Command shows `(empty)` or `(failed to load)`.** The transcript has no input detail to display
  or could not fetch it. If the session record contains a command, include that discrepancy in a
  report.
- **Output shows `[]`.** This is the recorded result body. Check the row's success or failure
  indicator and its input separately before drawing conclusions about what ran.

For a recurring problem, share the ARTEX version or commit, the model and version, and a sanitized
excerpt of the affected input and result. Remove credentials, target data, and other sensitive
content before sharing.

### Reviewing a published vulnerability advisory

See [Reviewing a published vulnerability advisory](docs/operator-advisory-review.md) for the
CVE and GHSA review workflow.

### Backups

`scripts/backup.sh` dumps the Postgres database (and optionally the data directory) with
timestamped output and rotation:

```bash
scripts/backup.sh --with-data          # db dump + host data/ archive, keep 14
scripts/backup.sh --keep 7             # db only, keep 7
```

> **With `docker-compose.desktop.yml` (named volumes):** `--with-data` archives the host `./data`
> directory, not the Docker-managed `data` volume. Back up the named volume directly via
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data`
> (use `-f docker-compose.ghcr.yml -f docker-compose.desktop.yml` for GHCR), or archive it with
> `docker run --rm -v <project>_data:/from:ro -v "$PWD/backups":/to alpine tar -czf /to/artex-data.tar.gz -C /from .`
> (where `<project>_data` is the Compose project's `data` volume — inspect volume names with
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml config --volumes` and
> `docker volume ls`; back up the project's `keys` volume the same way).

With the `postgres` service running and the target database empty, restore the dump:

```bash
gunzip -c backups/artex-db-<timestamp>.sql.gz | docker compose exec -T postgres \
  sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

Stored secrets (LLM API keys, proxies and gateway custom headers, MCP env, task credentials, notification channel config,
the chat bot token,
Brave/Tavily search keys, web search and global proxies, the execution spec of custom tools, the
capture-proxy rewrite rules) are
encrypted in the database with the key in `keys/secret.key` (generated at first start, mode 0600,
next to `jwt.key`). **A database backup without that key cannot restore those secrets**: back up
`keys/` with the dump, separately. Deployments without a persistent disk set
`ARTEX_SECRET_KEY` (32 bytes, base64 or hex, e.g. `openssl rand -base64 32`). ARTEX refuses to start
when the database holds encrypted secrets and no key is available.

Daily cron example (03:20, operator crontab):

```
20 3 * * * cd /path/to/ARTEX && scripts/backup.sh --with-data >> backups/backup.log 2>&1
```

### Updating and upgrading

> Upgrading swaps the program and never touches data: the Postgres volume `pgdata`, `./data`
> (traffic index, task files, transcripts), `./keys` (`jwt.key`, `secret.key`) and `./skills` are
> preserved. **No manual database step is needed**: on every start ARTEX applies its embedded
> `schema.sql` baseline, then any pending numbered migration from `db/migrations/`, in order, each
> in its own transaction. Restarting the new binary is the upgrade. Back up `./data`, `keys/` and
> the database before upgrading.

> **On the [Docker Desktop overlay](#docker-desktop-on-windows-and-macos) (Windows/macOS)**, `data`,
> `keys` and `skills` are named volumes rather than host directories. `data` and `keys` carry across
> upgrades the same way, but the `skills` volume is seeded from the image only when it is first
> created, so a newer image's updated built-in skills do not reach an existing volume. After
> upgrading, either refresh it from a local checkout with `docker compose -f docker-compose.yml -f
> docker-compose.desktop.yml cp ./skills/. artex:/app/skills`, or — for GHCR installs without a
> checkout — stop the stack first (`docker compose -f docker-compose.ghcr.yml -f
> docker-compose.desktop.yml down`, or `-f docker-compose.yml` for local builds) before removing the
> volume (`docker volume rm <project>_skills`, checking the project's volume name via `docker compose ... config --volumes` / `docker volume ls`) so the next start re-seeds built-in skills from the new
> image (alternatively, bind-mount a host directory of custom skills).

**Update banner (opt-in, off by default)**: start ARTEX with `ARTEX_UPDATE_CHECK=1` to ask the
public GitHub releases API for the latest tag, at most once per 24 hours (cached in memory; a
failed check is not retried within that window). When the release is newer, the web UI shows a
dismissible strip linking to Releases. The request sends only `User-Agent: artex-update-check`.
Unset, ARTEX makes no update request and shows no banner.

#### Upgrading from a clone made before 2026-10-23

The repository history was rewritten that day to drop a personal email address from the commit
metadata. A clone made before then cannot fast-forward, and `./update.sh` now stops instead of
silently rebuilding stale code. Recover once, then upgrade normally:

```bash
git stash                 # only if you have local changes
git fetch origin
git reset --hard origin/main
git stash pop             # only if you stashed
```

Your data is unaffected: `./data`, the `pgdata` volume and `./skills` are not part of git history.

#### Option 1: one-click update script

```bash
cd ARTEX
./update.sh
```

The script optionally `git pull`s, then offers **① Docker update** (rebuilds the panel, runner and
sandbox images, then recreates `artex` and `artex-runner`) or **② local build update** (rebuild the
frontend static assets, then recompile `./artex`; restart the process for it to take effect).

#### Option 2: Docker (Compose or GHCR image)

```bash
cd ARTEX
git pull
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d artex artex-runner
docker image prune -f            # optional
```

The `--profile build-only` build keeps the per-task sandbox images current with the checkout, the
same as `./update.sh` does; without it a pull that changed `Dockerfile.worker` or
`Dockerfile.egress-proxy` would leave the running stack on the old images (#900).

If you run the prebuilt Compose stack from the released images, the update is:

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

---

## Development

ARTEX runs only in its container (it is fail-closed on agent isolation), so develop against the
Docker stack and run the frontend dev server on top:

```bash
scripts/dev-compose.sh up -d --build    # backend :7878 + traffic proxy :8788 (isolated, as in prod)
cd web && npm run dev                    # UI on :5173, /api reverse-proxied to :7878, hot reload
```

After a backend change, rebuild the one service: `scripts/dev-compose.sh build artex && scripts/dev-compose.sh up -d artex`.
On Docker Desktop (macOS/Windows), add the `docker-compose.desktop.yml` overlay so the isolation
self-test passes (see [Installation](#installation)).
- Tests: `go test ./...`
- Reproduce the fast CI checks locally: `./scripts/verify.sh` (add `--full` for `-race` and the static web build; add `--security` for `govulncheck`)
- Security scan: install `govulncheck` and run `./scripts/verify.sh --security` (CI runs this on every push and pull request)
- Mock preview (no backend): `cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

---

## Architecture

ARTEX is an **LLM multi-agent-driven autonomous penetration testing system**: a Go monolithic
backend (with the Next.js UI embedded) + PostgreSQL. Agent capabilities come from the
[`norma`](https://github.com/Autumn-27/norma) SDK (`agentcore` / `tool` / `permission` / `harness` /
`memory` / `transcript`). At its core is the **dual-graph architecture**, plus two autonomy
mechanisms: **process-level information exchange between workers** and the **planner's multi-round
shared todolist**.

```mermaid
flowchart TB
  subgraph FE["Frontend Next.js (go:embed embedded single binary)"]
    UI["Dashboard · Tasks · Assets · Coverage graph · Traffic · Workspace · System settings"]
  end
  subgraph SRV["server (Go net/http)"]
    API["REST /api/*  JWT auth  SSE"]
    ENG["engine scheduling loop"]
    MGR["Manager  task/engine/store lifecycle"]
  end
  subgraph AG["agent (norma SDK)"]
    GO["goals  goal decomposition + scope extraction"]
    PL["planner  the planner (sole intent generator)"]
    WK["worker  executor ×N"]
    MA["mainagent  human-in-the-loop"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["Asset graph  assets / companies / task_scope"]
    EGRAPH["Exploration graph  exploration_nodes / anchors / activity"]
  end
  subgraph SUB["Supporting subsystems"]
    PROXY["Traffic recording proxy  MITM + CA tracing"]
    GUARD["guard / intercept  tool approval gate"]
    ENR["enrich  DNS / HTTP async enrichment"]
    EXT["MCP · skills · memory · report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"Bash / HTTP fully traced"| PROXY
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

| Layer | Responsibility |
| --- | --- |
| **Frontend** | Next.js static export embedded via `go:embed`; tasks, assets, exploration and coverage graphs, traffic, human-in-the-loop chat |
| **server** | `net/http` routing, JWT auth, SSE; `Manager` owns tasks, engines and DB stores |
| **engine** | One `plannerLoop` + N worker goroutines per task; intent claiming, timeout/pause/drain |
| **agent** | goals / planner / worker / mainagent; `ToolSet` exposes the dual graphs as LLM tools |
| **db** | PostgreSQL persistence (pgx); embedded schema and numbered migrations applied at startup |
| **Supporting** | Recording MITM proxy, approval gate, async enrichment, MCP/skills/memory/report |

For the code-level map (execution flow, trust boundaries, decisions) see
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); for startup, configuration precedence,
backup and key rotation see [docs/OPS.md](docs/OPS.md).

---

## Security

Please report vulnerabilities privately through GitHub Security Advisories; see
[SECURITY.md](SECURITY.md).

Operational security properties:

- **Secrets at rest**: LLM keys/proxies/gateway headers, MCP environment, task credentials, notification config,
  the chat bot token,
  search keys, proxies, custom-tool execution specs, capture-proxy rewrite rules and traffic
  evidence snapshots are encrypted
  with AES-256-GCM using `keys/secret.key` (or `ARTEX_SECRET_KEY`). ARTEX refuses to start when
  encrypted data exists and no usable key is available.
- **First-run claim**: `/setup` requires a one-time token printed at startup; the UI binds to
  `127.0.0.1` by default.
- **Login protection**: 10 attempts per minute per client IP, with `ARTEX_TRUSTED_PROXIES` for
  correct client attribution behind a reverse proxy.
- **Untrusted tool output**: framed as data for every agent by default (prompt-injection boundary).
- **Release integrity**: every release image carries a CycloneDX SBOM and a GitHub build provenance
  attestation; see [docs/PROVENANCE.md](docs/PROVENANCE.md) to verify.

---

## About this project

This repository is the actively maintained community continuation of ARTEX, originally by [Autumn-27](https://github.com/Autumn-27). It diverges from the original with its own features and fixes, tracked in [CHANGELOG.md](CHANGELOG.md), under the same AGPL-3.0 license. The original repository is no longer public, so the link points to the author profile.

---

## References and prior art

- [Cairn](https://github.com/oritera/Cairn)
- Approval-details UI inspired by [AegisHook](https://github.com/RuoJi6/AegisHook)

---

## License and disclaimer

### Open source license

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**; see the
[LICENSE](LICENSE) file for the full terms.

Anyone may use, modify and distribute this project, but **derivative works must also be open-sourced
under AGPL-3.0**; in particular, **if you modify this project and provide it to users over a
network (for example as an online service), you must make the corresponding complete source code
available to those users**.

> **Important**: the open source license does not restrict how the software is used. The usage
> restrictions and disclaimer below are additional terms from the maintainers.

**ARTEX is an offensive-security tool. Use it only against systems you own, or that you are
explicitly authorized to test (your own lab, your organization's assets, or a bug bounty /
vulnerability disclosure program's targets within its published scope and rules of engagement).
Any use without authorization violates these terms.**

### Permitted use

- Read, learn and study this project's source code;
- Run it against systems you own or in isolated lab environments;
- Run it against authorized bug bounty / vulnerability disclosure targets, within their published
  scope and rules of engagement;
- Academic research and code review.

### Prohibited actions

- Scanning, probing, exploiting or attacking any website, online service or networked system
  without the explicit authorization of its owner;
- Testing outside a program's published scope, or in violation of its rules of engagement;
- Illegal intrusion, data theft, extortion, denial of service, or any destructive or criminal
  activity;
- Any use that violates the laws and regulations of your country or region.

### Compliance responsibility

Users must comply with all laws and regulations of their country or region regarding cybersecurity,
data protection and computer crime. **All legal liability and consequences arising from the use of
this tool are borne by the user.**

### Running it against your own estate

Internal authorization still matters. "Your own assets" is not a blanket license: get documented
sign-off and a defined rules-of-engagement scope before pointing ARTEX070 at production systems, and
treat that authorization the way you would an external engagement.

- **Autonomous offensive actions.** ARTEX070 runs real tools against live targets and can act
  without a human in the loop when you enable Turbo or auto-approval. You are responsible for what
  it does in your environment — set scope rows, target gates, deny rules and budgets before you let
  it run unattended, and expect that exploitation attempts can disrupt or destabilize the systems
  under test.
- **Sensitive data in findings.** Captured traffic, evidence snapshots and findings routinely
  contain real secrets and personal data from the systems you test. Protecting that data is your
  responsibility: control who can reach the panel, keep secrets encrypted at rest (ARTEX does this
  by default), use the redacted display mode and the recorder-retention controls, and apply your own
  retention and access policies to the database and its backups.
- **No warranty, operator-borne risk.** As stated below, ARTEX070 is provided "as is" with no
  warranty and the operator bears all operational and legal risk of running it — reinforced by the
  AGPL-3.0 license, which likewise disclaims warranty and liability.

### Disclaimer

This project is provided "as is", without any express or implied warranty. The authors and
contributors are not liable for any direct or indirect loss, data loss, system damage or legal
dispute caused by the use of this tool (whether used properly or not). **Downloading, installing or
using this project means you have read, understood and agreed to all of the above terms.**

## Container Sandbox (`ARTEX_SANDBOX=required` default)

> **Breaking change:** `ARTEX_SANDBOX` defaults to `required`. Agent commands
> (`Bash`, shell, custom command/script tools) execute inside disposable per-task
> `artex-worker` containers via `artex-runner` rather than on the panel container.
> If `artex-runner` is unavailable, ARTEX refuses to start tasks and pauses
> running tasks with no local fallback. To explicitly opt out for local
> development, set `ARTEX_SANDBOX=off` (logs a loud startup banner and writes
> `sandbox=off` into each task's event log).

The runner, worker and proxy services are part of `docker-compose.yml` and the
GHCR compose file. `install.sh` and `update.sh` generate `ARTEX_RUNNER_TOKEN` and
build the three images:

```bash
./install.sh          # first install
./update.sh           # existing checkout
```

Manual, from a source checkout:

```bash
# Put ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32) in .env once.
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

From the published images:

```bash
# ARTEX_RUNNER_TOKEN must be set in .env.
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

`docker-compose.sandbox.yml` remains as a compatibility overlay for existing
commands; it is no longer required.

See [`docs/SANDBOX.md`](docs/SANDBOX.md) for the runner API, per-task internal
network, HTTP/SOCKS5 egress allowlist proxy, and security boundary.
