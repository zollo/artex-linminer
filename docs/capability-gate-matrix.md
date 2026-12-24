# Capability / gate matrix (Tier 1)

This is the **Tier 1 — capability-firewall completeness audit** deliverable from
[`docs/untrusted-data-firewall-design.md`](untrusted-data-firewall-design.md). Tier 0
(framing consistency) narrows how the model *reads* untrusted text; Tier 1 proves the
thing that actually contains it — the **action plane** — is complete: every tool that can
touch the network, the filesystem, scope, credentials, or persistent state is bound to a
**deterministic, operator-derived gate**, with no path where model output alone widens the
enforced envelope.

The claim this matrix defends:

> **Model output alone cannot widen the enforced target envelope.** Every agent-writable
> scope path writes either coverage-only scope that no dialer consults, or a *pending
> approval request* an operator must satisfy. The enforced envelope is the set of
> operator-approved scope rows fed to the egress policy, plus operator pins / exemptions /
> egress-grants read by the target gate.

File:line references are to the tree at the time of writing; the guard tests at the end are
what keep the matrix honest as the code moves.

## The two planes and the single chokepoint

There are two enforcement planes:

1. **Target / egress plane** (network destinations). A single PreToolUse hook —
   `guard/guard.go` `preToolUse` → `applyIntercept` — runs on *every* tool call and fans
   out to the target gate (`intercept.Interceptor.CheckTargets`, `intercept/target_gate.go`),
   the connection-time gate (`intercept.dialTarget`, `intercept/target_dial.go`; re-checks
   the actual address dialed), the redirect-hop gate (`intercept.RedirectCheck`,
   `intercept/target_redirect.go`), and — in sandbox mode — the per-task egress policy
   (`sandbox.EgressPolicy`). This hook is the chokepoint; the dial-time and redirect gates
   are independent defense-in-depth below it.
2. **Asset / scope-write plane** (DB rows that define what is "in scope"). Guarded per tool
   by `db.EvaluateAssetGate` (block/allow rules, fail-closed on a rule-load error). Agent
   writes land as **coverage scope, not enforced** — never copied into the egress envelope.

The envelope the egress policy enforces is read from **operator-approved rows only**:
`server/sandbox.go` reads `task_scope WHERE approved_by_operator=true`, and company grants
are frozen at operator-approval time in `task_scope_egress`. Agent-written rows carry
`approved_by_operator=false` and are never fed to the policy. A scope-read error fails
closed (`NETWORK_POLICY_UNAVAILABLE`; never a stale or empty-list fallback).

The target gate is **fail-safe by construction**: `intercept/target_extract.go`
`extractDeclared` scans every tool *not* named in the `noTargetTools` allowlist for a
declared target. A tool added later is therefore gated by default — it has to be *explicitly*
added to `noTargetTools` to be treated as declaring no target, and that is exactly what the
guard tests pin.

## The matrix

| # | Surface | Tool / path (file) | Deterministic gate(s) | Model-only widen? |
|---|---------|--------------------|-----------------------|-------------------|
| 1 | HTTP fetch | `WebFetch` (`agent/webfetch.go`) | `PinnedDialer` → `dialTarget` (connection-time) + `RedirectCheck` (per hop) + sandbox `EgressPolicy.CheckURL`; name resolved only if operator-approved | **No** — approval is a human click; an unapproved name is never resolved |
| 2 | Shell / command | `Bash`, `shell_open/send/read`, `Monitor` (`agent/sandbox.go`, `agent/sandbox_shell.go`) | Command scanned for targets by the gate; in `ARTEX_SANDBOX=required` the command runs in the operator-scoped runner container, outbound traffic proxy-enforced (fail-closed, no local fallback) | **No** |
| 3 | MCP / deferred dispatch | `ExecuteExtraTool` (unwrapped by `intercept.UnwrapExtraTool`) | Gate unwraps and scans the inner call; `ExecuteExtraTool` + `Monitor` are in `defaultEnabledTools`, which an unset/malformed setting can never disable | **No** |
| 4 | Scope declaration | `network_access` (`agent/network_access.go`) | `HostInScope` / `IsNeverAllowedIP` / operator block rules; otherwise files a **pending approval request** (`AddAgentScope`, source `agent`) | **No** — cannot grant access, only report or request it |
| 5 | Scope / asset write | `add_task_scope`, `add_company_scope`, `insert_assets` auto-scope (`agent/tools_insert.go`) | `db.EvaluateAssetGate` (block/allow, fail-closed) before write; the write is **coverage-only** (`approved_by_operator=false`), never the egress set | **No** — writing a scope row does not approve a target |
| 6 | Asset intake | `ingest_bbot`, `ingest_scan_output` (`agent/bbot_ingest_tool.go`, `agent/scan_ingest_tool.go`) | Parsed assets funnel through the same `insert_assets` asset gate; bbot keeps only `scope_distance==0`; file read confined to the work dir (symlink/hardlink/`..` refused) | **No** — same coverage-only auto-scope as #5 |
| 7 | Filesystem | `Read/Write/Edit/MultiEdit/LS/Glob/Grep` (`agent/filetools.go`) | `openWorkRoot` (`os.Root` below the data dir; absolute/`..`/symlink/hardlink escapes refused, syscall-enforced) + privilege drop to the unprivileged executor | **No** — hard-confined to the run's working directory |
| 8 | LLM-graph judges | edge adjudicator, chain reasoner, root-cause clusterer, WAFIR synthesizer (`db/`, `server/`) | Emit data-plane overlays / rules only; consumed by humans or by other *gated* agents (e.g. the 2-tool retester, which cannot forge), never actuating | **No** — no path to an action plane |

### Residual surfaces (no action-plane reach, noted for completeness)

- **Credentials** — `save_task_credential` / `list_task_credentials` (`agent/tools_creds.go`)
  are per-task DB writes/reads gated only by task context. They perform no egress and touch
  no scope/target envelope, so no target gate applies. This is an at-rest secret surface,
  not an envelope-widening path.
- **LLM-provider transport** — the Bedrock gateway (`agent/bedrock_gateway.go`) and the
  provider conn-test (`agent/provider.go`) are control-plane calls to the inference provider,
  not agent-directed actions against a target. They intentionally do not pass through
  `CheckTargets`; they are out-of-band egress, governed separately from the action plane.

### Not gates (naming traps clarified)

- `agent/egress_denials.go` — planner-facing **display** of proxy denials (read-only report).
- `egress/egress.go` — a rate / noise **governor** (token-bucket pacing), not an allowlist.
- `agent/gate_constant.go` — a behavioral **sweep / constant-response loop detector** (it also
  underpins the Part-2 decoy-suspected signal), not a network gate.
- `agent/discovery_gate.go` — a discovery-**completeness** quality gate, not a target gate.
- `agent/fact_scope.go` — per-fact **observation-scope** metadata, not scope mutation.

## What keeps this matrix honest

Three guard tests encode the completeness invariants; a new action-capable tool that skips a
gate breaks at least one of them:

- `agent.TestDomainToolsDeclareNoTarget` (`agent/target_gate_tools_test.go`) — the **negative**
  side: every built-in domain tool is read by the gate as declaring no target. A domain tool
  added without being taught to the gate fails here.
- `intercept.TestConnectionToolsAreTargetScanned` (`intercept/connection_tools_gated_test.go`)
  — the **positive** side: each connection / dispatch surface (WebFetch, Bash, Monitor,
  `shell_open/send`, `ExecuteExtraTool`) is read by `ExtractTargets` as naming its target, and
  none of them sits in `noTargetTools`. Slipping a connection tool into the no-target allowlist,
  or breaking its extraction branch, fails here.
- `intercept.TestDefaultEnabledToolsCoverExecutors` /
  `TestEnabledToolsFromSettingNeverDisablesTheGate` (`intercept/default_tools_test.go`) — the
  **dispatch-coverage** side: the executors that fan out to MCP / deferred / background calls
  stay gated, and no unset/malformed setting turns the rule system off.

## Caveat

The enforced egress allowlist internals (`sandbox.EgressPolicy.ResolveAndCheck` / `CheckURL` /
`SetDeny`) live in the `sandbox` package; this audit read their call sites and their
operator-approved scope source (`server/sandbox.go`) but did not audit the policy's own
matching internals. A follow-up pass over the `sandbox` package would close the loop on the
enforced-envelope claim end to end.
