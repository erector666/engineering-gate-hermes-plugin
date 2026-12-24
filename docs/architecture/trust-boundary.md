# Engineering Gate — Trust-Boundary Specification

- **Status:** Phase 0 architecture decisions resolved; not implemented.
- **Date:** 2026-12-22
- **Related:** [ADR index](../adr/README.md), [implementation plan](implementation-plan.md), existing lifecycle in `PRD.md` and current code in `engineering-gate/`.

## 1. Purpose

Engineering Gate is a deterministic governance runtime for agent-driven mutations. It preserves the existing lifecycle and implemented guarantees while removing the current dependency on Hermes and on a hardcoded model provider. This document defines trust boundaries, worker permissions, failure behavior and acceptance tests. It distinguishes implemented from proposed controls.

## 2. Lifecycle to preserve

`INTAKE → INSPECT → ANALYZE → PLAN → BLAST_RADIUS → PLAN_REVIEW → AWAITING_APPROVAL → APPROVED → IMPLEMENTING → VERIFYING → RESULT_REVIEW → HANDOFF → COMPLETED`

Terminal states are preserved: `COMPLETED`, `CANCELLED`, `REJECTED`, `FAILED` (current definitions `engineering_gate_core/models.py:36-52`). No stage skipping; plan revisions invalidate prior approval; each mutation is separately authorized; verification records observed command evidence; plan/result review and handoff remain required. No feature expansion beyond the approved architecture decisions.

## 3. Principals and trust zones

| Principal | Trust | Permissions / limits |
|---|---|---|
| Human requester / approver | Trusted only through an authenticated channel | Reviews authoritative daemon data and approves exact revision via independent Gate CLI when organizational policy requires; no agent impersonation |
| Active agent / harness | Untrusted | Read-only OS access to protected workspace; may submit requests through adapter; proposes plans; cannot manipulate authority/state/decisions/keys; no ambient governed remote credentials |
| Harness adapter | Untrusted bridge | Runs under harness user; translates tool calls/context into requests and applies decisions; no policy/state/approval ownership |
| Gate daemon | Governance authority | Owns lifecycle, policy, approvals, leases, audit and reviewer **public-key registry**; separate daemon authorization keys; does not execute project code or hold reviewer private signing keys |
| Reviewer provider | External, policy-controlled | Separate service; holds its own private signing key; receives bounded structured packet as untrusted data; restricted read-only inspection tools on **immutable snapshots only**; returns structured signed verdict; no mutation tools, live workspace, daemon state or governance credentials |
| Execution worker | Scoped local/remote mutation worker | Separate UID/process; applies exact authorized local mutation or remote connector operation under fresh one-shot daemon authorization; no governance state, signing keys, approvals or daemon credentials |
| Verification supervisor | Trusted daemon-owned component/service | Owns/protects acceptance criteria, verification specification, required-test manifest and criteria mapping; validates worker evidence; does not execute untrusted project code |
| Verification worker | Restricted untrusted-code executor | Separate UID/process; read-only immutable snapshot; isolated disposable output; executes approved verification commands; no protected workspace writes, network by default, governance state/keys/credentials |
| Protected workspace | Governed asset | Agent read-only; writes applied only via scoped execution worker under authorization; immutable snapshots used for verification/release |
| Remote resources (API, MCP, DB, deployment) | Governed external assets | Not protected by local OS permissions; require daemon-policy-authorized connector/gateway/credential broker; no direct agent credentials or unlisted operations |

## 4. Assets

- Gate state DB, policy/configuration, approvals, leases, audit
- Daemon authorization keys; reviewer **public-key** trust registry and revocation metadata
- Reviewer private signing keys (outside daemon, in reviewer provider/service only)
- Plan revisions, approval packets and review artifacts
- Protected workspace files and immutable snapshots
- Verification commands, outputs and evidence digests
- Remote credentials/references managed by least-privilege broker, never exposed to agent

## 5. Flows

1. **Request:** Agent submits task/plan/mutation request through adapter. Daemon treats every agent-originated assertion as untrusted.
2. **Plan/approval:** Daemon binds plan to task/workspace/revision/digests. Automatic PlanReview producer runs at `PLAN_REVIEW` (ADR-0011). Human approval is required according to deterministic organizational policy; if required, human reads authoritative daemon data through independent CLI and approves exact revision.
3. **Authorization:** Daemon deterministically checks task, plan revision/digest, scope, approval receipt/policy waiver, risk policy, fresh single-use authorization and any required semantic review. One-shot lease prevents replay; semantic review cache is never authorization.
4. **Local write:** Only scoped execution worker applies approved local mutation to protected workspace under fresh one-shot permit. Agent has OS read-only access; daemon does not write/execute project code.
5. **Remote mutation:** Only configured remote connector/execution worker performs exact policy-authorized API/MCP/database/deployment operation using least-privilege brokered credential. Local OS restrictions do not authorize remote operations; missing connector/capability/policy denies.
6. **Verification:** The trusted verification supervisor validates the protected acceptance criteria/spec/required-test manifest, then daemon dispatches approved command spec and immutable snapshot reference to restricted verification worker. Worker returns observed per-test/command results; supervisor rejects missing, skipped, replaced or tampered tests and records evidence. Exit code alone never proves correctness. Worker has no state/keys/credentials.
7. **Result/handoff:** Automatic ResultReview producer evaluates actual artifact diff/digests + verification evidence at `RESULT_REVIEW`; existing transitions to `HANDOFF`, `IMPLEMENTING` fix loop or `PLAN` remain. Human approval policy still applies where configured. Verification failure after write is not automatic rollback.

## 6. Enforcement boundary and worker permissions

### OS-enforced local boundary

- Dedicated Linux user/systemd service for daemon.
- Protected daemon-owned state/key directories inaccessible to harness/agent/workers.
- Agent/harness UID is OS-enforced **read-only** on protected workspace paths.
- Local mutations only through separate scoped execution worker; verification only through separate verification worker on immutable snapshot.
- Disabling/removing adapter must not make protected paths writable or mutate remote resources.

### Worker isolation

| Worker | Can | Cannot |
|---|---|---|
| Execution worker (local) | Apply exact authorized local mutation to protected workspace under one-shot permit; report bounded result/audit evidence | Read/write governance state, keys, approvals, audit or daemon credentials; widen target/scope; run arbitrary project code; act without fresh permit |
| Remote connector/worker | Perform exact authorized remote API/MCP/DB/deployment operation with scoped brokered credential; return result/audit evidence | Use ambient credentials; access unlisted resource/action; access daemon state/keys; bypass connector policy |
| Verification worker | Read immutable snapshot; execute approved verification commands; write isolated disposable output; return exit code/timeout/output digests/summary | Write protected workspace/live snapshot; network by default; read governance state/keys/credentials; self-approve |

### Remote boundary

- Explicit remote operation normalization and per-operation policy are mandatory.
- Agent/harness must have no direct governed remote credentials or bypass path.
- Daemon/connector authorization binds connector identity, resource, action, parameters digest and credential reference; unlisted operations denied.
- OS filesystem restrictions alone do **not** protect remote resources.

## 7. Failure behavior

- Missing worker/connector/policy/capability or unavailable daemon → deny or suspend pending task; no mutation.
- Missing/unknown organizational approval policy → default fail-closed for human approval; policy-required approval cannot be waived by adapter/agent.
- Missing required semantic reviewer/provider → fail closed/suspend at that milestone; low-risk deterministic path may proceed only when risk policy explicitly allows.
- Required model escalation must be **independently observable** where supported (gateway/provider telemetry or signed usage attestation), not merely adapter-asserted; unsupported or unverifiable required escalation suspends the task, no further mutation (ADR-0009).
- Trusted cancellation: authenticated daemon control channel; cancellation before worker commit prevents mutation; after commit is uncertain; unresponsive worker blocks further mutation. **Mutation-budget exhaustion is not model-inference termination**; actual inference termination requires independently observable adapter/provider cancellation or task suspension.
- Worker/connector crash after attempting mutation → uncertain result; no automatic retry/reuse; audit + human inspection required.
- Verification worker unavailable/timeout/missing result → failed/inconclusive evidence; no further mutation; no automatic rollback.
- Required model escalation unsupported by adapter/harness → daemon suspends task, no further mutation (ADR-0009).
- Unknown mutation tool/operation/remote action, malformed protocol, stale/replayed authorization or state corruption → fail closed.
- No LLM/trusted reviewer decision can replace deterministic lifecycle, authorization or verification evidence.

## 8. Implemented now vs proposed

### Implemented in current repository branch (development preview; not production-ready)

- Host-neutral Python core value objects/lifecycle transition rules
- Canonical plan digest and approval-packet binding
- Ed25519 signed reviewer verdict verification
- One-shot authorization lease lifecycle (`ACTIVE → RESERVED → CONSUMED / CONSUMED_UNCERTAIN`)
- Gate-owned `write_file` path with readback
- Gate verification runner executes approved argv commands and records observed evidence (in-process, not sandbox)
- SQLite state store with schema validation, private file checks and restart lease reconciliation
- Hermes 1.0.3 adapter (Phase 1 reference; legacy 0.21.4 execution-interceptor path retained): fail-closed pre-tool hook and Telegram approval correlation
- Separate reviewer service over Unix socket (SO_PEERCRED; currently fixed OpenAI model)
- Exact `write_file` mutation shape only; tool-level enforcement only
- No automatic PlanReview/ResultReview producer; tests construct artifacts directly

### Proposed — Phase 0 decisions, not implemented

- Dedicated Linux daemon user/systemd service and protected daemon state/keys
- Separate reviewer private signing keys vs daemon authorization keys; daemon reviewer public-key registry
- OS read-only agent workspace; scoped execution worker; separate verification worker
- OS peer-authenticated versioned socket protocol for adapter/CLI/workers
- Independent authenticated Gate CLI and deterministic organizational approval policy
- Pluggable reviewer providers, deterministic risk policy, milestone/high-risk semantic review, evidence-only review caching
- Automatic PlanReview and ResultReview producers
- Local-vs-remote mutation policy; remote connectors/credential brokers; capability manifests
- Model escalation policy with adapter capability declaration and task suspension when unsupported
- Execution budgets, progress detection, review caching, crash recovery, immutable snapshots, risk classification, prompt-injection hardening
- Versioned daemon/CLI/worker/adapter packaging and mandatory conformance tests

## 9. Explicit non-guarantees

- No claim current implementation is an OS sandbox or remote policy enforcement.
- No claim current Hermes-only coverage generalizes to another harness.
- No claim proposed controls are deployed or independently verified.
- No LLM is trusted for state transitions, authorization or verification results.
- No automatic rollback on failed verification after committed write.
- OS filesystem restrictions alone do not protect remote API, MCP, database or deployment resources.

## 10. Acceptance tests (Phase 0 boundary)

1. **OS local:** agent UID cannot write protected workspace with adapter disabled; execution worker writes only exact authorized path; verification worker cannot write workspace.
2. **Worker isolation:** execution/verification workers cannot read state DB, approvals, reviewer/daemon keys or daemon credentials; cross-UID tests.
3. **Remote:** connector-disabled path denies; agent has no ambient remote credentials; unlisted API/MCP/DB/deploy actions denied; connector audit present.
4. **Human approval:** authenticated CLI only for required policy; agent/adapter cannot self-approve; stale/replayed/wrong-revision receipt rejected; policy-waived path records policy version/decision.
5. **Review:** PlanReview/ResultReview producers create typed artifacts; high-risk missing provider suspends; routine low-risk deterministic path works; semantic review not on every write; review cache never authorizes. Reviewer snapshot tools: read/list/search/diff on immutable snapshot succeeds; write, live-workspace, network/daemon/state access and path escape denied.
5a. **Execution permits:** signed one-shot permit bound to task/plan/operation/target/params digest; wrong/expired/revoked/replayed permit denied; concurrent attempts one RESERVED; crash/ambiguous → CONSUMED_UNCERTAIN; worker no side effect on validation failure.
5b. **Verification supervision:** supervisor rejects tampered/skipped/missing required tests, coverage gaps, fake PASS with exit 0; worker cannot alter criteria/spec/tests; supervisor does not execute project code.
5c. **Cancellation/escalation:** cancel before commit prevents mutation; after commit uncertain; mutation-budget exhaustion does not claim inference termination; independently observed escalation required; unsupported/unverifiable → suspended.
6. **Key separation:** reviewer private key inaccessible to daemon/workers; daemon registry holds public keys only; daemon authorization key distinct.
7. **Authorization:** semantic review cache hit + stale authorization still denied; fresh single-use permit required; replay/expiry/revocation denied.
8. **Lifecycle:** all states including terminal states preserved; skip/out-of-order/evidence-free transitions denied; plan revision invalidates approval.
9. **Escalation:** required model escalation unsupported/unverifiable by adapter suspends task; independently observed escalation recorded; no mutation while suspended.
10. **Failure/crash:** worker crash uncertain; restart reconciles reserved leases; no automatic reuse or rollback; malformed protocol/state fails closed.
11. **Performance baseline:** controlled benchmark against frozen baseline measures task completion, false approvals (must be 0), false rejections, correction cycles, authorization latency, model calls, wall time, tokens and cost per successful task; candidate outside ADR-0012 gates is blocked.
