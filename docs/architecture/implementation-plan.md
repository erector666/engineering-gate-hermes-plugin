# Engineering Gate — Dependency-Ordered Implementation Plan

- **Status:** Phase 0 resolved; implementation not started.
- **Date:** 2026-12-22
- **Scope:** Architecture decisions only in Phase 0; no production code changes until independent review.

## Phase 0 — Architecture decisions (this change)

**Output:** Updated ADRs 0001–0011, trust-boundary specification, implementation plan.

**Acceptance gate:**
- All ten Phase 0 decisions recorded with trust boundaries, worker permissions, failure behavior and acceptance tests.
- Reviewer private signing keys separated from daemon authorization keys; daemon owns reviewer public-key registry.
- Local OS filesystem enforcement explicitly separated from remote API/MCP/DB/deployment enforcement.
- Existing lifecycle states including terminal states preserved.
- No implementation code modified; independent architecture review pending.

## Phase 1 — Core contract and deterministic policy foundation

**What:** Freeze pure core interfaces and deterministic policy models: lifecycle (including terminal states), operation normalization, scope, path policy, risk classification, organizational human-approval policy, review milestone policy, escalation policy schema, immutable evidence digests. Specify automatic PlanReview/ResultReview producer interfaces. Do not add daemon/worker code yet.

**Depends on:** Phase 0.

**Acceptance gate:**
- Clean-environment core import has no Hermes/Claude/OpenAI/MCP runtime dependencies.
- All existing lifecycle/state/signed-authorization/lease tests pass unchanged.
- Deterministic policy unit tests cover risk classes, human-approval configuration, semantic-review milestones, escalation policy and default-deny unknown operations.
- Existing guarantees listed in `README.md:22-33` mapped to regression tests; no guarantee dropped.
- No reviewer private key or model vendor hardcoded in core interfaces.

## Phase 2 — Protected state, key separation and daemon process

**What:** Dedicated Linux user/systemd daemon; protected daemon-owned SQLite and directories; daemon authorization keys separate from reviewer keys; reviewer public-key registry; least-privilege state access; crash recovery; explicit migration from Hermes profile state/approval sidecar (legacy approvals/leases invalidated unless mapped).

**Depends on:** Phase 1.

**Acceptance gate:**
- Daemon UID/systemd service starts/stops cleanly; agent/worker UIDs cannot read/write daemon DB, keys, approvals or audit.
- Daemon holds no reviewer private key; registry rejects untrusted/revoked reviewer keys.
- Restart/recovery tests: RESERVED/in-flight leases become uncertain; no stale reuse; no legacy approval unlocks mutation.
- Migration dry-run and backup/restore tests; schema version/malformed DB fail closed.

## Phase 3 — Versioned IPC, independent CLI and human approval policy

**What:** Unix-socket protocol with OS peer auth and role separation; adapter/CLI/worker endpoints; independent Gate CLI rendering authoritative daemon data; approval receipt freshness/single-use; deterministic organizational approval policy including fail-closed default and policy-waiver artifact.

**Depends on:** Phase 2.

**Acceptance gate:**
- Socket permission/UID/role negative tests; malformed/oversize/version-mismatch/replay frames fail closed.
- Agent/adapter cannot self-approve or forge receipt; approval required by policy cannot be bypassed; denied/stale/expired/wrong-revision receipts rejected.
- Policy missing/unknown requires approval; policy-waived path records policy version and deterministic decision; lifecycle state record remains intact.
- CLI displays daemon authoritative plan/scope/blast-radius/verification/risk; agent-supplied text never substitutes.

## Phase 4 — OS workspace boundary, execution worker and remote mutation policy

**What:** OS read-only agent access to protected workspace; separate scoped execution worker for local mutations; remote connectors/execution workers with no ambient agent credentials; per-operation policy and capability manifests; adapter request bridge; default-deny all mutation surfaces.

**Depends on:** Phase 3.

**Acceptance gate:**
- Adapter disabled test: agent UID still cannot write protected workspace.
- Execution worker writes exact authorized local target only; cannot widen scope/read governance state/keys; fresh one-shot permit required.
- Remote connector disabled: agent has no credentials/direct path; unlisted API/MCP/DB/deploy operation denied; credential broker least privilege; audit recorded.
- Shell/build mutation denied unless explicitly routed through isolated authorized worker; local OS permissions not represented as remote enforcement.
- Adapter capability manifest tests for every declared surface plus unknown tool/shape denial.

## Phase 5 — Verification worker and immutable snapshots

**What:** Separate restricted verification worker; immutable workspace snapshot provisioning; read-only snapshot access; disposable output; network/process/filesystem restrictions; structured observed results; daemon records evidence.

**Depends on:** Phase 4 (workspace/worker boundary).

**Acceptance gate:**
- Verification worker cannot write protected workspace or snapshot, read state/keys/credentials or access network by default.
- Snapshot digest binds verification evidence; post-snapshot changes rejected for release.
- Timeout, worker crash, missing result and malicious project tests fail closed; no automatic rollback.
- Daemon never executes project/test commands.

## Phase 6 — Automatic PlanReview/ResultReview producers and semantic review policy

**What:** Implement core producers at existing `PLAN_REVIEW` and `RESULT_REVIEW` milestones; deterministic policy decides semantic-review requirement; pluggable reviewer providers with separate private signing keys; evidence-only review cache; prompt-injection hardening; reviewer receives untrusted bounded packets and no tools.

**Depends on:** Phase 2/3/5 (state, approval, snapshot/evidence).

**Acceptance gate:**
- PlanReview producer creates typed artifact and failed verdict returns to PLAN; ResultReview producer requires all criteria passed observed evidence and follows existing transitions.
- Low-risk deterministic path passes without LLM; high-risk/milestone review required; missing required provider suspends/fails closed.
- Semantic review not invoked automatically for every write; per-operation authorization remains deterministic.
- Cache keyed by immutable evidence/policy/reviewer; changed evidence invalidates; cache never replaces fresh authorization.
- Prompt-injection fixtures cannot override policy; reviewer cannot access mutation tools.

## Phase 7 — Operational safeguards and model escalation

**What:** Execution budgets, progress detection, daemon-policy model escalation with adapter capability declaration, task suspension when unsupported, crash recovery/snapshots/risk policy integrated; review caching and risk classification from Phase 6 wired to governance.

**Depends on:** Phase 6.

**Acceptance gate:**
- Repeated unsuccessful corrections/exhausted budgets stop mutation and return control; no unbounded fix loop.
- Model escalation required: supported adapter/harness switches and audit records; unsupported capability suspends task; no mutation while suspended.
- Risk policy controls semantic review, human approval policy, budgets and restrictions.
- Restart/snapshot/cache tests pass; stale authorization or cached review never allows write.

## Phase 8 — Packaging, Hermes migration and conformance

**What:** Versioned daemon/CLI/execution worker/verification worker/reviewer provider adapters/harness adapters; capability manifests; conformance suite; installer/upgrade/rollback; migrate Hermes adapter and state while preserving existing implemented guarantees; default fail-closed for unsupported harnesses.

**Depends on:** Phases 3–7.

**Acceptance gate:**
- Disposable-host install provisions all UIDs/dirs/sockets/systemd/workspace restrictions; negative access tests pass.
- Hermes adapter conformance exercises existing lifecycle/approval/one-shot-lease/signed-verdict/gate-written-write regressions plus new OS/remote/worker tests.
- Missing/mismatched/disabled adapter leaves OS/remote enforcement effective; unsupported harness not claimed.
- Migration dry-run: legacy approvals/leases invalidated; existing valid state preserved only through explicit vetted mapping; rollback documented/tested.
- No production cutover before independent review of conformance evidence.

## Global regression requirements

- Existing tests must remain green or be explicitly superseded by equivalent stronger tests: `tests/test_workflow.py`, `tests/test_state_store.py`, `tests/test_signed_authorization.py`, `tests/test_authorization_leases.py`, `tests/test_a3_gate_owned_write.py`, `tests/test_verification_execution.py`, `tests/test_verification_runner.py`, `tests/hermes_v0214/*`.
- Every phase requires unit tests, regression tests, API/integration tests and component integration tests with real output before promotion.
- Claims must distinguish implemented guarantees from proposed ones; no feature expansion beyond ADR scope.
