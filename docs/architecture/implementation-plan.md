# Engineering Gate — Dependency-Ordered Implementation Plan

- **Status:** Phase 0 resolved; implementation not started.
- **Date:** 2026-12-22
- **Scope:** Architecture decisions only in Phase 0; no production code changes until independent review and explicit approval.

## Phase 0 — Architecture decisions and baseline definition

**Output:** Updated ADRs 0001–0012, trust-boundary specification, implementation plan; controlled baseline benchmark protocol frozen.

**Acceptance gate:**
- All ten Phase 0 decisions plus independent-review findings EG-ADR-001–006 recorded with trust boundaries, worker permissions, failure behavior and acceptance tests.
- Reviewer private signing keys separated from daemon authorization keys; daemon owns reviewer public-key registry.
- Local OS filesystem enforcement explicitly separated from remote API/MCP/DB/deployment enforcement.
- Existing lifecycle states including all terminal states preserved.
- Performance baseline protocol (tasks, configurations, metrics, thresholds, repeated trials) reviewed and frozen **before** implementation.
- No implementation code modified; independent architecture review pending.

## Phase 1 — Core contract, deterministic policy and baseline benchmark harness

**What:** Freeze pure core interfaces and deterministic policy models: lifecycle (including terminal states), operation normalization, scope, path policy, risk classification, organizational human-approval policy, review milestone policy, escalation policy schema, immutable evidence digests. Build the controlled baseline benchmark harness and capture the baseline on the current reference deployment (isolated environment, no production changes). Do not add daemon/worker code yet.

**Depends on:** Phase 0.

**Acceptance gate:**
- Clean-environment core import has no Hermes/Claude/OpenAI/MCP runtime dependencies.
- All existing lifecycle/state/signed-authorization/lease tests pass unchanged.
- Deterministic policy unit tests cover risk classes, human-approval configuration, semantic-review milestones, escalation policy and default-deny unknown operations.
- Baseline benchmark harness executes frozen authorized and adversarial task suites on an isolated deployment; raw metrics archived with task/config versions.
- The deterministic core microbenchmark (offline signatures, unmeasured model/token/cost) is distinct from the controlled agentic baseline, which must use the existing Hermes integration, real builder/reviewer models, repeated trials and independently evaluated tasks; offline signatures are never semantic review.
- Baseline metrics establish predeclared gates for task completion, false approvals, false rejections, correction cycles, authorization latency, model calls, wall time, tokens and cost per successful task (ADR-0012).
- Existing guarantees listed in `README.md:22-33` mapped to regression tests; no guarantee dropped.
- No reviewer private key or model vendor hardcoded in core interfaces.

## Phase 2 — Protected state, key separation and daemon process

**What:** Dedicated Linux user/systemd daemon; protected daemon-owned SQLite and directories; daemon authorization keys separate from reviewer keys; reviewer public-key registry; least-privilege state access; crash recovery; explicit migration from Hermes profile state/approval sidecar (legacy approvals/leases invalidated unless mapped).

**Depends on:** Phase 1.

**Acceptance gate:**
- Daemon UID/systemd service starts/stops cleanly; agent/worker UIDs cannot read/write daemon DB, keys, approvals or audit.
- Daemon holds no reviewer private key; registry rejects untrusted/revoked reviewer keys; daemon authorization key distinct.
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

**What:** OS read-only agent access to protected workspace; separate scoped execution worker for local mutations with signed one-shot permits, exact operation binding, atomic lease reservation/consumption, concurrency, expiry and revocation/trusted cancellation; remote connectors/execution workers with no ambient agent credentials; per-operation policy and capability manifests; adapter request bridge; default-deny all mutation surfaces.

**Depends on:** Phase 3.

**Acceptance gate:**
- Adapter disabled test: agent UID still cannot write protected workspace.
- Execution worker writes exact authorized local target only; cannot widen scope/read governance state/keys; fresh one-shot permit required.
- Permit validation: wrong signature/task/plan/revision/target/path/resource/parameters digest, expired/revoked/consumed/replayed permit denied with no side effect.
- Atomic lease/concurrency: concurrent attempts one RESERVED; second denied; crash/ambiguous → CONSUMED_UNCERTAIN; no reuse/retry.
- Trusted cancellation before commit prevents mutation; after commit uncertain; unresponsive worker blocks further mutation.
- Remote connector disabled: agent has no credentials/direct path; unlisted API/MCP/DB/deploy operation denied; credential broker least privilege; audit recorded.
- Shell/build mutation denied unless explicitly routed through isolated authorized worker; local OS permissions not represented as remote enforcement.
- Adapter capability manifest tests for every declared surface plus unknown tool/shape denial.

## Phase 5 — Trusted verification supervisor, worker and immutable snapshots

**What:** Separate trusted verification supervisor (daemon-owned) from restricted verification worker; supervisor protects acceptance criteria, verification specification, required-test manifest and mapping; immutable workspace snapshot provisioning; read-only snapshot access; disposable output; network/process/filesystem restrictions; structured observed results; daemon records evidence. Exit code alone insufficient.

**Depends on:** Phase 4 (workspace/worker boundary).

**Acceptance gate:**
- Verification worker cannot write protected workspace or snapshot, read state/supervisor/reviewer/daemon keys/credentials or access network by default; supervisor never executes project code.
- Snapshot digest binds verification evidence; post-snapshot changes rejected for release.
- Supervisor rejects modified/tampered test files, removed/skipped required tests, fake PASS with exit 0, missing criteria, wrong spec/test digest and incomplete criteria coverage.
- Timeout, worker crash, missing result and malicious project tests fail closed; no automatic rollback.
- Daemon never executes project/test commands.

## Phase 6 — Automatic PlanReview/ResultReview producers and semantic review policy

**What:** Implement core producers at existing `PLAN_REVIEW` and `RESULT_REVIEW` milestones; deterministic policy decides semantic-review requirement; pluggable reviewer providers with separate private signing keys; reviewer restricted read-only inspection tools on immutable snapshots only; evidence-only review cache; prompt-injection hardening; reviewer receives untrusted bounded packets and no mutation tools/governance credentials.

**Depends on:** Phases 2/3/5 (state, approval, snapshot/evidence).

**Acceptance gate:**
- PlanReview producer creates typed artifact and failed verdict returns to PLAN; ResultReview producer requires all criteria passed observed evidence and follows existing transitions.
- Low-risk deterministic path passes without LLM; high-risk/milestone review required; missing required provider suspends/fails closed.
- Semantic review not invoked automatically for every write; per-operation authorization remains deterministic.
- Reviewer snapshot tools: read/list/search/diff on immutable snapshot succeeds; write, live-workspace read, network/daemon/state access, symlink/path-escape denied and audited.
- Cache keyed by immutable evidence/policy/reviewer; changed evidence invalidates; cache never replaces fresh authorization.
- Prompt-injection fixtures cannot override policy; reviewer cannot access mutation tools or governance credentials.

## Phase 7 — Operational safeguards, escalation observability and trusted cancellation

**What:** Execution budgets, progress detection, daemon-policy model escalation with adapter capability declaration and independent observability where supported; task suspension when unsupported/unverifiable; crash recovery/snapshots/risk policy integrated; review caching and risk classification from Phase 6 wired to governance; trusted cancellation channel for workers and declared adapter/provider inference termination.

**Depends on:** Phase 6.

**Acceptance gate:**
- Repeated unsuccessful corrections/exhausted budgets stop further mutation and return control; no unbounded fix loop.
- Required model escalation: independently observed provider/model switch satisfies policy; adapter-only assertion does not; unsupported/unverifiable escalation suspends task; no mutation while suspended.
- Cancellation before worker commit prevents mutation; after commit yields uncertain; unresponsive worker blocks further mutation; cancellation idempotent/audited.
- Mutation-budget exhaustion stops new permits but does not claim model-inference termination; actual inference termination requires independently observable adapter/provider capability or reported suspension.
- Risk policy controls semantic review, human approval policy, budgets and restrictions.
- Restart/snapshot/cache tests pass; stale authorization or cached review never allows write.

## Phase 8 — Packaging, Hermes migration, conformance and performance gate

**What:** Versioned daemon/CLI/execution worker/verification supervisor/verification worker/reviewer provider adapters/harness adapters; capability manifests; conformance suite; installer/upgrade/rollback; migrate Hermes adapter and state while preserving existing implemented guarantees; controlled benchmark candidate run against frozen Phase 1 baseline.

**Depends on:** Phases 3–7.

**Acceptance gate:**
- Disposable-host install provisions all UIDs/dirs/sockets/systemd/workspace restrictions; negative access tests pass.
- Hermes adapter conformance exercises existing lifecycle/approval/one-shot-lease/signed-verdict/gate-written-write regressions plus new OS/remote/worker tests.
- Missing/mismatched/disabled adapter leaves OS/remote enforcement effective; unsupported harness not claimed.
- Migration dry-run: legacy approvals/leases invalidated; existing valid state preserved only through explicit vetted mapping; rollback documented/tested.
- Performance gate (ADR-0012): zero false approvals in adversarial suite; task completion/false rejection/correction cycles/model calls/wall time/tokens/cost within frozen baseline thresholds; deterministic authorization p95 ≤ frozen threshold; semantic review latency reported separately; raw benchmark output archived.
- No production cutover before independent review of conformance and benchmark evidence.

## Phase 9 — Second-harness conformance

**What:** Implement a second harness adapter against the unchanged core; run the mandatory conformance suite and controlled benchmark portability checks; no core modifications to accommodate the second harness; document supported/unsupported capabilities and fail-closed behavior.

**Depends on:** Phase 8.

**Acceptance gate:**
- Same conformance suite passes with the second harness adapter against unchanged core; core diff is empty and independently reviewed.
- Second adapter covers its declared mutation surfaces and human-approval/escalation capabilities; unsupported surfaces fail closed.
- OS local and remote enforcement tests pass for second harness; adapter disabled/absent still enforced by OS/remote boundaries.
- Controlled performance baseline/portability run reports no unexplained regression beyond ADR-0012 gates; results archived.
- No portability claim until Phase 9 passes; no master merge without independent review and explicit approval.

## Global regression requirements

- Existing tests must remain green or be explicitly superseded by equivalent stronger tests: `tests/test_workflow.py`, `tests/test_state_store.py`, `tests/test_signed_authorization.py`, `tests/test_authorization_leases.py`, `tests/test_a3_gate_owned_write.py`, `tests/test_verification_execution.py`, `tests/test_verification_runner.py`, `tests/hermes_v0214/*`.
- Every phase requires unit tests, regression tests, API/integration tests and component integration tests with real output before promotion.
- Claims must distinguish implemented guarantees from proposed ones; no feature expansion beyond ADR scope.
