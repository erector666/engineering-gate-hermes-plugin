# ADR-0009: Operational safeguards, escalation observability and cancellation

- **Status:** Phase 0 decision accepted — architecture only; not implemented.
- **Date:** 2026-12-22

## Decision

1. **Execution budgets** — every task carries deterministic limits for correction attempts, wall time and model/tool spend where measurable. Exhaustion stops further mutation and returns control to the human.
2. **Progress detection** — the daemon detects repeated unsuccessful corrections (same failure, unchanged artifact/diff, no new evidence) and stops the loop instead of granting another retry.
3. **Model escalation is a daemon policy decision with independent observability.** The daemon's deterministic policy decides when a different builder/reviewer model/provider is required after a failure threshold. Harness adapters declare escalation capabilities in their manifest. **Adapter assertions alone are insufficient:** where supported, the daemon requires independently observable provider/model identity evidence (for example gateway audit/telemetry or provider-signed usage attestation) to verify that escalation actually occurred. If required escalation is unsupported or unverifiable, the daemon **suspends the task** and no further mutation is authorized.
4. **Review caching caches semantic review evidence only**, keyed by immutable evidence/policy/reviewer digests. It never caches or reuses authorization. Any evidence/policy change invalidates the entry; authorization receipts remain fresh and single-use.
5. **Crash recovery** — state transitions are durable; on restart, reserved/in-flight authorizations are conservatively resolved and never silently reused.
6. **Immutable snapshots** — verification and release bind to an immutable workspace snapshot/digest. The exact verified snapshot is the one eligible for release; later changes require new verification.
7. **Risk classification** — deterministic policy classifies task/change risk and decides whether semantic review is mandatory, whether human approval is required, what budget applies and which restrictions are required.
8. **Prompt-injection resistance** — plans, proposals, files and tool output are untrusted data for reviewers. Reviewers receive no mutation tools/governance credentials; restricted read-only inspection is limited to immutable snapshots (ADR-0004), structured output schema applies, and reviewers cannot override deterministic policy.
9. **Implemented vs proposed** — each of these is proposed until implemented and tested; existing code must not be described as providing it.

## Trusted cancellation

- The daemon exposes an authenticated **trusted cancellation control channel** to the execution worker, verification worker and (where declared) the harness adapter. Cancellation is idempotent and audited against task/authorization/worker identity.
- A cancellation received before an execution worker commits a mutation must prevent that mutation; after commit begins, result is `uncertain`/`CONSUMED_UNCERTAIN`, never silently retried or rolled back.
- Verification worker cancellation stops untrusted commands within a bounded interval and records cancellation/inconclusive evidence; supervisor must not mark verification passed.
- An unresponsive worker after cancellation is recorded as uncertain and blocks further mutation until inspection.
- **Mutation-budget enforcement is not model-inference termination.** Exhausting a budget stops new daemon mutations/permits; it does not imply that an already-running model inference or remote process has stopped. Actual model-inference termination requires an adapter/provider capability whose effect is independently observable (e.g. provider cancellation acknowledgement/telemetry). If termination is required but unsupported/unverifiable, the task is suspended and the limitation is reported; the daemon must not claim inference was terminated.

## Consequences

- Risk policy, budgets, escalation rules, cancellation and approval policy are explicit daemon-owned configuration/state, not ad-hoc agent choices.
- Escalation and cancellation effects must be observable/enforceable via adapter capability declaration and independent evidence; unsupported/unverifiable cases suspend the task.
- Tests cover exhaustion, repeated failures, escalation/suspension, cancellation before/after commit, cache invalidation, restart recovery and snapshot binding.

## Acceptance tests

- Budget exhaustion/repeated-failure detection blocks further mutation and returns control; no unbounded fix loop.
- Required model escalation: independently observed provider/model switch satisfies policy; adapter-only claim without observation does not; unsupported/unverifiable escalation suspends task with no mutation.
- Cancellation before worker commit prevents mutation; cancellation after commit yields uncertain state; no reuse/retry/rollback; unresponsive worker blocks further mutation.
- Mutation-budget exhaustion stops permits but does not report model inference terminated; unsupported inference cancellation is reported/suspends where required.
- Review cache hit/miss requires identical evidence/policy/reviewer digest; changed evidence invalidates; cache never authorizes write.
- Restart recovers reserved leases conservatively; no stale approval/lease reuse.
- Verification/release rejects artifact changed after snapshot; snapshot digest bound to evidence.
- Risk policy controls semantic-review requirement, human-approval policy and budget.
- Prompt-injection fixtures cannot override reviewer policy or deterministic authorization.
