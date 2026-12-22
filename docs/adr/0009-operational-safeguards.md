# ADR-0009: Operational safeguards

- **Status:** Phase 0 decision accepted — architecture only; not implemented.
- **Date:** 2026-12-22

## Decision

1. **Execution budgets** — every task carries deterministic limits for correction attempts, wall time and model/tool spend where measurable. Exhaustion stops mutation and returns control to the human.
2. **Progress detection** — the daemon detects repeated unsuccessful corrections (same failure, unchanged artifact/diff, no new evidence) and stops the loop instead of granting another retry.
3. **Model escalation is a daemon policy decision.** The daemon's deterministic policy decides when a different builder/reviewer model/provider is required after a failure threshold. Harness adapters declare escalation capabilities; if the required escalation cannot be performed by the active adapter/harness, the daemon **suspends the task** rather than continuing with the incapable model.
4. **Review caching** caches semantic review evidence only, keyed by immutable evidence/policy/reviewer digests. It never caches or reuses authorization. Any evidence/policy change invalidates the entry; authorization receipts remain fresh and single-use.
5. **Crash recovery** — state transitions are durable; on restart, reserved/in-flight authorizations are conservatively resolved and never silently reused.
6. **Immutable snapshots** — verification and release bind to an immutable workspace snapshot/digest. The exact verified snapshot is the one eligible for release; later changes require new verification.
7. **Risk classification** — deterministic policy classifies task/change risk and decides whether semantic review is mandatory, whether human approval is required, what budget applies and which restrictions are required.
8. **Prompt-injection resistance** — plans, proposals, files and tool output are untrusted data for reviewers. Reviewers receive no tools, use a structured output schema and cannot override deterministic policy.
9. **Implemented vs proposed** — each of these is proposed until implemented and tested; existing code must not be described as providing it.

## Consequences

- Risk policy, budgets, escalation rules and approval policy are explicit daemon-owned configuration/state, not ad-hoc agent choices.
- Escalation must be observable/enforceable via adapter capability declaration; unsupported escalation suspends the task.
- Tests cover exhaustion, repeated failures, escalation/suspension, cache invalidation, restart recovery and snapshot binding.

## Acceptance tests

- Budget exhaustion/repeated-failure detection blocks further mutation and returns control.
- Required model escalation: adapter declares capability → daemon records/observes the switch; unsupported capability → task suspended, no mutation.
- Review cache hit/miss requires identical evidence/policy/reviewer digest; changed evidence invalidates; cache never authorizes write.
- Restart recovers reserved leases conservatively; no stale approval/lease reuse.
- Verification/release rejects artifact changed after snapshot; snapshot digest bound to evidence.
- Risk policy controls semantic-review requirement, human-approval policy and budget.
- Prompt-injection fixtures cannot override reviewer policy or deterministic authorization.
