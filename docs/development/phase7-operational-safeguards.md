# Phase 7 operational safeguards

The daemon now maintains a protected `operations.sqlite3` store with WAL and FULL synchronous durability. It tracks each task's current plan binding, risk budget, correction and review failure fingerprints, usage counters, cancellation, escalation state, in-flight work, and append-only telemetry. On daemon startup any operation left in flight is marked uncertain and suspended; the daemon never replays it.

`OperationalPolicy` supplies validated per-risk budgets. Wall time begins when the daemon first observes the task operationally. Counters are enforced when recorded; provider usage is not guessed. The operational status IPC returns this daemon-owned record. Repeated plan-review failures and result-review correction requests are fingerprinted, and limit exhaustion suspends the task before the associated lifecycle transition.

Escalation uses a domain-separated Ed25519 attestation bound to task, plan revision and digest. Verification uses the existing reviewer public-key registry, including enabled and revoked state. Unsigned adapter claims are not accepted. The `operations.attest_escalation` IPC is available to authenticated approver/builder roles.

Cancellation is authenticated and idempotent. The daemon persists cancellation and suspends the task. Execution requests carry a worker-checked marker path and the worker checks it immediately before its atomic replacement. A request already committed or with an ambiguous result remains uncertain and blocks subsequent work. This does not claim to terminate model inference. Verification subprocess cancellation and independent provider/model usage observation remain unsupported by the current worker/provider interfaces; their execution cannot be reported as terminated by Phase 7.

Operations state is not included in the existing multi-database backup/restore companion set yet. Restore must preserve the live operations database; replacing it with a backup that omits this state would lose operational limits and audit history. This limitation is tracked for follow-up before operational use.

Escalation verification records an independently signed provider/model attestation and can clear an escalation suspension; this branch does not automatically re-route an external model call. Missing or unverifiable mandatory escalation stays suspended and blocks further operational authority.
