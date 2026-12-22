# ADR-0010: Execution worker and local-vs-remote mutation boundaries

- **Status:** Phase 0 decision accepted — architecture only; not implemented.
- **Date:** 2026-12-22

## Context

The daemon owns governance authority but must not execute untrusted project code. The agent/harness must retain read-only access to the protected workspace, while approved local mutations must be applied by a separate scoped worker. Remote resources (APIs, MCP servers, databases, deployments) are not protected by local OS filesystem permissions and need distinct enforcement.

## Decision

### Principals and permissions

| Principal | Permissions | Explicitly denied |
|---|---|---|
| Agent / harness user | Read-only access to protected workspace; submit requests through adapter; read permitted resources | Writing protected workspace; daemon state/policy/keys/approvals/audit; direct execution-worker or daemon mutation APIs; ambient remote credentials |
| Gate daemon | Owns lifecycle, policy, approvals, leases, audit, reviewer public-key registry; issues one-shot scoped authorization; dispatches workers | Executing project/build/test/shell code; holding reviewer private signing keys; writing project files directly except through authorized worker contract |
| Execution worker (local) | Separate UID/process; applies exact authorized local mutation to protected workspace under one-shot permit; reports result/audit evidence | Governance state, signing keys, approvals, audit DB, daemon credentials; widening target/scope; arbitrary project code; acting without fresh permit |
| Remote connector / execution worker | Separate scoped identity/credential broker; performs exact authorized remote API/MCP/database/deployment operation under one-shot permit | Ambient credentials; unapproved resource/action; daemon state/keys; bypassing connector policy |
| Verification worker | Separate UID/process; read-only immutable snapshot; isolated disposable output; approved commands only | Protected workspace writes; network by default; governance state, keys, approvals, daemon credentials |
| Reviewer provider | Separate service/process; receives bounded structured packet; signs verdict with its own private key | Project execution; tools; daemon state/keys; human approval authority |
| Human approver | Authenticated Gate CLI identity allowed by organizational policy | Agent/adapter impersonation; self-approval; reusing stale approval |

### Local filesystem enforcement

- Agent UID is OS-enforced read-only on protected workspace paths.
- Local mutations are applied only by the execution worker, using exact normalized path/content and a fresh one-shot daemon authorization.
- Execution worker has write permission only to protected workspace paths authorized by policy; parent/symlink/TOCTOU protections from current `GateWriteService` are reused inside worker.
- Verification worker runs on an immutable snapshot, not the live workspace.

### Remote enforcement

- OS filesystem restrictions **do not protect** remote API/MCP/database/deployment resources.
- Remote mutations require a remote connector/execution worker behind daemon policy; agent/harness has no direct remote credential for governed resources.
- The daemon/policy authorizes normalized remote operation (connector ID, target/resource, action, parameters digest, credential reference); connector must reject unlisted resources/actions and log an auditable result.
- Credential brokering must be least-privilege, short-lived and scoped to exact operation; no ambient/harness credentials.
- If no enforcing connector/capability/policy exists, the operation is denied; OS permission success is irrelevant to remote authorization.

### Permit validation, exact binding, atomic lease and concurrency

- The daemon issues a **one-shot, signed permit** containing at minimum: `permit_id`, `authorization_id`, `task_id`, `plan_revision`, `plan_digest`, normalized operation kind, exact target/resource, parameters/content digest, `issued_at`, `expires_at` and nonce. The worker verifies the daemon signature/trusted daemon public key, permit identity and expiry **before** any action.
- **Exact operation binding:** worker recomputes the canonical operation/parameter digest and rejects any mismatch with the permit or request. It cannot substitute target/path/resource/action. For local writes it also rejects symlink/path escape and verifies target against the supplied pinned workspace/snapshot expectation. Any mismatch → deny, no side effect.
- **Atomic reservation/consumption:** the daemon atomically transitions the authorization `ACTIVE → RESERVED` in a SQLite transaction **before** dispatch; a unique database constraint permits at most one reservation per authorization and only one concurrent attempt wins. After worker response the daemon records `CONSUMED` only on exact successful completion; crash/ambiguous/failed-later states become `CONSUMED_UNCERTAIN`; consumed/expired/revoked permits cannot be reused or retried automatically.
- **Concurrency:** daemon transactions serialize lease reservation and state updates; at most one in-flight reservation per authorization and no concurrent mutation for the same task/target/workspace lock. Worker must reject an expired/already-consumed permit and cannot open a second attempt.
- **Expiry:** checked atomically at reservation and again by worker immediately before mutation; short-lived permits with bounded clock-skew assumption. Expired or malformed timestamps → deny.
- **Revocation:** revocation blocks any new reservation immediately. For a reserved/in-flight permit the daemon sends trusted cancellation (ADR-0009); the worker must check cancellation before commit. If cancellation cannot be confirmed or commit has begun, outcome is `CONSUMED_UNCERTAIN`; revocation never triggers automatic retry or rollback.
- Workers receive no governance state; permit signature and scoped inputs are their authority only. All permit validation failures are audited by daemon and deny mutation.

### Failure behavior

- Missing worker, connector, policy, authorization or capability → deny/suspend, no mutation.
- Worker/connector crash after attempting a mutation → result is uncertain; no automatic retry/reuse; human inspection/audit required.
- Worker unavailable or verification snapshot unavailable → verification inconclusive/failed; no further mutation.
- Remote resource unreachable or connector identity mismatch → deny.
- Verification failure after committed write is not automatic rollback.

## Acceptance tests

- Agent UID cannot write protected paths; execution worker can only write exact authorized path and no other path.
- Agent/execution/verification workers cannot read daemon state, keys, approvals or audit; UID/capability tests.
- With execution worker disabled, mutation is denied; with adapter disabled, agent still cannot write (OS boundary).
- Remote connector-disabled test: agent has no direct credentials/path; remote operation denied.
- Connector rejects unlisted API/MCP/db/deploy resource/action and does not use ambient credentials.
- Worker/connector crash/restart yields uncertain state, no retry/replay; audit evidence present.
- Verification worker cannot mutate live workspace; only snapshot read and disposable output.
- Permit validation: wrong signature/key, wrong task/plan/revision, wrong target/path/resource/parameters digest, expired permit, revoked/consumed/replayed permit → deny; no worker side effect.
- Atomic lease/concurrency: concurrent attempts on one authorization → exactly one RESERVED; second denied; restart/crash after reservation → CONSUMED_UNCERTAIN; no reuse/retry.
- Revocation before reservation denies; revocation/cancel during in-flight yields pre-commit abort or post-commit uncertain result; audited.
- Trusted cancellation before commit prevents local/remote mutation; worker unresponsive blocks further mutation; mutation-budget exhaustion does not claim model-inference termination.
