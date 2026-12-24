# Phase 3 IPC role matrix and trusted authority

This document describes the implemented Phase 3 approval control surface. It
does not change the Phase 0 ADRs or the lifecycle; it records which trusted
component evaluates each decision.

## IPC operations by role

Caller UID/GID comes from the kernel via `SO_PEERCRED`; role assignment comes
from the daemon-owned `daemon-config.json` (owned by the daemon service, mode
`0600`). A caller-supplied role, approver identity, policy version or risk field
is not accepted.

| Operation | `approver` role | `builder` role | Unauthorized UID |
|---|---:|---:|---:|
| `health` | yes | yes | no |
| `task.status` | yes | yes | no |
| `task.assign_owner` | yes | no | no |
| `approval.pending` | yes | no | no |
| `approval.decide` | yes | no | no |
| `approval.consume` | no | yes | no |
| `approval.waiver` | no | yes | no |
| `approval.consume_waiver` | no | yes | no |
| `execution.apply` (local WRITE) | no | yes | no |
| `execution.apply_remote` (default-deny unless explicitly configured) | no | yes | no |

The binding role table is `ROLE_PERMISSIONS` in
`engineering-gate/engineering_gate_daemon/ipc.py`; the daemon denies any UID not
listed in the protected role map before dispatch. Task ownership is assigned
only through the trusted approver-role `task.assign_owner` operation using the
authenticated `SO_PEERCRED` caller, never by first-builder use. The execution
worker is not a daemon IPC role: it is a separate UID on its own socket,
authenticated by its configured worker UID and a daemon-signed one-shot permit,
and has no access to daemon state, approvals, config or keys.

## Trusted components

- **Peer identity:** the Linux kernel supplies UID/GID/PID through
  `SO_PEERCRED`; the daemon never derives identity from request JSON.
- **Approval endpoint pin:** the approval CLI verifies the daemon public-key
  SHA-256 pin through the `health` response before rendering or deciding; the
  pin is read from the published daemon public key or an explicit trusted pin.
- **Role and eligibility map:** `config.load_config()` in the daemon reads the
  protected daemon-owned `daemon-config.json`. Duplicate or unknown fields,
  overlapping approver/builder UIDs, malformed policies and unknown risk levels
  fail closed. A missing policy uses `missing-policy-v0`, which requires human
  approval for every risk level. Invalid/missing policy cannot waive approval.
- **Task and plan authority:** the daemon loads the `TaskStateRecord` from its
  protected SQLite state. Before displaying or deciding approval it verifies the
  stored plan against the canonical plan digest and the exact task, revision,
  digest and approval-request binding.
- **Risk classification:** the daemon computes risk in
  `Daemon._current_risk()` using `normalize_plan_risk()` in
  `engineering_gate_core.governance_policy`. That trusted normalizer constructs
  `TrustedNormalizedRiskInput` from the authoritative stored plan operations and
  derives remote-resource, deployment, security-sensitive and cross-workspace
  flags from targets, then calls `classify_risk`. Request payloads cannot assert
  a risk level. An unclassifiable/unknown plan fails closed for approval and
  waiver.
- **Human approval decision:** the approver CLI renders only daemon
  `approval.pending` data; the daemon checks the exact binding and current
  policy before creating a human receipt. Receipts are single-use, expiring and
  policy-version bound; consumption re-checks the current policy version and
  requirement. A durable `ApprovalConsumption` binding is recorded in task state
  after consumption; `APPROVED` alone is not execution authority.
- **Policy-waiver eligibility:** only the daemon decides waiver eligibility in
  `Daemon._create_waiver()`. It uses the computed risk and the daemon-owned
  current `HumanApprovalPolicy.requires_human(risk)`. If the policy requires a
  human, no waiver is written and the task remains `awaiting_approval`. If the
  policy explicitly waives the risk, the daemon writes a distinct
  `policy_waivers` artifact (`policy_version`, `risk_level`, `decision=waived`,
  exact task/revision/digest/request binding) with no human approver identity.
  `approval.consume_waiver` re-evaluates current policy and rejects changed
  policy versions, changed requirements, expiry, wrong bindings and replay.
- **Execution authority:** local `execution.apply` requires the current approved
  task, a matching durable receipt/waiver consumption binding, an exact planned
  WRITE operation and workspace identity, then atomically reserves a permit
  lease before dispatch. The separate worker verifies the daemon-signed permit
  and performs only that exact descriptor-relative write; timeouts or ambiguous
  outcomes are `CONSUMED_UNCERTAIN` and cannot be retried.
