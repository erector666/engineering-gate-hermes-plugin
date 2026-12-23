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
| `approval.pending` | yes | no | no |
| `approval.decide` | yes | no | no |
| `approval.consume` | no | yes | no |
| `approval.waiver` | no | yes | no |
| `approval.consume_waiver` | no | yes | no |

The binding role table is `ROLE_PERMISSIONS` in
`engineering-gate/engineering_gate_daemon/ipc.py`; the daemon denies any UID not
listed in the protected role map before dispatch.

## Trusted components

- **Peer identity:** the Linux kernel supplies UID/GID/PID through
  `SO_PEERCRED`; the daemon never derives identity from request JSON.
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
  `Daemon._current_risk()` using the normalized operation kinds from the
  authoritative stored plan and `classify_risk(TrustedNormalizedRiskInput(...))`
  from `engineering_gate_core.governance_policy`. Current Phase 3 calls use the
  plan's operation kinds and operation count; request payloads cannot assert a
  risk level. An unclassifiable/unknown plan fails closed as requiring human
  approval.
- **Human approval decision:** the approver CLI renders only daemon
  `approval.pending` data; the daemon checks the exact binding and current
  policy before creating a human receipt. Receipts are single-use, expiring and
  policy-version bound; consumption re-checks the current policy version and
  requirement.
- **Policy-waiver eligibility:** only the daemon decides waiver eligibility in
  `Daemon._create_waiver()`. It uses the computed risk and the daemon-owned
  current `HumanApprovalPolicy.requires_human(risk)`. If the policy requires a
  human, no waiver is written and the task remains `awaiting_approval`. If the
  policy explicitly waives the risk, the daemon writes a distinct
  `policy_waivers` artifact (`policy_version`, `risk_level`, `decision=waived`,
  exact task/revision/digest/request binding) with no human approver identity.
  `approval.consume_waiver` re-evaluates current policy and rejects changed
  policy versions, changed requirements, expiry, wrong bindings and replay.
