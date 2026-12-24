# Proposal: harness-native human intervention contract

Status: preserved architecture proposal for subsequent development; not
implemented in the integrated baseline.

## Requirement

Human intervention must surface inside the user's existing harness wherever
securely supported. Engineering Gate remains harness-agnostic. Hermes, Claude
Code, Codex, OpenCode and future harnesses use a common interaction contract
through thin adapters. The harness is never the approval authority.

## Common contract

An adapter declares, in its versioned capability manifest:

- whether it can surface approval/intervention prompts natively;
- the exact plan revision, digest, request ID and expiry it can display;
- authenticated human identity binding (Windows SID / POSIX UID / harness
  account mapping to a Gate-authorized approver);
- receipt display/confirmation and denial/expiry/cancellation behavior;
- fail-closed fallback when the harness cannot securely surface the action.

The daemon remains the only issuer of approval requests, receipts and permits.
The adapter forwards the exact bindings and displays the daemon-issued state;
it cannot self-approve, synthesize a receipt, widen scope or rewrite policy.

## Integration points

1. `engineering_gate_daemon/ipc.py`: approval request/pending/decide/consume
   payloads and role checks.
2. `engineering_gate_core/approval_store.py`: exact binding and receipt
   consumption.
3. Adapter capability manifests under `adapters/` (Hermes 1.0.3 and Claude Code
   2.1.143 in this baseline).
4. Harness-native UI/tool boundary for displaying the exact revision/digest and
   authenticated approver action.
5. Existing daemon approval CLI as the secure fallback.
6. Audit/operations telemetry for prompt shown/approved/denied/expired.

## Non-goals

- No automatic approval by an agent, model, scheduler or dashboard.
- No harness-specific policy logic in the governance core.
- No forced migration of existing agents or modification of their profiles,
  skills, memory or configuration outside an explicit operator install.
- No production rollout in this proposal.

## Follow-up constraints

W4 Windows adapters, dashboard packaging and additional harnesses must build
from the consolidated integrated baseline and implement this contract through
thin adapters; any harness that cannot satisfy identity, exact-binding or
fail-closed requirements remains on the existing approval CLI.
