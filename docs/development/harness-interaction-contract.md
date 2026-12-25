# P2 harness-neutral human intervention contract

Status: implemented on `p2-human-interaction`. Native Hermes approval delivery
uses the production `GateApprovalService`/sidecar prompt flow and validates the
exact post-decision task state before resuming. Clarification/blocked remain on
the trusted daemon approval-CLI fallback by design for v1.0.0; live Telegram UI
validation in a deployed bot remains an operational acceptance check.

## Implemented foundation

`engineering_gate_interaction.contract` defines:

- `InterventionRequest`: canonical exact task/plan revision/plan digest binding,
  approval/clarification/blocked kinds, expiry, prompt and trusted fallback
  command.
- `HumanDecision`: exact request digest binding, authenticated human identity,
  allowed decisions per kind and timestamp.
- `InterventionBroker`: duplicate-safe presentation/decision resolution,
  expiry/identity/decision validation, optional daemon-bound approve callback,
  resumption result.
- `HermesInterventionAdapter`: native approval channel; clarification/blocked
  use trusted fallback in this baseline. Optional `deliver(request)` and
  `resume(request, decision)` callbacks let a harness inject its existing
  `GateApprovalService`/Telegram prompt flow and task-resume path. Native
  delivery is recorded only when the callback returns a mapping with truthy
  `delivered`; callback errors or unconfirmed delivery fail closed. Only
  bounded opaque reference fields (`reference`, `delivery_id`, and
  `prompt_message_id`) are surfaced. A configured resume callback must return
  a mapping; failures do not resolve the broker request. With callbacks unset,
  the original native key and default resume behavior are preserved.
- `ClaudeCodeInterventionAdapter`: trusted daemon approval CLI fallback.
- Adapter capability manifests now declare `intervention`:
  `native_kinds`, `fallback_command`, and exact `display_fields`. Manifest
  loading rejects unsupported native claims (Hermes only `approval`, Claude
  Code none) so adapter capabilities cannot drift from the contract.
- `adapters.hermes.intervention.HermesGateApprovalBridge` adapts a task-specific
  Gate approval binding to the contract delivery callback. It validates exact
  task/revision/plan-digest binding, starts the existing
  `GateApprovalService.request` Telegram/sidecar flow in a daemon thread, and
  returns `delivered` only after the sidecar record confirms the prompt reached
  the destination chat. It never records an approval or permit and rejects
  non-approval requests or mismatched bindings. Its `resume` method accepts an
  optional injected continuation callback or verifies that the production state
  store now has the exact approved/rejected task revision, digest and approval
  request before reporting resumption.
  `make_hermes_intervention_adapter(service, binding_provider, **kwargs)` returns
  a `HermesInterventionAdapter` with the bridge's deliver/resume hooks wired.
  Interaction tests exercise the real `GateApprovalService.request` +
  `ApprovalSidecar` prompt flow against a fake Telegram bot, verify the task
  remains `awaiting_approval` with no receipt created by delivery, and verify
  resume against a real approved `StateStore` record.
- Real Hermes 1.0.3 reference-source lifecycle regression was rerun on this
  branch: **4 passed / 0 failed** (`evidence/p2/hermes-v103-lifecycle.json`).
  This validates the existing approval/execution path; intervention-specific
  live harness UI verification remains pending.
- Real Claude Code 2.1.143 + configured DeepSeek model lifecycle test passed
  (`tests/phase9/test_claude_code_live_lifecycle.py`, output summary in
  `evidence/p2/claude-code-live-lifecycle.json`); the thin MCP adapter reached
  daemon `COMPLETED` with verification accepted. Intervention-specific live UI
  validation remains pending.

The broker never creates an approval receipt, permit or governance mutation;
`approve` is an explicit caller-provided daemon boundary. Delivery and resume
callbacks only report transport/resumption results and cannot authorize a
request or change governance state.

## Remaining acceptance work

- No remaining P2 code items on this branch: clarification/blocked intentionally
  use the trusted fallback command, and approval delivery/resume are wired to
  the production Gate service.
- Live Telegram UI smoke on a deployed bot remains an operational acceptance
  check (not automatable in this disposable test environment).
- P6 final gate still requires cross-branch integration and explicit release
  authorization.

## Claude Code fallback surface (implemented)

The Claude Code MCP server accepts optional `--fallback-command` (validated,
max 8000 chars, no NUL) and includes it in denied-write and exception error JSON
when configured. The PreToolUse hook reads optional
`ENGINEERING_GATE_FALLBACK_COMMAND`, appends the fallback instruction to deny
reasons only when valid, and fails closed with a generic reason when invalid
without echoing the value. Successful writes and unsupported-tool behavior are
unchanged.
