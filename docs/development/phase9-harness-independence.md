# Phase 9 — Harness independence and conformance

## Second harness selection

**Claude Code 2.1.143** is the second real harness. It is a mature agent harness with configurable model providers (Anthropic-compatible API) and first-class tool interception through `PreToolUse` hooks and stdio MCP servers. For isolated tests it uses the configured DeepSeek Anthropic-compatible endpoint (`https://api.deepseek.com/anthropic`, model `deepseek-v4-pro`), not a new Hermes instance or hardcoded Anthropic credential. Hermes 1.0.3 remains the first harness.

## Adapter contract

A harness adapter is a thin translation boundary. It MUST NOT own lifecycle state, policy, approval, execution permits, verification, semantic review, operational budgets or governance credentials.

Required adapter behavior:

1. Declare a versioned capability manifest (`packaging/manifests/<component>.json`) with component/version, protocol versions, entrypoint, Python/dependency/compatibility ranges, supported mutation surfaces, human-approval channels, model-escalation capability, inference-cancellation capability, unsupported surfaces, and fail-closed unknown behavior.
2. Normalize only explicitly declared tool shapes. Hermes registers the Gate-owned `gate_write_file`; Claude Code declares the daemon-backed MCP tool `mcp__engineering_gate__gate_write_file`. Both map to the same normalized `write_file(path, content)` request. All other native mutating, shell, network, remote, DB and unknown tools are denied before execution.
3. Forward allowed writes only over the existing daemon Unix-socket IPC (`health` fingerprint check then `execution.apply` via `adapters.thin.ThinHarnessAdapter`). The adapter supplies trusted task/revision/digest/approval-request binding from daemon-issued/task configuration, never from model arguments.
4. Fail closed when the daemon socket/fingerprint is unavailable, the task is stale/cancelled/over-budget, approval is missing/replayed, or the tool shape/path is undeclared.
5. Capability negotiation is explicit: missing/mismatched/disabled adapter manifests leave OS/remote boundaries effective; unsupported escalation/cancellation is declared `unsupported` and the daemon suspends or blocks rather than silently continuing. Unsupported operations are denied by adapter hooks, daemon policy and OS permission boundaries in depth.

### Claude Code adapter implementation

- `engineering-gate/adapters/claude_code/hooks.py`: `PreToolUse` hook. Allows only exact read-only `Read` and exact `mcp__engineering_gate__gate_write_file(path,content)`. Denies `Bash`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `WebFetch`, `WebSearch`, unknown/MCP tools and malformed inputs with Claude Code's JSON deny response.
- `engineering-gate/adapters/claude_code/mcp_server.py`: minimal stdio MCP server exposing only `gate_write_file`. It contains no lifecycle/policy logic; it validates normalized arguments through `ThinHarnessAdapter` and sends existing daemon `execution.apply` IPC with daemon-issued binding.
- `packaging/manifests/claude-code-adapter.json`: declares exact `write_file` mutation surface, `model_escalation=unsupported`, `inference_cancellation=unsupported`, no human approval channel inside the adapter, and unsupported local_execution/remote_api/mcp/database/deployment surfaces.

## Compatibility / capability matrix

| Capability | Hermes 1.0.3 adapter | Claude Code 2.1.143 adapter | Enforcement owner |
|---|---|---|---|
| Mutation surface `gate_write_file` | declared | declared via MCP `gate_write_file` | daemon plan/permit + worker |
| Local shell/arbitrary execution | unsupported / blocked | unsupported / blocked | adapter hook + daemon policy + OS workspace |
| Remote API/DB/deployment/MCP mutations | unsupported / blocked | unsupported / blocked | daemon default-deny + remote boundary |
| Human approval | trusted daemon CLI fallback only; no Hermes in-adapter approval UI | external daemon CLI/receipt; no in-adapter approval claim | daemon approval receipts/policy |
| Semantic PlanReview/ResultReview | daemon producer/policy | daemon producer/policy | daemon + reviewer provider |
| Model escalation | declared provider capability; daemon attestation required | `unsupported`; daemon suspends if mandatory escalation unavailable | daemon operational policy |
| Inference cancellation | declared provider capability; not proof of termination | `unsupported` | daemon cancellation envelope + worker |
| OS-backed builder boundary | enforced independently of adapter | enforced independently of adapter | Linux UID/workspace permissions |

## Same conformance suite

`tests/phase9/test_conformance.py` covers daemon protocol conformance with the thin adapter and Claude Code hook. Hermes native plugin proof is `tests/hermes_v103/test_daemon_plugin_e2e.py`, which uses the Hermes 1.0.3 loader and dispatcher.

- Capability manifest required fields/protocol compatibility/unsupported claims.
- Exact allowed read vs shell bypass, native write, unknown tool and exact Gate-write tool decisions (fail closed).
- Unauthorized out-of-scope write denied by daemon, no mutation.
- Stale plan revision denied.
- Approval receipt replay denied by daemon.
- Trusted cancellation blocks adapter write.
- Exhausted operational budget blocks adapter write.
- Daemon unavailability fails closed.
- OS-backed direct write attempt by builder UID fails even when adapter is bypassed; protected workspace remains unchanged.

The Claude Code hook and thin IPC client pass the shared daemon conformance cases. Hermes native plugin behavior is tested separately through Hermes 1.0.3 discovery and `model_tools.handle_function_call`; direct thin adapter tests are not counted as native Hermes proof.

## Real-model lifecycle through COMPLETED

`tests/phase9/test_claude_code_live_lifecycle.py` runs real Claude Code with real DeepSeek `deepseek-v4-pro` (configured environment, no new Hermes instance) against a real daemon + execution worker + verification worker. The hook allows only the daemon-backed MCP `gate_write_file`; Claude Code model calls it, daemon `execution.apply` writes via the worker, verification runs through the restricted verifier worker, result review/handoff/COMPLETED are daemon-owned. Observed result: model reply `DONE`, worker-owned file bytes exactly `approved phase9 claude`, state `implementing` after write, `verification accepted=true`, `review.result -> handoff`, `handoff.record -> completed`.

## Packaged full-stack disposable validation

`scripts/phase9_disposable_stack_acceptance.py` installs the packaged release in a temporary prefix on a disposable `/opt` root, starts the generated daemon systemd unit, starts packaged worker/verifier/reviewer code as uniquely named systemd services with dedicated identities, and drives a high-risk task through daemon-owned semantic PlanReview, approval receipt/consumption, execution worker write, restricted verification worker, semantic ResultReview and handoff to COMPLETED. Reviewer provider is a local OpenAI-compatible test provider using the real Chat Completions backend/tool loop for stack plumbing validation; the real external model lifecycle is covered separately by the Claude Code live test. All units/paths are cleaned afterward; no production data, `/var/lib/engineering-gate`, `/etc/systemd/system/engineering-gate*` or Hermes units are touched.

## Core independence

No file under `engineering-gate/engineering_gate_core/` was modified for Phase 9 (empty diff against the Phase 8 source). Harness-specific code lives only under `engineering-gate/adapters/hermes/`, `engineering-gate/adapters/claude_code/` and the generic `engineering-gate/adapters/thin/`. Packaging manifests are the only cross-component declarations.

## Unsupported operations / limits

- **Inference budget boundary:** daemon budgets and enforcement cover daemon-observed reviewer inference (including the reviewer provider's outbound request/tool loop) and mutation/operation budgets. External builder harness inference is not observable by the daemon and is not claimed terminated or metered by the current adapters. Any future enforcement for builder inference requires provider or harness telemetry.
- Claude Code adapter supports only exact `write_file` through `mcp__engineering_gate__gate_write_file`; shell, native Write/Edit, network, remote/MCP mutations and arbitrary commands remain blocked.
- Claude Code adapter does not implement model escalation or inference cancellation in-band (declared unsupported); daemon policy governs/suspends.
- Hermes compatibility remains tested at 1.0.3 reference source; legacy 0.21.4 is unsupported and the Telegram approval broker is removed. Hermes requires the mode-0600 profile file `engineering-gate-daemon.json` and has no Telegram dependency or native approval UI.
- The disposable stack uses a local synthetic OpenAI-compatible reviewer provider for plumbing; real external reviewer model variability remains documented under Phase 8.
- No dashboard, production deployment, master merge or Phase 10 work.

### Billing reconciliation limitation

This release reconciles daemon-side model-call reservations with signed provider-reported usage and its measured, estimated, or unavailable classifications. Unavailable measurements are conservatively charged at their reservation. Independent reconciliation against an external provider invoice or billing API is not implemented or available in this release.
