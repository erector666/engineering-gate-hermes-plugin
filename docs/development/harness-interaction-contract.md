# Harness-independent human intervention

Engineering Gate owns approval requests, receipts, permits, policy and mutation authority in the standalone daemon. Harness adapters may display a daemon-issued request and return a decision through the shared `engineering_gate_interaction.contract`; they never create an approval receipt or authorize a write themselves.

`InterventionRequest` carries exact task, plan revision, digest, request ID, kind, expiry, prompt and the trusted fallback command. `HumanDecision` binds the response to the request digest, human identity, allowed decision and timestamp. `InterventionBroker` provides duplicate suppression and validation around a daemon-owned decision callback.

Hermes 1.0.3 has no in-adapter approval UI. `HermesInterventionAdapter.native_kinds` is empty, so approval, clarification and blocked interventions use the trusted daemon CLI fallback. The Hermes plugin has no Telegram import, Telegram package dependency, approval broker, profile-local sidecar, or governance database. The optional `ENGINEERING_GATE_FALLBACK_COMMAND` is displayed as operator guidance only; an empty, oversized, or NUL-containing value fails closed. It is never executed by the plugin.

Claude Code also declares fallback-only intervention. Its MCP server can return the optional validated fallback command with a denied write. Capability tests keep both manifests aligned with the shared contract.

## Hermes mutation proof

`tests/hermes_v103/test_daemon_plugin_e2e.py` loads the plugin with Hermes 1.0.3's real plugin manager, then invokes `model_tools.handle_function_call`. It starts a disposable daemon, execution worker and verification worker; the plugin's Gate tool reaches `ThinHarnessAdapter`, checks daemon health/fingerprint, and submits `execution.apply`. The trusted binding comes from the mode-0600 `engineering-gate-daemon.json` file in the disposable Hermes profile home. Native Hermes file/shell/unknown tool paths and stale, replayed, missing-config and unavailable-daemon cases fail closed. It also proves pending approval returns the authenticated daemon CLI fallback and the same Gate call resumes successfully after a valid human approval decision. Hermes and Claude Code currently declare no native in-harness approval UI; the shared contract's native delivery/resumption callback path is covered by interaction tests.

Direct thin adapter tests verify IPC conformance. They are not evidence of Hermes-native registration or dispatch.
