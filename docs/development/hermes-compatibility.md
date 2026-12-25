# Hermes 1.0.3 compatibility

The supported Hermes plugin is loaded through Hermes 1.0.3 native plugin discovery as `hermes_plugins.engineering_gate` and registers `pre_tool_call`, the `engineering_gate.gate_write_file` tool, and `tool_execution` middleware. `gate_write_file` middleware and its handler both call `adapters.thin.ThinHarnessAdapter`; the adapter verifies daemon health fingerprint and submits `execution.apply`. Native `write_file`, `patch`, `terminal`, `skill_manage`, malformed calls, and unknown tools are blocked by the hook. Hermes has no Telegram import, Telegram package dependency, profile-local governance DB, approval sidecar, or native approval UI.

## Profile task configuration

Create `engineering-gate-daemon.json` in the active profile home (the absolute profile home reported by Hermes, not the plugin directory). It must be a regular file owned by the Hermes builder UID with mode `0600`, not a symlink, and contain exactly these fields:

```json
{
  "socket_path": "/run/engineering-gate/daemon.sock",
  "daemon_key_fingerprint": "<64 lowercase hex characters>",
  "task_id": "<daemon task id>",
  "plan_revision": 1,
  "plan_digest": "<64 lowercase hex characters>",
  "approval_request_id": "<daemon approval request id>"
}
```

The task binding is operator/task configuration, never model arguments or an environment secret. The daemon validates the approval, scope, revision, replay status and worker execution. Missing, malformed, duplicate-key, unsafe-mode, stale or forged values fail closed. The handler returns an error when the daemon is unavailable or its health fingerprint differs. Human approval uses the daemon's trusted approval CLI/fallback protocol; the plugin does not collect or create receipts.

## Verification

`tests/hermes_v103/test_daemon_plugin_e2e.py` exercises the real 1.0.3 plugin manager and `model_tools.handle_function_call` when `HERMES_SOURCE_ROOT` points to the reference checkout. `tests/phase9/test_conformance.py` retains direct `ThinHarnessAdapter` checks for protocol conformance; these are not counted as native Hermes plugin proof.
