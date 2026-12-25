# Hermes integration remediation evidence

Branch: `hermes-integration-remediation` (based on `release-integration` at
`199c2ec`). Hermes reference source used for native loader/E2E tests:
`0d1146454c1f98757ec420f14ab480c29dc8367e` (Hermes 1.0.3).

## Commits

- `c7cb9b4` — Replace Hermes legacy approval path with daemon adapter
- `f28d094` — fix(hermes): package-safe intervention import and fallback on daemon denial
- `2e9b9a7` — test(hermes): exercise installed plugin discovery and fallback evidence

## Verification

Focused Hermes/daemon/packaging regression at `2e9b9a7` (real Hermes 1.0.3
source, disposable HERMES_HOME, real daemon/worker stack):

```text
44 passed in 71.53s
```

Full supported suite at `f28d094` (identical runtime code; last commit only
changed the Hermes E2E test):

```text
605 passed, 7 skipped, 88 subtests passed in 1592.96s
```

Raw logs:

- `pytest-focused.txt`
- `pytest-full-supported.txt`

## What changed

- Removed Hermes legacy Telegram approval broker, approval sidecar,
  profile-local governance DB path, legacy execution adapter and legacy modules
  from the supported package.
- Hermes plugin now registers a fail-closed `pre_tool_call` hook, a
  `gate_write_file` tool, and `tool_execution` middleware; middleware and tool
  handler both route through `ThinHarnessAdapter` to daemon IPC.
- Trusted binding comes from mode-0600 `engineering-gate-daemon.json` in the
  Hermes profile home; model arguments never supply task/revision/digest/
  approval-request binding.
- Native Hermes `write_file`, `patch`, `terminal`, `skill_manage`, malformed
  arguments, unknown tools and invalid fallback configuration fail closed.
- Package manifest entrypoint is `adapters.hermes:register`; Telegram dependency
  removed; mutation/intervention capabilities corrected.
- Shared intervention contract declares Hermes fallback-only (no native
  approval UI); daemon denial responses include the trusted fallback command
  when configured.
- Real Hermes E2E test now installs the plugin under
  `$HERMES_HOME/plugins/engineering-gate`, discovers it through Hermes
  `collect_directory_manifests` as a `user` plugin, loads it through Hermes'
  loader, and invokes `model_tools.handle_function_call` against a real daemon
  and worker stack. It checks no profile DBs and no Telegram import.

## Remaining limits / explicit distinctions

- Hermes has no native approval UI; human intervention uses the trusted daemon
  approval CLI/fallback protocol. The plugin path displays the fallback command
  but does not implement native presentation/decision handling.
- The bypass case with both Hermes dispatch gates skipped proves the builder UID
  OS workspace boundary (native write fails), not middleware blocking of a
  bypassed native call; the middleware/hook fail-closed path is tested
  separately.
- The native E2E requires `HERMES_SOURCE_ROOT` pointing at Hermes 1.0.3 and a
  configured test Python environment; without it, that test is skipped.
- No master merge, deployment or release tag was performed.
