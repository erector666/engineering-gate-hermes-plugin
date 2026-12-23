# Phase 7 evidence — 2026-12-23

## Implementation

- Phase 6 review corrections: real configured DeepSeek Chat Completions backend using actual HTTP `/chat/completions` protocol and model-driven `list`/`read` snapshot tool calls; dedicated `engineering-gate-reviewer` OS identity with protected signing key and mutual `SO_PEERCRED` checks; stale plan-review snapshot/material workspace digest enforcement; builder-only `handoff.record` through `HANDOFF_RECORDED` to `COMPLETED`; live DeepSeek prompt-injection/malformed/provider-failure tests.
- Phase 7: versioned deterministic per-risk operational budgets and signed model-escalation attestation contract; protected `operations.sqlite3` store with WAL/FULL durability, append-only telemetry, correction/no-progress/review-failure counters, usage counters, cancellation, escalation requirements, in-flight tracking and restart reconciliation; daemon checks budgets/status on operational IPC; cancellation marker checked by execution worker immediately before atomic commit; authenticated `operations.status`, `operations.cancel`, `operations.attest_escalation`; handoff/complete telemetry.
- Existing Phase 4/5/6 protections and lifecycle remain in place.

## Raw test evidence

Commands run from repository root with `PYTHONPATH=engineering-gate`:

- `python3 -m pytest -q tests/phase7` — **4 passed** (`pytest-phase7.txt`)
- `python3 -m pytest -q tests/phase6` — **34 passed**, including live DeepSeek provider tests (`pytest-phase6.txt`)
- Phase 4 focused suite (`test_phase4_e2e`, boundaries, execution_permit, review_backup, review_corrections) — **27 passed** (`pytest-phase4-focused.txt`)
- Phase 5 focused suite (`test_phase5_e2e`, verification, review_frozen, review_sandbox, review_ipc) — **15 passed** (`pytest-phase5-focused.txt`)
- Backup regression (`test_phase3_review_backup`, `test_phase4_review_backup`) — **12 passed** (`pytest-backup.txt`)

## Documented limitations

- Provider token/cost usage is not automatically measured by the current provider transport; budgets/counters are enforced when usage is recorded through the daemon-owned operations store. Wall-clock, model-call, correction, review-failure and no-progress limits are enforced.
- Trusted cancellation prevents a new execution before worker commit via a worker-checked marker and blocks further operations after cancellation; it does not terminate already-running model inference or verification subprocesses, and after-commit outcomes are conservatively uncertain/blocking. This is not claimed as inference termination.
- Escalation requires a cryptographically verified provider/model attestation bound to task/revision/plan before clearing an escalation suspension; this branch does not automatically re-route external model calls and suspends when mandatory escalation is unavailable.
- `operations.sqlite3` is not yet included in the existing backup/restore companion set; restore must preserve live operational state.
- Phase 8 was not started; no deployment or master merge.
