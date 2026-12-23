# Phase 7 review corrections evidence — 2026-12-23

Implemented corrections:
- Signed provider usage/model report (`usage_evidence.py`) bound to task/revision/plan/review, returned over provider transport, verified with reviewer key registry; token/cost measurements explicitly classified as `measured`, `estimated`, or `unavailable`.
- Atomic pre-dispatch model-call/token/cost reservations in `operations.sqlite3`; dispatched calls reconciled after response (cache/no-call reconciled with zero calls), failed calls reconciled safely. Concurrent reservation test included.
- Verification jobs accept cancellation marker; worker polls marker before/while streaming controlled subprocess, kills process group, marks cancelled evidence; supervisor rejects cancelled evidence. Execution worker already checks cancellation marker before atomic commit.
- Escalation attestation persists provider/model/capability target; subsequent model dispatch requires verified escalation and matching signed usage/model report, otherwise suspends/blocks review and transition.
- `operations.sqlite3` includes protected backup/restore companion with schema v2, append-only trigger validation; restore suspends non-completed restored work, clears in-flight/escalation verification, preserves cancellation/exhaustion counters and records restore telemetry.
- Expanded Phase 7 tests for usage classes, signed usage verification/tamper, reservations/reconciliation/concurrency, escalation verification, restart recovery, operations backup restore invalidation, and verification worker cancellation.

## Raw test evidence

- `PYTHONPATH=engineering-gate python3 -m pytest -q tests/phase7` — **8 passed** (`pytest-phase7.txt`)
- `PYTHONPATH=engineering-gate python3 -m pytest -q tests/phase6` — **34 passed** including live DeepSeek tests (`pytest-phase6.txt`)
- Phase 4 focused suite — **27 passed** (`pytest-phase4-focused.txt`)
- Phase 5 focused suite — **15 passed** (`pytest-phase5-focused.txt`)
- Backup regression (`test_phase3_review_backup`, `test_phase4_review_backup`) — **12 passed** (`pytest-backup.txt`)

## Limits

- Synchronous daemon IPC loop cannot service a second cancellation request while blocked waiting on verification; cancellation is supported through the out-of-band marker. This is documented in the Phase 7 doc.
- Usage is recorded only when the provider/response makes it measurable or estimable; unavailable usage releases token/cost reservation but the dispatched model call is still counted.
- Cancellation does not terminate model inference; after-commit execution remains uncertain/suspended and is never retried.
- Operations backup companion requires schema v2 and fails closed if missing/tampered when a live operations DB exists.
- Phase 8 was not started; no deployment or master merge.
