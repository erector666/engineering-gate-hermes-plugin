# Phase 4 review corrections and Phase 5 evidence — 2026-12-23

All commands were run from the repository root with `PYTHONPATH=engineering-gate`.

## Focused Phase 5 + Phase 4 review corrections + Phase 4/3/2 regression

- **Result:** 80 passed in 153.38s
- **Raw:** `pytest-phase5-regression.txt`, `pytest-phase5-regression.xml`, `pytest-phase5-regression.meta.txt`
- Includes Phase 5 e2e/validation tests, Phase 4 review backup/corrections tests, Phase 4 e2e/permit/boundary tests, Phase 3 review/backup/integration/IPC tests, and Phase 2 daemon/remediation tests.
- Added bounded wait headroom to daemon-readiness fixtures after transient startup timeouts under the full focused run; the suite then passed.

## Phase 5 implemented controls

- Immutable canonical workspace snapshots with digest verification, rejection of symlinks/hardlinks/special files and read-only snapshot modes.
- Typed protected verification manifests bound to task/plan revision/digest, snapshot digest, criteria, exact test argv, timeout/output caps and test-file digests.
- Supervisor-side observation validation that derives pass only from complete required tests and observed exit/timeout/skip/digest fields; rejects fabricated PASS, missing/duplicate/unknown tests, skipped tests and modified snapshots.
- Separate `engineering-gate-verifier` identity/socket with mandatory SO_PEERCRED supervisor UID authentication.
- Isolated verifier worker with shell=False, scrubbed env, resource limits, process-group timeout handling and mandatory `unshare -Urn` network isolation (fail closed if unavailable).
- Real supervisor + separate-UID worker e2e test covers passing required test, network access failure, snapshot write denial, protected secret read denial and timeout rejection.
