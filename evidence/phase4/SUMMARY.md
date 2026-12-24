# Phase 3 review corrections and Phase 4 evidence — 2026-12-23

All commands were run from the repository root with `PYTHONPATH=engineering-gate`.

## Phase 3 review correction + Phase 4 focused regression

- **Result:** 65 passed in 105.58s
- **Raw:** `pytest-phase4-regression.txt`, `pytest-phase4-regression.xml`, `pytest-phase4-regression.meta.txt`
- Covers Phase 4 boundary/permit/e2e tests, Phase 3 review backup/authority/corrections tests, Phase 3 integration/IPC tests, and Phase 2 daemon/remediation tests.

## Core lifecycle/state/verification regression

- **Result:** 169 passed, 77 subtests passed in 224.94s
- **Bound:** 240s
- **Raw:** `pytest-core-regression.txt`, `pytest-core-regression.meta.txt`

## A3 state-store and mutation-authority integration

- **Result:** 19 tests OK in 150.392s
- **Bound:** 180s
- **Raw:** `a3-store-and-authority.txt`, `a3-store-and-authority.meta.txt`

## A3 gate-owned-write (63 unittest tests)

- **600s bounded attempt:** exit code 124 (timeout). The last started test in the raw log was
  `GateOwnedWriteTests.test_staging_filename_collision_never_writes_directly_to_target`; it was not reported as failed.
- **Isolated retry of that test:** passed in 7.684s under a 60s bound.
  Raw: `a3-staging-collision-isolated.txt`, `.meta.txt`.
- **900s bounded attempt:** 63 tests OK in 550.651s; exit code 0.
  Raw: `a3-gate-owned-write-900s.txt`, `.meta.txt`.
- The 600s attempt is retained in `a3-gate-owned-write.txt` for exact timeout-location evidence.
