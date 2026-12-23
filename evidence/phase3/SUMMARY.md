# Phase 3 test evidence — 2026-12-23

Raw command output is stored beside this file. All commands were run from the
repository root with `PYTHONPATH=engineering-gate`.

## Phase 1–3 focused regression

- **Result:** 56 passed in 45.52s
- **Raw:** `pytest-phase1-3.txt`, `pytest-phase1-3.xml`, `pytest-phase1-3.meta.txt`
- **Command:**
  `python3 -m pytest -v tests/test_phase3_integration.py tests/test_phase3_ipc_approval.py tests/test_phase2_daemon.py tests/test_phase2_remediation.py tests/test_phase1_policy_contracts.py tests/test_phase1_benchmark_metrics.py --junitxml=evidence/phase3/pytest-phase1-3.xml`

## Core lifecycle/store/verification regression

- **Result:** 169 passed, 77 subtests passed in 175.19s
- **Bound:** 240s
- **Raw:** `pytest-core-regression.txt`, `pytest-core-regression.meta.txt`

## A3 regressions (run separately, bounded)

These are `unittest` suites, not pytest-collected tests.

### `tests.test_a3_state_store_integration`

- **Result:** 6 tests OK in 31.795s
- **Bound:** 120s
- **Raw:** `a3-state-store-integration.txt`, `a3-state-store-integration.meta.txt`

### `tests.test_a3_mutation_authority_integration`

- **Result:** 13 tests OK in 58.053s
- **Bound:** 180s
- **Raw:** `a3-mutation-authority.txt`, `a3-mutation-authority.meta.txt`

### `tests.test_a3_gate_owned_write`

- **180s bounded attempt:** exit code 124 (timeout).
  The last test started in the raw log was
  `GateOwnedWriteTests.test_missing_nested_parent_is_not_created`; it was not
  reported as failed.
- **Isolated retry of that test:** passed in 5.515s under a 30s bound.
  Raw: `a3-gate-owned-write-missing-nested-parent-isolated.txt` and `.meta.txt`.
- **Full 600s bounded attempt:** 63 tests OK in 538.644s; exit code 0.
  Raw: `a3-gate-owned-write-600s.txt` and `.meta.txt`.
- **Conclusion:** no A3 failure observed in these suites; the 180s run was
  insufficient for the 63-test file, not a hang in the isolated test.
