# Engineering Gate oversight authority projection (D1)

The daemon exposes `oversight.read` to the optional oversight UID role; that role is limited to health and read operations. Existing approver/builder configuration remains compatible, and `provision(..., oversight_uids=())` passes the optional role set through config generation. The projection uses independent read-only SQLite connections and does not call governance mutation APIs.

## Authority coverage

- `lifecycle`: tagged task state, objective, requester subject, state/revision/digest, history, and bounded handoff summary/evidence IDs.
- `approvals`: receipt and waiver rows with decision, status derived at `as_of`, approver numeric identity for receipts, and artifact digest.
- `reviewer_decisions`: allowlisted canonical review fields/findings, payload digest, and signed/deterministic classification; signatures and canonical bytes are excluded.
- `execution_evidence`: execution audit and permit rows; targets are safe relative operation targets, and workspace paths/content are excluded.
- `verification_results`: frozen test mapping and evidence observations; payload, stdout, and stderr blobs are excluded.
- `budgets`: task counters, budget/status, reservation status aggregates, measurement counts, and persisted billing-overrun count.
- `blocked_operations` and `audit_search`: sanitized persisted approval, authorization, permit, operations telemetry, and execution audit events.

Every result includes a per-response timestamp and states that stores are read independently, not as a globally atomic snapshot. Missing or malformed authoritative data returns unavailable rather than zero/success. Ordering and pagination are deterministic and bounded. No output contains raw signatures, credentials, canonical reviewer bytes, execution content, or verification output blobs.

Verification exercises all eight views, including the output_over_cap observation field and snapshot ID/digest distinction. The blocked view excludes successful execution audits; audit search retains the sanitized persisted event union. Authorization and permit audit task IDs are joined when their authority tables provide a binding.

## Limits

No UI, HTTP service, indexer, D2, deployment, or tenant scoping is included. This is single-host authorization. Blocked-operation coverage is derived only from audits/telemetry that authorities persisted; it cannot include rejected requests that were never recorded. Read-only connection mode prevents this code path from writing authority databases.

## Verification

Run from the repository root:

```sh
PYTHONPATH=engineering-gate:packaging pytest -q tests/oversight tests/test_phase3_ipc_approval.py tests/test_phase3_integration.py
python -m py_compile engineering-gate/engineering_gate_oversight/*.py engineering-gate/engineering_gate_daemon/provision.py
```

The specified combined suite passed with 23 tests. Full supported regression passed with 499 tests and 88 subtests in 1343.38s; raw log is under `evidence/dashboard-d0d1/pytest-supported-full.txt`. Python compilation of oversight, daemon config/IPC/service, and oversight test modules passed. Focused tests cover role separation, oversight payload validation and fake-peer dispatch before governance writes. Persisted fixtures include planted secrets in fields outside the allowlist and check selected source database bytes remain unchanged. Tests use constructor-created schemas when practical and exact-schema inserts for authority rows.
