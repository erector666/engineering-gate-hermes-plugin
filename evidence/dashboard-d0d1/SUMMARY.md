# D0/D1 read-only oversight contract and sanitized projection — evidence

- Branch: `d0-d1-oversight-dashboard` (baseline RC.2 `39442bb`)
- Scope: D0 read-only contract/threat model and D1 authority-side read projection only.
- No UI, HTTP server, projection indexer, mutation controls, production deployment, or master merge.

## Targeted evidence

```text
PYTHONPATH=engineering-gate:packaging pytest -q tests/oversight tests/test_phase3_ipc_approval.py tests/test_phase3_integration.py
23 passed in 102.05s (0:01:42)
```

Raw output: `pytest-oversight-phase3.log`.

Full supported regression on the clean branch commit (`8a60f97`):

```text
PYTHONPATH=engineering-gate:packaging pytest -q tests
499 passed, 88 subtests passed in 1343.38s (0:22:23)
```

Raw output: `pytest-supported-full.txt`.

Focused oversight tests alone: `PYTHONPATH=engineering-gate:packaging pytest -q tests/oversight` — 10 passed. They cover all eight views (`lifecycle`, `approvals`, `reviewer_decisions`, `execution_evidence`, `verification_results`, `budgets`, `blocked_operations`, `audit_search`), allowed fields/redaction, missing/malformed-store unavailable behavior, read-only DB bytes unchanged, blocked-vs-audit inclusion, role/permission validation, payload bounds, and oversight dispatch returning before governance write paths.

## Security / boundary evidence

- `oversight.read` is restricted to an optional `oversight` UID role whose only permissions are `health` and `oversight.read`; approver/builder permissions are unchanged.
- Projection uses SQLite `mode=ro` URI connections with `PRAGMA query_only=ON` and explicit connection close.
- No raw signature, canonical reviewer bytes, file content, stdout/stderr, workspace path, reason/telemetry raw payload, or credential is included; tests plant secret strings outside allowlists and verify absence.
- Malformed or missing authoritative data returns `availability: unavailable`; no fabricated zero/success.
- No UI/HTTP/indexer exists; store reads are independent (not a globally atomic snapshot); blocked-operation coverage is persisted-audit-only; no tenant scope.

## Limitations

Independent review by Nik remains required before D2/UI work. No dashboard UI may be implemented until the data contract is accepted.
