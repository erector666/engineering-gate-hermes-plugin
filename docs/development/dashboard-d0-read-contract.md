# Engineering Gate oversight read contract (D0)

Contract version `oversight-read-contract-v1` exposes lifecycle, approvals, reviewer decisions, execution evidence, verification results, budgets, blocked operations, and bounded audit search. `engineering_gate_oversight.contract.VIEW_FIELDS` is the field allowlist. Reads have `as_of`, per-store consistency metadata, availability, and explicit pagination totals. Limits are 1–100 items per page, offset at most 100000, and 10000 rows per source scan.

All reads use SQLite URI `mode=ro` plus `PRAGMA query_only=ON`; data is constructed through explicit fields. Lifecycle decodes tagged `TaskStateRecord`s via the core state decoder. Approval and waiver outputs omit secrets and signatures. Reviewer output omits signatures, canonical bytes, and raw records. Execution output omits arguments, workspace paths, and command content. Verification output omits raw payload and stdout/stderr, retaining only bounded summaries and digests. Budget output aggregates persisted reservations, usage measurement counts, and billing-overrun telemetry. Audit views use persisted approval, authorization, permit, operations, and execution audit rows.

Malformed required records/schemas and missing stores produce `unavailable` with a bounded reason and no partial data. Oversight reads do not call mutation APIs. Store reads are independent and are not a globally atomic snapshot. Blocked-operation coverage includes only persisted audit/telemetry entries; a request rejected before persistence cannot appear. The deployment remains single-host with no tenant scope.

Threat boundaries include escaping untrusted objective/findings/summary text in any future renderer, rejecting arbitrary paths/URLs, limiting response size and scans, and preventing read responses from acting as approvals or permits. UI, HTTP, indexer, D2, and deployment are out of scope.

## Verification

`PYTHONPATH=engineering-gate:packaging pytest -q tests/oversight tests/test_phase3_ipc_approval.py tests/test_phase3_integration.py` — 23 passed. Python compilation of oversight, daemon config/IPC/service, and oversight test modules passed. Focused projection tests cover each view, verification snapshot/cap mapping, blocked versus general audit inclusion, malformed/missing data, role validation, and oversight dispatch. Fixtures use real constructor schemas where practical and direct inserts for persisted evidence rows. The existing limitations above remain: independent reads are not globally atomic, blocked coverage is persisted-only, and there is no tenant scope or UI/D2.
