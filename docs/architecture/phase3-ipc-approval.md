# Phase 3 — Versioned IPC, independent CLI and human approval policy

This branch adds the Phase 3 local approval control surface on top of the Phase 2
protected daemon. It does not add execution/verification workers or remote
connectors (Phase 4+).

## Implemented controls

- **Versioned Unix-socket protocol:** bounded length-prefixed JSON frames,
  strict envelope/payload schemas, duplicate-field rejection, request IDs and
  explicit operation allowlist. Malformed, oversized, wrong-version, bad-ID and
  invalid-peer frames fail closed.
- **OS peer identity and roles:** `SO_PEERCRED` supplies the caller UID/GID.
  The daemon-owned `daemon-config.json` maps UIDs to `approver` and `builder`
  roles; caller-supplied role/identity fields are rejected. The socket directory
  is service-owned mode `0710`; the socket is service-owned mode `0660`.
- **Approver CLI:** `python -m engineering_gate_daemon.approval_cli` reads
  authoritative pending plans from the daemon and renders objective, operations,
  revision/digest, approval request, blast radius, plan review, acceptance and
  verification criteria, exclusions, risk and policy version. Decisions require
  exact task/revision/digest/request binding; mismatches fail before mutation.
- **Human approval receipts:** durable, randomly identified, task/revision/
  digest/request/approver/policy-bound receipts; expiry, single-use, integrity
  and replay checks; denied or wrong-binding receipts cannot be consumed.
- **Deterministic policy:** missing policy fails closed for every risk level.
  Malformed/duplicate/unknown policy configuration fails daemon load. Policy
  decision version is recorded and receipt/waiver consumption re-checks the
  current policy version.
- **Policy-waiver artifacts:** when the daemon-owned policy explicitly waives
  human approval for the computed risk, the builder endpoint can create a
  distinct `policy_waivers` artifact (bound to task/revision/digest/request,
  policy version and risk level) and move the task to `approved`; this does not
  impersonate a human approver. Waivers are auditable, expiry/single-use checked
  and rejected if the current policy version or requirement changes.
- **Independent tests:** `tests/test_phase3_ipc_approval.py` covers protocol,
  config and storage contracts; `tests/test_phase3_integration.py` covers real
  daemon/Unix-socket role separation, CLI rendering and exact-binding decisions,
  human receipt consumption, policy waivers and policy-change invalidation.

## Verification

The focused Phase 1–3 suite was run on 2026-12-23:

```text
PYTHONPATH=engineering-gate python3 -m pytest -q \
  tests/test_phase3_integration.py tests/test_phase3_ipc_approval.py \
  tests/test_phase2_daemon.py tests/test_phase2_remediation.py \
  tests/test_phase1_policy_contracts.py tests/test_phase1_benchmark_metrics.py
56 passed
```

This is a development preview control surface; it is not a production
deployment or a claim that later phases (workspace isolation, scoped execution
workers, verification workers, remote connectors) are implemented.
