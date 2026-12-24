# Release validation — consolidated security limitations

Status: **release candidate `v1.0.0-rc.3` for independent review and acceptance; not production-approved**.
Baseline: Engineering Gate Phase 0–9 accepted architecture; RC.2 frozen at `39442bb...`; RC.3 branch `rc3-reviewer-timing` adds only the reviewer timing fix.
Release candidate tag: `v1.0.0-rc.3` at `2e322d9...`; RC.1 and RC.2 tags/branches preserved unchanged.

## Scope and evidence basis

The release-validation instruction named audit findings `EG-AUDIT-001` through
`EG-AUDIT-008` and eight priority categories. The full independent audit report
was not present in the repository, git history, session store, or durable
memory available during validation. Remediation below is therefore mapped to
the eight priority categories as stated by Nik; it is not a claim that the
original finding text, severity, or acceptance criteria were recovered.

No production deployment, merge into `master`, dashboard implementation, or
remote-connector enablement was performed.

## Finding disposition

| Finding / category | Disposition | Remaining limitation |
|---|---|---|
| EG-AUDIT-001 Multi-file and multi-operation correctness | Fixed in `ffa71a5`: multiple distinct WRITE targets execute under one consumed approval; the snapshot binds only after all planned writes; unsupported non-WRITE plans and duplicate targets fail closed. | Only local WRITE is executable. Multi-operation plans containing non-WRITE operations are intentionally rejected rather than partially executed. |
| EG-AUDIT-002 Builder inference budget enforcement | Daemon-observed reviewer inference now reserves prompt plus output tokens and cost before every provider request; missing pricing fails closed when a cost budget is set (`eaaafdb`). | **External builder harness inference is not observable by the daemon.** No claim is made that builder inference is metered, budgeted, or terminated. Only daemon reviewer inference and mutation/operation budgets are enforced. |
| EG-AUDIT-003 Cross-agent task ownership and isolation | Ownership is assigned through the trusted approver-role `task.assign_owner` IPC operation authenticated by SO_PEERCRED; builder-role operations require an existing assignment and another builder UID is denied. First-builder claim was removed. | Task creation is not a daemon IPC operation, so the trusted approver must assign the owner before builder work. Two agents sharing the same OS UID are not separated by the daemon; distinct OS identities are required. |
| EG-AUDIT-004 Verification resource exhaustion protection | Shared caps enforce at most 32 required tests, 900 seconds total timeout and 64 MB total output; snapshots cap entries/bytes; worker checks caps before spawn and sets RLIMIT_CORE=0 (`d1c8d8c`). | Caps bound but do not eliminate resource use. A workspace can still change concurrently during snapshot creation; the snapshot is still digest-verified. No cgroup-level memory/CPU isolation is added beyond existing RLIMIT and namespace controls. |
| EG-AUDIT-005 Open-ended engineering benchmarks | Added `benchmarks/release/open_ended/` with two hidden-test, behavior-described tasks, separate visible/daemon fixtures, and a real Claude Code/DeepSeek Gate-MCP release harness (`f30d620`). Executed pilot: **PASS** 2/2 at source `501c534`, hidden verification accepted and COMPLETED. | This is a small two-task pilot, not statistically powered. Hidden tests and prompts are authored fixtures. Model behavior is nondeterministic. The frozen scripted Phase 8 benchmark remains the statistical acceptance baseline and is unchanged. |
| EG-AUDIT-006 Read-scope and credential confidentiality | Reviewer snapshot tools enforce allowlists on read/list/search/diff; root diff no longer bypasses scope; default-on sensitive path denial blocks `.env*`, key files and secret/credential directories; daemon supplies planned targets plus frozen acceptance bundle paths (`3d0f813`). | Detection is name/path-pattern based. Secrets under ordinary filenames are not identified. The immutable snapshot itself still contains a copy of workspace files; confidentiality depends on snapshot ownership/permissions and the inspector tool boundary. |
| EG-AUDIT-007 Unused run-as-uid argument | `adapters.claude_code.mcp_server --run-as-uid` now rejects negative values and effective-UID mismatch before serving (`3d0f813`). | It validates identity; it does not drop privileges. The adapter must be launched under the expected UID (or by an OS supervisor that does so). |
| EG-AUDIT-008 Independent provider billing reconciliation | Daemon reservations are reconciled with signed provider-reported usage; `billing_overrun` telemetry records measured/estimated overruns; `operations.status` exposes reconciliation; unavailable measurements use reservations (`6d644ca`). | **No external provider invoice/billing API reconciliation exists in this release.** Independent provider billing statements/invoices are not available or integrated; provider-reported signed usage remains the source. |

## Additional retained limitations

- **Reviewer availability and independence:** semantic reviewers remain external
  to the daemon. Required-reviewer unavailability fails closed, but reviewer
  model correctness and provider billing accuracy are not independently proven.
- **Snapshot confidentiality:** reviewer tools are restricted, but snapshots
  are filesystem copies. Operators must protect daemon snapshot storage and
  avoid placing secrets in governed workspaces where possible.
- **Runtime containment:** verification uses Linux namespaces, chroot-style
  runtime binding, resource limits, dropped capabilities and `no_new_privs` in
  the worker sandbox. This is not a general-purpose VM or container security
  boundary. Host kernel, namespace availability, and file-descriptor boundaries
  remain part of the trusted computing base.
- **Disposable stack acceptance hardening:** the Phase 9 disposable stack
  acceptance harness (`scripts/phase9_disposable_stack_acceptance.py`) now runs
  the verifier with production `ProtectSystem=strict` and
  `NoNewPrivileges=true`, verifies the packaged verifier unit, and records the
  live systemd properties. The verifier has no write access to snapshots; the
  sandbox detects already read-only bind mounts. This remains test plumbing,
  not a general host security certification.
- **Benchmark limitations preserved:** the Phase 8 controlled agentic benchmark
  is a frozen scripted-task suite with real DeepSeek calls. One individual
  historical run exceeded output-token/cost 1.10× tolerance due to model
  variance; aggregate/median metrics passed. Raw outputs remain in
  `evidence/phase8/final/`; no universal performance claim is made.
- **Harness compatibility:** Hermes 1.0.3 and Claude Code 2.1.143 are the only
  tested harnesses. Hermes 0.21.4 is formally unsupported; its historical tests
  live under `legacy/hermes_v0214/` and are excluded from the supported
  regression gate. Claude Code declares model escalation and inference
  cancellation unsupported.
- **Remote operations:** remote connectors remain default-deny and were not
  enabled. OS filesystem protections do not authorize remote resources.
- **Production state:** no production data, secrets, master merge, deployment,
  or dashboard implementation was touched.

## Release acceptance requirements not satisfied by this document

This document does not substitute for:
1. a complete regression + adversarial conformance run on the final clean
   candidate revision — rc.3 supported regression passed (490 passed, 88
   subtests) and three consecutive hardened packaged-stack runs passed;
   independent review remains pending;
2. an executed open-ended benchmark result — the two-task pilot ran PASS, but
   it remains a small pilot;
3. independent review and explicit release acceptance;
4. any required production rollout, credential, or connector approval.
