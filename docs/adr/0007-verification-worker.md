# ADR-0007: Verification supervision, worker isolation and trusted evidence

- **Status:** Phase 0 decision accepted — architecture only; not implemented.
- **Date:** 2026-12-22

## Context

Verification runs project tests, builds and commands, which execute untrusted project code. The current `GateVerificationRunner` runs in the Hermes plugin process (`execution.py:160-163`, `verification_execution.py:174-233`) and explicitly is not an OS sandbox. A successful exit code alone does not prove correctness: tests may be modified, skipped or forged by project code.

## Decision

1. **Separate the trusted verification supervisor from untrusted project execution.** The trusted supervisor is a daemon-owned component (or a dedicated trusted service under daemon control); untrusted execution is confined to a separate verification worker.
2. The trusted verification supervisor owns and protects the **acceptance criteria, verification specification, required-test manifest and criteria-to-test mapping**, bound to the approved plan revision/digest and immutable snapshot. Project code, agent, adapter and verification worker cannot modify these inputs for the active verification.
3. The **execution worker** and **verification worker** are distinct OS identities/processes from the daemon and agent. Neither worker may access governance state, signing keys, approvals, audit or daemon credentials.
4. The execution worker applies only an exact daemon-authorized local/remote mutation under a fresh one-shot authorization; it cannot approve, review, alter policy or run arbitrary project code.
5. The verification worker receives the approved verification command specification and an immutable snapshot reference. It has read-only access to the snapshot and isolated disposable output; filesystem, network and process capabilities are restricted by policy. It returns structured observed results: command identity, required-test outcomes, exit code, timeout, output digests and bounded summary.
6. **Exit code alone is insufficient.** The trusted supervisor independently validates: every required test/criterion is present and executed, no required test was skipped or replaced, test/spec digests match the protected manifest, criteria coverage is complete, and observed outcomes satisfy all acceptance criteria. Missing, skipped, replaced, tampered or inconclusive results fail/inconclusive verification even if exit code is 0.
7. The daemon records verification evidence; workers do not write daemon state or decide pass/fail. A worker failure, timeout or missing result is failed/inconclusive evidence, not a pass and not further mutation authority.
8. Verification failure after a committed write is **not automatic rollback**; that distinction remains explicit.
9. Worker unavailability, snapshot unavailability, tampered verification spec/tests or an unsupported command fails closed for verification and further mutation.

## Consequences

- Separate users, permissions, sockets, immutable snapshot provisioning and a narrow protocol are required.
- Trusted verification supervisor and verification worker must be tested as distinct trust zones.
- Remote mutations use scoped connectors/workers under ADR-0005/0010, not OS filesystem permissions.
- Current in-process verification and write paths cannot remain authoritative.

## Acceptance tests

- Daemon/trusted supervisor never spawns project/test commands; verification worker does not run with daemon UID.
- Execution and verification workers cannot read state DB, reviewer/daemon/supervisor keys, approvals or daemon credentials.
- Verification worker cannot write protected workspace or snapshot; only disposable output paths.
- Network/process/filesystem restriction tests; worker crash/timeout produces fail-closed evidence.
- Supervisor rejects: test file modified after snapshot; required test removed/skipped; fake PASS output with exit 0; missing criteria; wrong spec/test digest; incomplete criteria coverage.
- Supervisor accepts only complete required-test evidence bound to current plan/approval/snapshot.
- Execution worker requires fresh one-shot authorization and cannot widen target/scope.
- No automatic rollback claim on failed verification.
