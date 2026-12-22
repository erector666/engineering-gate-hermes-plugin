# ADR-0007: Execution and verification worker isolation

- **Status:** Phase 0 decision accepted — architecture only; not implemented.
- **Date:** 2026-12-22

## Context

Verification runs project tests, builds and commands, which execute untrusted project code. Mutations must also not be performed by the governance daemon or the agent. The current `GateVerificationRunner` runs in the Hermes plugin process (`execution.py:160-163`, `verification_execution.py:174-233`) and explicitly is not an OS sandbox.

## Decision

1. **Separate the execution worker and the verification worker** (ADR-0010). Both are distinct OS identities/processes from the daemon and from the agent/harness.
2. **Neither worker may access governance state, signing keys, approvals, audit or daemon credentials.** They receive only the exact task-scoped inputs/permit for their operation.
3. The **execution worker** applies only an exact daemon-authorized local mutation (or remote connector operation) with a one-shot authorization; it cannot approve, review, alter policy or run arbitrary project code.
4. The **verification worker** receives the approved verification command specification and an immutable workspace snapshot reference. It has read-only access to the snapshot and isolated temporary/output paths; its filesystem, network and process capabilities are restricted by policy. It returns structured observed results (command identity, exit code, timeout, output digests, bounded summary).
5. The daemon does not execute project code or verification commands; it owns dispatch, authorization and evidence recording.
6. Worker failure, missing result or timeout is failed/inconclusive evidence, not a pass and not further mutation authorization.
7. Verification failure after a committed write is **not automatic rollback**; that distinction remains explicit.
8. Worker unavailability or an unapproved/unsupported command fails closed for mutations and verification.

## Consequences

- Separate users, permissions, sockets and narrow protocols are required.
- Workspace snapshot/read-only provisioning is an installation and conformance requirement.
- Remote mutations use scoped connectors/workers under ADR-0005/0010, not OS filesystem permissions.
- Current in-process verification and write paths cannot remain authoritative.

## Acceptance tests

- Daemon never spawns project/test commands; verification worker does not run with daemon UID.
- Execution and verification workers cannot read state DB, reviewer/daemon keys, approvals or daemon credentials.
- Verification worker cannot write protected workspace or snapshot; only disposable output paths.
- Network/process/filesystem restriction tests; worker crash/timeout produces fail-closed evidence.
- Execution worker requires fresh one-shot authorization and cannot widen target/scope.
- No automatic rollback claim on failed verification.
