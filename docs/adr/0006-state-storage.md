# ADR-0006: State storage

- **Status:** Phase 0 decision accepted — architecture only; not implemented.
- **Date:** 2026-12-22

## Context

Current state and approval sidecar SQLite files live under the Hermes profile home. State includes task lifecycle, approvals, signed verdicts, leases, reviewer trust records and audit. It must be durable, auditable and owned solely by the Gate daemon.

## Decision

1. The daemon owns a **protected SQLite database** in its own non-agent-accessible data directory, with daemon-owned transactions and single-writer concurrency control.
2. Adapters, agents and workers cannot open the database for writes or rely on shared mutable state files.
3. The schema is versioned with explicit migrations. Legacy state is not trusted automatically; migration must invalidate unmapped approvals and leases.
4. Task state, approvals, authorization receipts, signed verdicts, leases, execution audit and reviewer **public-key registry** are stored consistently with existing lifecycle semantics.
5. Reviewer private signing keys are **not** stored by the daemon; the registry contains public keys, reviewer identity/provider and trust/revocation metadata only. Daemon authorization keys are separate from reviewer keys.
6. Crash recovery is first-class: reserved/in-flight leases are reconciled conservatively after restart and never silently reused.
7. Backups and audit retention are configurable. No secrets are placed in ordinary lifecycle records.

## Consequences

- The daemon is the single writer; concurrent requests serialize through its transaction boundary.
- State durability, key separation and recovery tests are mandatory before cutover.
- Hermes profile-local state cannot remain the authoritative store.

## Acceptance tests

- Agent/worker UIDs cannot read or write daemon DB, keys or trust registry.
- Daemon authorization key and reviewer private keys are distinguishable; daemon storage contains only reviewer public keys/trust metadata.
- Restart with RESERVED/in-flight authorization produces conservative uncertain state and no reuse.
- Legacy migration dry-run invalidates old approvals/leases; no legacy state unlocks mutation.
- Concurrent transition/lease tests preserve single-writer and atomic semantics.
