# Phase 2 — Protected daemon state and service identity

This branch implements the Phase 2 daemon foundation only. It does not add the
Phase 3 Unix-socket IPC/CLI protocol, execution/verification workers, or later
phase features.

## Package

`engineering-gate/engineering_gate_daemon/`:

- `paths.py` — `DaemonPaths` and symlink-safe path validation.
- `keys.py` — daemon-owned Ed25519 authorization key generation/loading and
  reviewer **public-key-only** enrollment. Daemon storage never accepts a
  reviewer private key.
- `state.py` — protected daemon state directory/state-file validation around
  `StateStore`; opening performs schema migration and crash recovery and
  reports RESERVED leases recovered to `CONSUMED_UNCERTAIN`.
- `backup.py` — online SQLite backup with integrity/schema manifest and
  atomic restore.
- `migration.py` — explicit schema migration (dry-run/apply with backup) and
  legacy Hermes profile state/approval-sidecar migration. Legacy approvals and
  leases are never imported; nonterminal active authority is mapped back to
  `PLAN` with a new revision.
- `provision.py` — provisions the dedicated Linux identity's protected
  directories and daemon authorization key, and emits a systemd unit template
  for `User=engineering-gate`, `Group=engineering-gate`, `UMask=0077`,
  `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, and
  `PrivateTmp=true`.
- `service.py` — deterministic single-instance daemon skeleton with an
  exclusive runtime lock, runtime metadata, signal-based clean shutdown, and
  no project subprocess execution.
- `cli.py` — operator entry point (`provision`, `initialize`, `run`, `status`,
  `backup`, `restore`, `migrate`, `migrate-legacy`, `enroll-reviewer`,
  `daemon-public-key`).

## Service identity and protected paths

Default data directory: `/var/lib/engineering-gate` (0700, owned by
`engineering-gate:engineering-gate`). State file is `state.sqlite3` (0600).
Daemon authorization private key is `keys/daemon-authorization.key` (0600,
owned by the service identity). Backups and runtime files are inside protected
service-owned directories. The daemon refuses to run as root.

## Phase 2 verification

Focused tests are in `tests/test_phase2_daemon.py` and cover provisioning,
service-UID daemon start/stop and lock behavior, agent-UID access denial,
protected state validation, key separation, reserved-lease crash recovery,
schema and legacy migrations, and backup/restore validation.

```bash
PYTHONPATH=engineering-gate python3 -m pytest -q tests/test_phase2_daemon.py
```
