# W5 native Windows packaging

Use `PYTHONPATH=engineering-gate python -m engineering_gate_windows_packaging.cli`
on an elevated native Windows host.

## Commands

- `install` validates component manifests and semantic version, stages a release
  with a SHA-256/size manifest, provisions protected data/config as LocalSystem,
  installs the service and waits for IPC health.
- `upgrade --version X.Y.Z` stages and validates a release, validates protected
  state as SYSTEM, takes a SYSTEM backup, switches release and service version,
  and requires health to report the target version. A failed activation restores
  the old release pointer/version and restarts the old service.
- `rollback [--version X.Y.Z]` activates a verified requested release or the
  previous release recorded in install state. It preserves protected state.
- `backup` and `restore --source PATH` run daemon backup/restore as SYSTEM while
  the service is stopped, then restart and health-check it.
- `audit-export --output PATH` exports bounded audit tables using read-only
  SQLite connections. Receipt and waiver integrity digests are excluded; review
  evidence includes metadata only, and telemetry payloads are excluded.
- `uninstall` removes service/release pointers and preserves protected data.
- `health` / `diagnose` verify manifest integrity, protected data, SCM state and
  IPC release version.

Install state is tracked with JSON pointers, not Windows symlinks. Only
`service_sid=S-1-5-18` LocalSystem and `service_sid=S-1-5-19` LocalService
are accepted. SYSTEM/LocalService task helpers and their temporary work
directories are ACL-restricted and removed after each operation.

## Native proof

`scripts/windows_w5_install_proof.py` exercises install 5.0.0, upgrade to
5.0.1, rollback to 5.0.0, backup/restore, audit export, uninstall preservation,
and cleanup. The GitHub Actions artifact is
`w5-windows-lifecycle-evidence` (raw file `w5-install-evidence.json`). Run the
proof on an elevated Windows host; it cannot be fully exercised on non-Windows.
