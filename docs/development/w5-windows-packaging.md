# W5 native Windows packaging — install/uninstall slice

Use `PYTHONPATH=engineering-gate python -m engineering_gate_windows_packaging.cli`
on an elevated native Windows host.

## Implemented slice

- `install`: validates component manifests and semantic version, stages a release
  under `<prefix>\releases\<version>` with SHA-256/size manifest, writes a
  per-service `.pth`, provisions protected data/config as LocalSystem through a
  disposable SYSTEM scheduled task, installs `SharedAuthorityService`, sets
  `data_dir`/`socket_dir`/`service_sid`/`release_version`, starts it and waits
  for shared named-pipe health.
- `uninstall`: stops/removes the service, removes the release `.pth` and staged
  release/state/current pointer, and preserves protected data/config/keys.
- `health` / `diagnose`: verifies release manifest integrity, probes protected
  data as SYSTEM, checks SCM `RUNNING` state and shared IPC health/release
  version.

State is tracked with JSON pointers (`current.json`, `install-state.json`), not
Windows symlinks. Only `service_sid=S-1-5-18` LocalSystem is currently accepted;
other service identities fail closed.

## Verified proof

- Raw evidence: `evidence/windows-w5/install-proof-github-actions.json`.
- GitHub Actions run `51718234946` (commit `716a21c`): `verified_w5_install`.
- Service token SID `S-1-5-18`; IPC health `ok: true`, release version `5.0.0`;
  uninstall preserved data/config and removed release/service/pth.
- Same workflow run: W4 W1/W2 conformance 58 passed, 2 skipped; W4 SCM proof
  `verified_scm_service`.

## Remaining W5 work

- `upgrade` and `rollback` with protected state/config preservation and state
  backup.
- `backup`, `restore`, and audit export commands.
- Dedicated non-LocalSystem service identity support and installation proof.
