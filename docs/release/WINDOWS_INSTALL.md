# Native Windows installation and operations

Status: native Windows packaging is implemented on `w5-windows-packaging` and
verified by elevated `windows-latest` proofs. This guide covers a disposable or
operator-provisioned Windows host; it does not modify an existing agent
profile, memory, skills or configuration.

## Prerequisites

- Native Windows with Python 3.13 and `pywin32`, `cryptography`, and `pytest`
  installed.
- Run installation and service management from an elevated administrator
  PowerShell. Never use WSL to install or control the Windows service.
- Stage from a repository checkout with `PYTHONPATH=engineering-gate` or install
  the packaged release that contains the matching manifests.
- Choose an absolute release prefix, protected data directory, and socket
  directory. Example values below are disposable examples under `C:\ProgramData`.

```powershell
$env:PYTHONPATH = "C:\path\to\repo\engineering-gate"
```

## Install

```powershell
python -m engineering_gate_windows_packaging.cli install `
  --prefix C:\ProgramData\EngineeringGate\app `
  --version 1.0.0 `
  --data-dir C:\ProgramData\EngineeringGate\data `
  --socket-dir C:\ProgramData\EngineeringGate\run `
  --service-name EngineeringGateSharedAuthority `
  --approver-sid S-1-5-21-... `
  --builder-sid S-1-15-2-... `
  --service-sid S-1-5-18
```

- `--service-sid` accepts `S-1-5-18` (LocalSystem) or `S-1-5-19`
  (LocalService). Other SIDs fail closed.
- At least one `--approver-sid` is required so the elevated operator can read
  shared named-pipe health. SID values must be real Windows SIDs; never use
  account display names.
- The installer stages `releases\<version>`, writes a SHA-256/size release
  manifest, verifies it before activation, provisions protected data/config as
  the selected service identity through an ACL-restricted bootstrap task, writes
  a per-service `.pth`, installs/starts `SharedAuthorityService`, and waits for
  health before saving `install-state.json`/`current.json`.

## Health and diagnose

```powershell
python -m engineering_gate_windows_packaging.cli health --prefix C:\ProgramData\EngineeringGate\app
python -m engineering_gate_windows_packaging.cli diagnose --prefix C:\ProgramData\EngineeringGate\app
```

`health`/`diagnose` verify the staged release manifest, probe protected data as
the configured service identity, check SCM `RUNNING` state, and query the
shared named-pipe IPC health response/release version. It is read-only and
never authorizes a mutation.

## Upgrade and rollback

```powershell
python -m engineering_gate_windows_packaging.cli upgrade `
  --prefix C:\ProgramData\EngineeringGate\app --version 1.0.1

python -m engineering_gate_windows_packaging.cli rollback `
  --prefix C:\ProgramData\EngineeringGate\app --version 1.0.0
```

Upgrade stages and verifies the new release, validates protected data, stops
the service, takes a service-identity backup, switches the release `.pth` and
service `release_version`, restarts, and requires health to report the target
version. Failed activation restores the old release and restarts the old
service. Rollback selects the recorded previous release (or `--version`) and
restarts it with health verification. Protected data/config are preserved;
apply schema restoration only through the protected backup/restore procedure.

## Backup, restore, and audit export

```powershell
python -m engineering_gate_windows_packaging.cli backup --prefix C:\ProgramData\EngineeringGate\app

python -m engineering_gate_windows_packaging.cli restore `
  --prefix C:\ProgramData\EngineeringGate\app `
  --source C:\ProgramData\EngineeringGate\data\backups\<backup>.sqlite3

python -m engineering_gate_windows_packaging.cli audit-export `
  --prefix C:\ProgramData\EngineeringGate\app `
  --output C:\ProgramData\EngineeringGate\audit-export.json
```

Backup/restore run as the configured service identity while the service is
stopped, then restart and health-check. Audit export reads protected SQLite
databases read-only and returns bounded structured JSON; it excludes receipt
digests and telemetry payloads.

## Uninstall

```powershell
python -m engineering_gate_windows_packaging.cli uninstall --prefix C:\ProgramData\EngineeringGate\app
```

Uninstall stops/removes the service, removes the release `.pth`, all staged
releases and install pointers, but **retains** protected data/config/keys and
governance audit/state. Purge is deliberately not implemented.

## Security notes

- The service identity only receives access to its protected data/config and
  runtime paths; release staging and operator keys remain admin-controlled.
- Windows private directories use native owner/DACL validation and grant
  inherited full control only to the configured service SID and SYSTEM.
- Named-pipe listeners are SID-restricted; the caller's identity comes from the
  kernel token, never from JSON payload or adapter state.
- Installer logs/evidence include raw JSON failures; do not paste credentials
  or secrets into automation logs.
- This guide documents the packaging slice; independent review of the relevant
  evidence remains required before production use.
