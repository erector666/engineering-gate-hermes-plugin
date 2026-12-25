# W5 Windows packaging — install/uninstall slice evidence

- Workflow: `.github/workflows/w5-windows-packaging.yml`
- GitHub Actions run: `51718234946` (commit `716a21c`, 2026-12-25)
- W4 conformance + W1/W2 contracts: `58 passed, 2 skipped`
- W4 SCM proof: `verified_scm_service`
- W5 install proof: `verified_w5_install`
  - staged release manifest verification passed
  - `SharedAuthorityService` started as LocalSystem (`S-1-5-18`)
  - shared IPC health `ok: true`, `release_version: 5.0.0`
  - `uninstall` removed service, release tree and `.pth`
  - protected data dir and `daemon-config.json` verified preserved as SYSTEM
  - disposable root cleanup completed

Raw artifacts copied from the successful run into this directory.

W5 remains partial: upgrade, rollback, protected backup/restore and audit export
are not yet implemented.
