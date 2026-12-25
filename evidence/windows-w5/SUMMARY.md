# W5 Windows packaging lifecycle evidence

- Workflow: `.github/workflows/w5-windows-packaging.yml`
- Latest GitHub Actions run: `51719523780` (commit `4742e41`, 2026-12-25)
- Full supported Linux regression at code commit `0b1676d`: **572 passed, 0 failed, 7 skipped**
- W4 conformance + W1/W2 contracts: `58 passed, 2 skipped`
- W4 SCM proof: `verified_scm_service`
- W5 lifecycle proof: `verified_w5_install` (raw file `lifecycle-proof-github-actions.json`)
  - install 5.0.0, IPC health, LocalSystem token S-1-5-18
  - upgrade to 5.0.1; config digest/schema unchanged; health reports 5.0.1
  - rollback to 5.0.0; config digest/schema unchanged; health reports 5.0.0
  - SYSTEM backup and restore completed; backup path existed; health restored
  - SYSTEM audit export produced structured JSON counts
  - uninstall removed service, all staged releases, `.pth` and pointers
  - protected data/config verified preserved as SYSTEM
  - disposable root cleanup completed

Earlier install/uninstall slice run `51718234946` is preserved in
`install-proof-github-actions.json`.

Remaining W5 gap: dedicated non-LocalSystem service identity support and proof.
