# W5 Windows packaging lifecycle and identity evidence

- Workflow: `.github/workflows/w5-windows-packaging.yml`
- Latest GitHub Actions run: `51728760137` (commit `99c2cad`, 2026-12-25)
- Full supported Linux regression at code commit `0b1676d`: **572 passed, 0 failed, 7 skipped**
- W4 conformance + W1/W2 contracts: `58 passed, 2 skipped`
- W4 SCM proof: `verified_scm_service`
- W5 LocalSystem lifecycle: `verified_w5_install`
  - install 5.0.0, IPC health, LocalSystem token S-1-5-18
  - upgrade to 5.0.1; config digest/schema unchanged; health reports 5.0.1
  - rollback to 5.0.0; config digest/schema unchanged; health reports 5.0.0
  - SYSTEM backup and restore completed; backup path existed; health restored
  - SYSTEM audit export produced structured JSON counts
  - uninstall removed service, all staged releases, `.pth` and pointers
  - protected data/config verified preserved; disposable root removed
- W5 dedicated LocalService identity: `verified_w5_identity`
  - installed `SharedAuthorityService` under built-in LocalService (`S-1-5-19`)
  - service process token SID `S-1-5-19`
  - shared IPC health `ok: true`
  - LocalService-context backup succeeded and backup file existed
  - uninstall removed service/pth, preserved protected data/config
  - SYSTEM/LocalService cleanup removed disposable root

Raw artifacts copied from the successful run into this directory.

W5 Windows packaging, operations, and LocalSystem/LocalService identity
provisioning are implemented and verified. Independent evidence review remains
advisory before any production use.
