# Release alpha readiness evidence

Branch: `release-alpha-readiness` based on RC.3 (`ec8f391` / candidate `2e322d9`).
All release tags unchanged (RC.1, RC.2, RC.3).

## Daemon startup reliability under concurrent load

- Diagnostic with 8 CPU spin workers + 3 fsync disk writers, readiness window
  extended to 120s: `DIAG: health available after 24.96s`, stack PASS.
  Raw: `diag-stack-under-load.log`.
- Root cause: first-run daemon initialization under host CPU/disk contention
  exceeded the old 20s fixed readiness check; daemon was alive and completed at
  ~25s. No security liveness check was weakened.
- Mitigation on this branch: bounded readiness windows increased from 20s to 60s
  in phase8/phase9 disposable acceptance and installer health waits.
- Post-fix validation under the same concurrent load: packaged stack PASS
  (`stack-under-load.json`, exit 0); raw log `stack-under-load.log`.

## Alpha instructions

`docs/release/INTERNAL_ALPHA_INSTALL.md` documents the controlled internal alpha
installation boundary, exact RC.3 checkout, disposable smoke test, staged
installation with role/workspace provisioning, health checks, stop/rollback/
uninstall and evidence retention. No production deployment or master merge.
