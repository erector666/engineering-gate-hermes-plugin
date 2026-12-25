# W4 native Windows conformance and SCM proof

- Command: `python scripts/windows_w4_scm_proof.py --output evidence/windows-w4/scm-proof-github-actions.json`
- Workflow: `.github/workflows/w4-windows-conformance.yml`
- GitHub Actions run: `51716294764` (commit `aad6ff8`, 2026-12-25)
- Windows conformance: `58 passed, 2 skipped`
- SCM proof: `overall_status: verified_scm_service`
- Service state: `RUNNING`; process token SID `S-1-5-18` (LocalSystem)
- Shared IPC health: `ok: true`
- Cleanup: service deleted, temporary `.pth` removed, disposable root removed

The JSON in this directory is the raw uploaded artifact from the successful
elevated `windows-latest` run.
