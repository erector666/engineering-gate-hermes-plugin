# rc.3 review response — release conditions

Baseline: `v1.0.0-rc.1` remains at `8c208cd...` and `v1.0.0-rc.2` remains at
`39442bb...`; neither branch/tag was modified. RC.3 work is isolated on
`rc3-reviewer-timing`.

## Conditions addressed

1. **Preserve RC.1 and RC.2** — unchanged tag objects and branch tips; verified
   before/after. RC.3 is derived from RC.2 with the timing fix only.
2. **Prepare RC.3 containing reviewer timing fix** — `061d974` cherry-picked as
   `2e322d9`; no other candidate code changes.
3. **Rerun full supported regression** — clean `2e322d9`: **490 passed, 88
   subtests passed in 1425.92s**; raw log at
   `evidence/rc3/pytest-supported-clean.txt`. One concurrent-load transient
   failure and its isolated pass are retained in `evidence/rc3/`.
4. **Rerun hardened-stack acceptance** — three consecutive clean runs PASSED
   with `ProtectSystem=strict` / `NoNewPrivileges=yes` and completed lifecycle;
   raw JSON at `evidence/rc3/packaged-stack-hardened-{1,2,3}.json`.
5. **Separate branches** — Windows W0 proof: `w0-windows-platform-proof`;
   dashboard D0/D1: `d0-d1-oversight-dashboard`; RC.3:
   `rc3-reviewer-timing`. No master merge or production deployment.

## Remaining scope limits

- No UI, HTTP server, projection indexer, W1+ Windows service, local account
  provisioning, or production rollout is claimed in RC.3.
- Existing documented limitations in `docs/release/SECURITY_LIMITATIONS.md`
  remain; RC.3 only fixes the reviewer pre-call clock race.
