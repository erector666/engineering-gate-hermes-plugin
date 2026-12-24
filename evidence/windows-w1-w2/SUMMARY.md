# W1/W2 Windows proof evidence

## Local non-elevated native run

- File: `native-proof-local-non-elevated.json`
- Status: `verified_non_elevated`
- Host: local Windows 11 host, non-elevated user.
- All 14 foreground capabilities verified, including mutual IPC auth, substitution,
  pipe impersonation, replay, privilege inheritance, ACL isolation, reparse,
  malformed frames, and cleanup. `scm_elevation_limitation` is recorded because
  the local user cannot create an SCM service.

## Elevated disposable SCM service run

- File: `native-proof-github-actions.json`
- Status: `verified_scm_service`
- Environment: GitHub-hosted `windows-latest` disposable runner (elevated admin).
- Workflow run: https://github.com/erector666/engineering-gate-hermes-plugin/actions/runs/51649442224
- Source SHA: `2f8512912711bdc73143059d5c6f91885627cfdc`
- Authority service: `EngineeringGateW1W2Proof*`, SCM state `RUNNING`,
  `SERVICE_START_NAME : LocalSystem`, service token SID `S-1-5-18`.
- Approver SID distinct from service SID and AppContainer builder/worker/intruder
  SIDs. Worker/builder/intruder tokens have low integrity, `elevated=False` and
  `admin_group_enabled=False`.
- All 14 capabilities verified, including `scm_service_isolation`; disposable
  root, service, `.pth`, and AppContainer profiles were removed successfully.

No production deployment, master merge, Dave environment change, or repository
secret was used.
