# Engineering Gate v1.0.0 final release checklist

Baseline branch: `integration/v5`  
Validated code commit: `9b4e23204eb3b9d1d2df1fe07bc9a3e9c1b642e3`  
Release candidate identifier: `v1.0.0-rc.4` (proposal; no release tag yet)

| Phase | Item | Status | Dependency / evidence |
| --- | --- | --- | --- |
| P0 | Master comparison and legacy audit | DONE | `MASTER_MERGE_READINESS.md` |
| P0 | Prepare integration-to-master PR | DONE | PR #2 merged; master `91c4cd7` |
| P0 | Merge master + verify + remove integration branch | DONE | master synced; `integration/v5` removed local+remote; tags verified |
| P0 | Bring W3 onto updated authoritative baseline | DONE | `w3-native-verification` merge `bd629a7`; W3 proof `14cf4d5` |
| P1 | W3 native verification worker | PROOF VERIFIED | W3 proof on master baseline: `verified_w3_verification`; all capabilities verified |
| P1 | W4 existing-harness integration | PARTIAL | Option A authorized; `w4-shared-authority` @ `bdaec62`: platform authority interface + POSIX backend; Windows backend/shared authority integration pending |
| P1 | W5 native install/service/upgrade/rollback/uninstall | NOT STARTED | W3–W4 |
| P1 | W6 Windows security conformance/E2E | NOT STARTED | W3–W5 |
| P2 | Harness-neutral human interaction contract | PARTIAL | `p2-human-interaction` @ `2c8a915`: canonical request/decision/broker foundation; adapter wiring pending |
| P2 | Hermes + Claude Code intervention adapters | PARTIAL | Hermes native approval flow exists; Claude Code fallback; new contract adapters not wired yet |
| P3 | Dashboard D5 packaging | PARTIAL | `p3-dashboard-packaging` @ `ffcb20d`: operator registry provisioning, hardened optional indexer/server units, read-only health; installer integration pending |
| P4 | Linux + Windows installation experience | PARTIAL | Linux guide exists; Windows/unified flow pending |
| P5 | Real-world product acceptance benchmark | NOT STARTED | P1–P4 + providers |
| P6 | Final release gate, manifest, packages, notes | NOT STARTED | P0–P5 |
| P6 | Release tag v1.0.0 | BLOCKED | Explicit tagging authorization + P6 pass |

## Standing boundaries

- No master merge without explicit authorization.
- No release tag creation/modification without explicit authorization.
- No production deployment without explicit authorization.
- No modification of active agent installations or forced migration.
- Existing release tags remain immutable.
- Do not claim Windows W3–W6, D5, or harness-native interaction complete until
  their phase gates pass.
