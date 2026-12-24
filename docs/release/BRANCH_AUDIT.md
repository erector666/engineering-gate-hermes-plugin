# Repository branch audit and integration matrix

Audit date: 2026-12-24. Local integration branch: `integration/v5`
(based on `integrated-baseline`, final pre-audit HEAD `6576140`).

## Repository topology before integration

- Local `master`: `89916e7` (`Engineering Gate v4.0`).
- `origin/master`: `8c8dedb` (diverged from local `master`; common ancestor
  `89916e7`). It is a legacy line and is **not** the v5 release baseline.
- Latest accepted release foundation: `release-alpha-readiness` `617eca3`,
  built on RC.3 (`v1.0.0-rc.3` tag object `5e44324` -> commit `2e322d9`) and
  RC.2 (`v1.0.0-rc.2` `212c557` -> `39442bb`).
- Existing release tags are immutable: RC.1, RC.2, RC.3.
- All worktrees were clean at audit time; no uncommitted changes were present.
- `w3-native-verification` contains active, unmerged W3 development. W3-W6 are
  not part of this baseline.

## Integration matrix

| Branch | HEAD SHA | Purpose | Validation status | Dependencies | Integration decision |
| --- | --- | --- | --- | --- | --- |
| `master` | `89916e7` | Legacy v4 line | Not v5 release baseline | — | Do not merge; master unprotected only after explicit authorization |
| `origin/master` | `8c8dedb` | Diverged remote legacy line | Not v5 release baseline | — | Do not merge; reconcile separately |
| `v1.0.0-rc.1` / `release-validation` | tag `6f720ff` / `8c208cd` | Frozen RC.1 | Frozen release evidence | RC.1 | Preserve immutable |
| `v1.0.0-rc.2` / `release-validation-rc2` | tag `212c557` / `d278410` | Frozen RC.2 + evidence | Frozen release evidence | RC.2 | Preserve immutable |
| `v1.0.0-rc.3` / `rc3-reviewer-timing` | tag `5e44324` / `ec8f391` | RC.3 reviewer timing fix + evidence | RC.3 evidence; included in release-alpha | RC.2 | Preserve; included via release-alpha |
| `release-alpha-readiness` | `617eca3` | RC.3 + bounded startup reliability + alpha guide | Evidence under `evidence/release-alpha/` | RC.3 | Foundation for integration |
| `d0-d1-oversight-dashboard` | `2c1f1b4` | D0 read contract + D1 authority projection | D0/D1 reviewed; full supported regression recorded | RC.2 | Included via dashboard branch |
| `d2-d3-oversight-dashboard-ui` | `6013b25` | D2 service, D3 UI, D4 tests, real governed demo | D4/oversight targeted 29 passed; integrated full regression final on inherited baseline | D0/D1 | Included in `integration/v5` |
| `d4-security-conformance` | `5368360` | Earlier D4 branch | Superseded by cherry-pick `2985d02` on dashboard branch | dashboard | Do not integrate separately; preserve branch |
| `w0-windows-platform-proof` | `f2b1e60` | W0 native platform proof/contract | W0 native proof verified; ancestor of W1/W2 | RC.2 | Included via W1/W2 |
| `w1-w2-windows-authority-worker` | `040c8ac` | W1/W2 authority/worker, mutual IPC, SCM proof | W1/W2 accepted for development progression | W0 | Included |
| `w1w2-malformed-frames` | `f74c0e3` | Explicit malformed-frame rejection proof | Local native proof verified; integrated SCM proof verified | W1/W2 | Included |
| `w3-native-verification` | `d094c73` | Native W3 verification worker/proof | W3 proof passed; not independently accepted / not baseline scope | W1/W2 | Preserve separately; do not merge; future phase |
| `rc2-investigation-proposals` | `39c8516` | RC.2 freeze/proposals/timing investigation | Superseded by RC.3 timing fix / release-alpha | RC.2 | Preserve; do not merge as separate product |
| `integrated-baseline` | `6576140` | Pre-audit consolidated baseline | Full regression 552 passed; stack/W0/W1-W2 evidence | release-alpha + dashboard + W1/W2 + malformed | Ancestor of `integration/v5` |
| `integration/v5` | `6576140` (pre-audit) | Unified development baseline | See validation evidence | all accepted work above | **Baseline** |

## Conflict and duplicate notes

- `rc2-investigation-proposals` timing patch `061d974` is duplicated by RC.3
  commit `2e322d9`; the RC.3 lineage is authoritative.
- `d4-security-conformance` is superseded by the dashboard D4 integration;
  keep the branch for history, do not merge separately.
- `w0-windows-platform-proof` is an ancestor of W1/W2, not a separate runtime
  dependency.
- `integration/v5` was created from `integrated-baseline` after the accepted
  merge sequence; `integrated-baseline` remains as history only.
- No enforcement or security test was weakened to resolve integration; only
  bounded readiness waits and explicit failure diagnostics were added.

## Validation references

- Final integrated regression: `evidence/integrated-baseline/full-regression.log`
  (552 passed, 88 subtests; tested code commit `d75b403`).
- Windows W0: `evidence/integrated-baseline/w0-native-proof.json`.
- Windows W1/W2 SCM: `evidence/integrated-baseline/windows-w1-w2-scm-proof.json`.
- Linux stack: `evidence/integrated-baseline/linux-stack.json`.
- Dashboard D4: `evidence/dashboard-d4/`.
- Real governed session: `evidence/dashboard-real-session/`.
