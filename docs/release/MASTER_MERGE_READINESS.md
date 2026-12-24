# Master merge readiness — Engineering Gate v1.0.0 baseline

Status: **PR prepared for explicit merge authorization; master not merged**.

## Branch comparison

| Ref | SHA | Relationship to integration/v5 |
| --- | --- | --- |
| local `master` | `89916e7ea49914c99745fe637f9c45440ef165c7` | Ancestor; 0 commits outside integration/v5; 5 commits behind `origin/master` |
| `origin/master` | `8c8dedb883c16e172c661bd4162a5256aab405a4` | Ancestor; 0 commits outside integration/v5 |
| `integration/v5` | `b1bb7b3e45024b6b0cfcfbaa399a0ff64a76ff9d` | Integration baseline; 105 commits ahead of origin/master and 110 ahead of local master |

### Unique legacy changes

- Local `master` has **no unique commits** relative to `origin/master`.
- `origin/master` has five legacy commits (lifecycle state machine/state store,
  gate-owned write permits and hook bypass regression) that are all contained
  in `integration/v5`.
- No legacy commit needs a separate cherry-pick; merging `integration/v5`
  preserves both master refs' history.

## Validation basis

- Validated code commit: `9b4e23204eb3b9d1d2df1fe07bc9a3e9c1b642e3`
- Full supported regression: **552 passed, 88 subtests passed** in 1309.44s.
- Windows W0 native proof, elevated W1/W2 SCM proof, Linux packaged stack,
  packaging/install/rollback/uninstall, Phase 9 conformance, Claude Code live
  lifecycle, dashboard D4/oversight and real governed session evidence are
  under `evidence/` and `evidence/integrated-baseline/`.
- Release tags `v1.0.0-rc.1`, `v1.0.0-rc.2`, `v1.0.0-rc.3` remain unchanged.

## Documentation/evidence review

- Historical RC.3 notes (`RELEASE_CANDIDATE.md`, `SECURITY_LIMITATIONS.md`,
  `RC3_*`) remain as historical candidate records; integrated baseline and
  final-release guidance is authoritative for this PR:
  - `INTEGRATED_BASELINE.md`
  - `CAPABILITY_MATRIX.md`
  - `INTERNAL_ALPHA_INSTALL.md`
  - `BRANCH_AUDIT.md`
  - `FINAL_RELEASE_CHECKLIST.md`
- Known limitation language is retained: Windows W3–W6, dashboard D5,
  harness-native intervention and additional adapters are not claimed complete
  by this master PR.

## Merge request

- Head: `integration/v5`
- Base: `master`
- Merge method: GitHub PR (no force-push, no history rewrite)
- Required authorization: **explicit user approval before merge**
- After merge: verify master and integration ancestry; remove redundant
  `integration/v5` branch only after verification; move W3 development onto
  updated master without losing its commits.
