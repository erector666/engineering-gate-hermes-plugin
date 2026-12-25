# Release branch readiness snapshot

Status: **preparation only** — branches are not merged into `master`, no
release tag has been created, and no production deployment has occurred.

Snapshot of the isolated implementation branches and their latest validated
evidence:

| Branch | Head | Scope | Evidence / status |
| --- | --- | --- | --- |
| `p2-human-interaction` | `448dd69` | P2 contract/adapters, P5 pilot, P6 artifact preparation | P2 interaction tests **31 passed**; Hermes 1.0.3 lifecycle **4/0**; P5 open-ended pilot **PASS 2/2**; full supported regression **583 passed, 88 subtests passed**; artifact manifest+verifier pass |
| `p3-dashboard-packaging` | `71958f5` | P3/D5 dashboard packaging and provisioning | Dashboard packaging tests **15 passed**; disposable smoke **PASS**; optional dashboard units/registry/identity/CLI wired |
| `w3-native-verification` | `14cf4d5` | W3 verification worker baseline | W3 proof recorded on updated baseline |
| `w4-shared-authority` | `0ae5673` | W4 shared platform authority and Windows conformance | Linux supported regression **572 passed, 7 skipped**; elevated Windows **58 passed, 2 skipped**; SCM proof `verified_scm_service` |
| `w5-windows-packaging` | `c4959cd` | W5 native Windows install/service lifecycle + P4 Windows guide | `verified_w5_install`, `verified_w5_identity`; `docs/release/WINDOWS_INSTALL.md` |
| `w6-windows-conformance` | `070e87f` | W6 conformance/adversarial/full native lifecycle | W6 core **160 passed, 18 skipped, 77 subtests passed**; negative proof `verified_w6_negative`; lifecycle `verified_w6_lifecycle` |

Remaining P2 items are clarification/blocked native UI and real harness
intervention-specific UI tests. P6 final gate still requires integrating the
isolated branches, rerunning the shared release gates at the combined revision,
and explicit authorization before any `master` merge, deployment or `v1.0.0`
tag.
