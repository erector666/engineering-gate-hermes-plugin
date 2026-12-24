# Integrated development baseline — Engineering Gate

Status: **validated consolidated development baseline; final v1.0.0 release
gates P0–P6 remain pending**. Branch: `integration/v5`. Proposed release
identifier: **`v1.0.0-rc.4`** (consistent with the existing `v1.0.0-rc.1`
through `v1.0.0-rc.3` sequence; no tag is created or moved by this baseline).
Master merge is prepared in `MASTER_MERGE_READINESS.md` and awaits explicit
authorization; release gates are tracked in `FINAL_RELEASE_CHECKLIST.md`.

## Merge history

This branch is based on `release-alpha-readiness` (`617eca3`, including the
RC.3 reviewer-timing fix and bounded startup reliability work) and merges:

- `6013b25` — dashboard D0-D4, UI hierarchy/failure presentation and real
  governed session demo (`d2-d3-oversight-dashboard-ui`).
- `040c8ac` — native Windows W0-W2 proof and SCM evidence
  (`w1-w2-windows-authority-worker`).
- `f74c0e3` — explicit malformed-frame rejection proof
  (`w1w2-malformed-frames`).

`w3-native-verification` (`d094c73`) is intentionally not merged: W3-W6 remain
future work and build from this baseline after acceptance.

## Capability matrix

See `CAPABILITY_MATRIX.md`. The consolidated baseline includes the portable
governance core, Linux packaging/alpha operations, hardened verification
worker, Hermes 1.0.3 and Claude Code 2.1.143 conformance, read-only oversight
dashboard D0-D4, and native Windows W0-W2 development proof. W3-W6,
harness-native intervention UX, dashboard packaging and additional adapters are
not claimed.

## Validation contract

The exact integrated commit is validated with:

```bash
PYTHONPATH=engineering-gate:packaging pytest -q tests
PYTHONPATH=engineering-gate:packaging pytest -q tests/oversight_d4 tests/oversight tests/oversight_service
```

Linux packaging/stack evidence is recorded under `evidence/release-alpha/` and
`docs/release/STARTUP_RELIABILITY_INVESTIGATION.md`; Windows W0-W2 evidence is
under `evidence/w0/` and `evidence/windows-w1-w2/`; dashboard D4 evidence is
under `evidence/dashboard-d4/` and the real governed session under
`evidence/dashboard-real-session/`.

## Recorded validation (final tested code commit `9b4e232`)

- Full supported regression: **552 passed, 88 subtests passed** in 1309.44s.
- Windows W0 native proof: verified all 8 capabilities; cleanup verified.
- Windows W1/W2 elevated SCM proof on `9b4e232`: `verified_scm_service`; all
  capabilities verified; cleanup complete.
- Linux packaged stack: **PASS** (semantic plan/result review, worker write,
  accepted verification, handoff completed, hardened verifier unit).
- Packaging install/upgrade/rollback/uninstall + Phase 9 conformance: 7 passed;
  Claude Code live lifecycle: 1 passed.
- Dashboard D4/oversight targeted: 29 passed; real governed session completed
  the full lifecycle to `completed` with signed plan/result reviewer decisions,
  accepted verification evidence, handoff, and a real persisted expired-approval
  blocked operation; authoritative daemon read model verified.
- Raw evidence and failure history: `evidence/integrated-baseline/SUMMARY.md`.

## Known limitations and boundaries

- No production deployment, no `master` merge, no release tag move.
- No modification of Dave's active installation or forced agent migration.
- Windows product support is not complete: W3-W6 remain unfinished; W1/W2 is
  development proof using disposable identities/SCM service isolation.
- Dashboard is optional and read-only; its outage cannot interrupt governed
  work. The local alpha has no TLS/tenant model.
- External builder inference is not observable/metered by the daemon; remote
  connectors and non-`write_file` operations remain unsupported/default-deny.
- Harness-native human intervention is preserved as an architecture proposal;
  the common interaction contract and adapter points are documented in
  `docs/architecture/integrated-baseline.md`.

## Release recommendation

Ready for master review only after the exact integrated commit's full
regression, targeted D4/Windows/harness checks and independent review accept;
currently recommend **review, not merge**. Proposed identifier `v1.0.0-rc.4`.
