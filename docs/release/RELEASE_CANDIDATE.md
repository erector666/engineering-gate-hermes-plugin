# Engineering Gate release candidate — validation note

**Status:** Release candidate prepared for independent acceptance; NOT deployed,
NOT merged into `master`.
**Branch:** `release-validation` (based on accepted Phase 9 tip `dfaace8`).
**Candidate tag:** `v1.0.0-rc.1` (created after this note if tag verification is
performed; verify with `git describe --tags --exact-match`).

## What is in this candidate

Commits after Phase 9 acceptance:

- `ffa71a5` — allow multi-file WRITE plans to complete through daemon lifecycle
  without weakening permit replay/budget or approval binding.
- `3d0f813` — daemon task-owner binding from authenticated peer UID; Claude Code
  `--run-as-uid` validation; reviewer snapshot allowlist and sensitive-path
  denial.
- `d1c8d8c` — bounded verification manifests/snapshots and worker resource
  controls.
- `eaaafdb` — conservative pre-dispatch inference-budget reservation and pricing
  fail-closed behavior; explicit external-builder inference limitation.
- `6d644ca` — daemon reservation/provider-usage billing reconciliation and
  overrun audit; external provider invoice API limitation documented.
- `f30d620` — open-ended hidden-test benchmark harness and fixtures.
- Final documentation commit — release candidate notes and consolidated
  security limitations.

## Validation

Run from the repository root on the clean candidate revision:

```bash
PYTHONPATH=engineering-gate:packaging pytest -q tests
```

Targeted release-validation suites include:

```bash
PYTHONPATH=engineering-gate:packaging pytest -q tests/release_validation
PYTHONPATH=engineering-gate:packaging pytest -q tests/phase6 tests/phase7 tests/phase8 tests/phase9
```

Open-ended pilot (requires root, `claude`, configured DeepSeek credentials):

```bash
python3 benchmarks/release/open_ended/run_open_ended.py \
  --output evidence/release/open-ended-pilot.json
```

The exact commands actually executed, their results, and any failures or skips
must be recorded alongside the candidate before release acceptance. Do not
treat this note as evidence that the commands passed.

## Acceptance boundary

- No production deployment.
- No merge into `master`.
- No dashboard implementation.
- No new Hermes instance installed.
- Remote connectors not enabled.
- All release-validation findings and residual limitations are listed in
  `docs/release/SECURITY_LIMITATIONS.md`.
