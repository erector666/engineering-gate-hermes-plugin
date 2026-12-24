# Engineering Gate release candidate — validation note

**Status:** Release candidate `v1.0.0-rc.3` prepared for independent review;
NOT merged into `master`, NOT deployed.
**Branch:** `rc3-reviewer-timing`
**Candidate commit:** `2e322d926aedb558b15e4e31c3bfe3fac2569f54`
**Candidate tag:** `v1.0.0-rc.3`
**Previous candidates preserved unchanged:** `v1.0.0-rc.1` at
`8c208cd5749cf510a2eb64c845776125e827355d` and `v1.0.0-rc.2` at
`39442bb2ca2208ff4dbb1cacb0438c76d59d0b1d`.

## rc.3 changes

- RC.3 is based on the frozen RC.2 candidate (`39442bb`) and adds only the
  reviewer evidence timing fix (`061d974`, cherry-picked as `2e322d9`) plus its
  regression test.
- Reviewer evidence is verified against a clock evaluated **after** the
  provider returns; explicit caller-supplied `now` remains deterministic.
  This removes the pre-call second-boundary race that caused
  `reviewer evidence failed validation` when `reviewed_at` was truncated to
  whole seconds.
- No governance-core behavior, allowlists, signature checks, freshness policy,
  or trust decisions were weakened. RC.1 and RC.2 remain untouched.

## Validation (exact clean candidate revision)

```bash
PYTHONPATH=engineering-gate:packaging pytest -q tests
```

Result on clean `2e322d9`:

```text
490 passed, 88 subtests passed in 1425.92s (0:23:45)
```

Raw output: `evidence/rc3/pytest-supported-clean.txt`.

Packaged stack with production unit hardening:

```bash
python3 scripts/phase9_disposable_stack_acceptance.py --output <json>
```

Three consecutive clean-revision runs PASSED; each recorded source SHA
`2e322d9`, `ProtectSystem=strict`, `NoNewPrivileges=yes`, accepted
verification and `handoff_completed.state = completed`. Raw evidence:
`evidence/rc3/packaged-stack-hardened-{1,2,3}.json`.

Retained transient evidence (not hidden): the first full-suite attempt while
other heavy work was running had one environment-sensitive lifecycle failure
(`worker outcome uncertain`); the isolated retry of that test passed in 22.93s
and the final clean run passed all 490 supported tests. Two intervening stack
attempts hit a daemon-health timeout under concurrent load; after load stopped,
three consecutive clean stack runs passed. Raw failed outputs are under
`evidence/rc3/retained-transients/` and `evidence/rc3/pytest-supported-attempt1-failed.txt`.

The exact commands, results, and retained limitations are listed in
`evidence/rc3/SUMMARY.md` and `docs/release/SECURITY_LIMITATIONS.md`.

## Acceptance boundary

- No production deployment.
- No merge into `master`.
- No dashboard UI, HTTP server or projection indexer implementation.
- No new Hermes instance installed.
- Remote connectors not enabled.
- Retained limitations: external builder inference is not observable by the
  daemon; external provider invoice/billing API reconciliation is not
  implemented; unsupported remote operations remain default-deny; same-UID
  agents are not separated by the daemon.
