# Engineering Gate release candidate — validation note

**Status:** Release candidate `v1.0.0-rc.2` prepared for internal alpha review;
NOT merged into `master`, NOT deployed.
**Branch:** `release-validation-rc2`
**Candidate commit:** `39442bb2ca2208ff4dbb1cacb0438c76d59d0b1d`
**Candidate tag:** `v1.0.0-rc.2`
**Previous candidate preserved unchanged:** `v1.0.0-rc.1` at
`8c208cd5749cf510a2eb64c845776125e827355d` / tag object
`6f720ff498ca6e652a0ad2f598822f09afc02c04`.

## rc.2 changes

- Task ownership is assigned through the trusted approver-role
  `task.assign_owner` operation, not first-builder claim.
- Claude Code native `Read` is bounded to an explicit read root and denies
  sensitive/credential paths; OS denial tests cover daemon/reviewer credentials.
- Packaged verifier runs with production `ProtectSystem=strict` and
  `NoNewPrivileges=true`; verifier has no snapshot write access.
- Hermes 0.21.4 is formally unsupported; its tests moved to
  `legacy/hermes_v0214/` outside the supported `tests/` suite.
- Daemon/worker readiness bounds were extended so filesystem/disk contention
  does not create false failures.
- Evidence is consolidated under `evidence/rc2/`.

## Validation (exact clean candidate revision)

```bash
PYTHONPATH=engineering-gate:packaging pytest -q tests
```

Result on clean `39442bb`:

```text
489 passed, 88 subtests passed in 1390.30s (0:23:10)
```

Raw output: `evidence/rc2/pytest-supported-clean.txt`.

Packaged stack with production unit hardening:

```bash
python3 scripts/phase9_disposable_stack_acceptance.py --output <json>
```

Three consecutive clean-revision runs PASSED; live systemd properties were
`ProtectSystem=strict` and `NoNewPrivileges=yes`. Raw evidence and one retained
transient first-attempt failure are under `evidence/rc2/`.

The exact commands, results, and retained limitations are listed in
`evidence/rc2/SUMMARY.md` and `docs/release/SECURITY_LIMITATIONS.md`.

## Acceptance boundary

- No production deployment.
- No merge into `master`.
- No dashboard implementation.
- No new Hermes instance installed.
- Remote connectors not enabled.
- Retained limitations: external builder inference is not observable by the
  daemon; external provider invoice/billing API reconciliation is not
  implemented; unsupported remote operations remain default-deny; same-UID
  agents are not separated by the daemon.
