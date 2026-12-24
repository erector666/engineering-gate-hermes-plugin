# rc.2 raw validation evidence

- rc.2 candidate commit: `39442bb2ca2208ff4dbb1cacb0438c76d59d0b1d`
- rc.2 tag object: `212c5575d192dd44459cd4413cfd066e3cf3428a`
  (`v1.0.0-rc.2`)
- rc.1 preserved unchanged: tag object `6f720ff498ca6e652a0ad2f598822f09afc02c04`
  -> commit `8c208cd5749cf510a2eb64c845776125e827355d`

## Supported regression (exact clean candidate revision)

Working tree was clean (`git status --porcelain` empty) before the run.

```text
PYTHONPATH=engineering-gate:packaging pytest -q tests
489 passed, 88 subtests passed in 1390.30s (0:23:10)
```

Raw output: `pytest-supported-clean.txt`.

The supported suite excludes the formally unsupported legacy Hermes 0.21.4
tests now under `legacy/hermes_v0214/`. See
`docs/development/hermes-compatibility.md`.

## Packaged stack with production unit hardening

```text
python3 scripts/phase9_disposable_stack_acceptance.py --output <json>
```

The verifier runs with `ProtectSystem=strict` and `NoNewPrivileges=true`; the
harness verifies the packaged verifier unit and records the live systemd
properties. Three consecutive clean-revision runs PASSED:

- `packaged-stack-hardened-1.json` — PASS
- `packaged-stack-hardened-2.json` — PASS
- `packaged-stack-hardened-3.json` — PASS
- `packaged-stack-hardened-retry.json` — PASS

All passing runs contain:

```json
"verifier_unit_hardening": "ProtectSystem=strict\nNoNewPrivileges=yes"
```

One earlier clean-revision attempt failed transiently at semantic plan review
with `reviewer evidence failed validation`; its raw output is retained as
`packaged-stack-first-attempt-failed.json`. The subsequent retry and three
consecutive runs passed. This transient was not reproduced in those four
following runs; the failed raw result is not hidden.
