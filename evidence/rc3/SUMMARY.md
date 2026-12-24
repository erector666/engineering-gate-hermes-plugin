# rc.3 raw validation evidence

- rc.3 candidate commit: `2e322d926aedb558b15e4e31c3bfe3fac2569f54`
- rc.3 tag: `v1.0.0-rc.3`
- rc.1 preserved: `v1.0.0-rc.1` -> `8c208cd5749cf510a2eb64c845776125e827355d`
- rc.2 preserved: `v1.0.0-rc.2` -> `39442bb2ca2208ff4dbb1cacb0438c76d59d0b1d`

## Supported regression (clean candidate revision)

Working tree clean before run at `2e322d9`.

```text
PYTHONPATH=engineering-gate:packaging pytest -q tests
490 passed, 88 subtests passed in 1425.92s (0:23:45)
```

Raw output: `pytest-supported-clean.txt`.

Retained first attempt under concurrent host load:
`pytest-supported-attempt1-failed.txt` (1 failed, 489 passed;
`test_real_daemon_review_approval_execution_verification_handoff` got
`worker outcome uncertain; operation cannot be retried`). Isolated rerun:
`isolated-retry-phase6-full-lifecycle.txt` — **1 passed in 22.93s**.

## Packaged stack with production unit hardening

Three consecutive clean runs at `2e322d9` PASSED:

- `packaged-stack-hardened-1.json` — PASS, source `2e322d9`,
  `ProtectSystem=strict`, `NoNewPrivileges=yes`, verification accepted,
  handoff `completed`.
- `packaged-stack-hardened-2.json` — PASS, same hardening and completion.
- `packaged-stack-hardened-3.json` — PASS, same hardening and completion.

Two intervening attempts while heavy work shared the host failed before health
with `daemon socket is unavailable`; retained under
`retained-transients/stack-attempt2-daemon-unavailable.json` and
`retained-transients/stack-attempt3-daemon-unavailable.json`. The three
subsequent idle runs passed consecutively.

No production deployment, master merge, dashboard implementation, or Windows
implementation is included in RC.3.
