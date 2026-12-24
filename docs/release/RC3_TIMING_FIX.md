# rc.3 reviewer timing fix

## Root cause

Reviewer evidence validation in `review_producers.py` used `now` captured
before the reviewer provider call, while the provider-signed `reviewed_at` is
truncated to whole seconds. A provider call crossing a second boundary could
produce `reviewed_at > pre-call now`, causing `stale/future evidence` and
`reviewer_evidence_failed_validation`.

## Included fix

`2e322d9` (cherry-picked from `061d974`) evaluates the verification clock after
the provider returns for newly returned evidence. Explicit caller-supplied
`now` remains deterministic for unit tests. Signature, key, binding, freshness
and trust checks are unchanged.

Regression test: `tests/release_validation/test_reviewer_evidence_timing.py`
covers a slow provider crossing a second boundary.

## Validation

- Clean supported regression: **490 passed, 88 subtests passed in 1425.92s**.
- Three consecutive hardened packaged-stack runs PASSED at `2e322d9` with
  `ProtectSystem=strict` and `NoNewPrivileges=yes`; raw JSON under
  `evidence/rc3/`.
- One initial full-suite failure and two initial stack daemon-health timeouts
  occurred while other heavy work shared the host; the failed test passed
  isolated (22.93s) and three idle stack runs passed. All raw outputs are
  retained in `evidence/rc3/`.

RC.1 and RC.2 remain frozen and unchanged.
