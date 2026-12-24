# RC.2 investigation: intermittent `reviewer evidence failed validation`

## Symptom

In the clean Revision `39442bb` packaged-stack run, semantic plan review once
returned:

```text
reviewer evidence failed validation
```

The retry and three subsequent stack runs passed. The same evidence failure was
not reproducible on demand, which is the signature of a time-boundary race.

## Root cause

`engineering_gate_core/review_producers.py` computed the verification time at
the public wrapper entry:

```python
now = now or datetime.now(timezone.utc)
```

and passed that pre-call timestamp into `_produce`. The reviewer provider then
signed a review whose `reviewed_at` is intentionally truncated to whole seconds
(`datetime.now(timezone.utc).replace(microsecond=0)`).

If the provider call crosses a second boundary, the signed `reviewed_at` can be
greater than the pre-call `now` captured before the provider ran. Verification
in `verify_signed_milestone_review` rejects `stamp > now` as
`stale/future evidence`; `_produce` wraps that as
`ReviewerUnavailable("reviewer evidence failed validation")`. This is a
clock-ordering bug in the producer, not a reviewer tampering or trust-boundary
failure.

## Reproduction

Added `tests/release_validation/test_reviewer_evidence_timing.py`: a slow
provider sleeps across a second boundary and signs `reviewed_at` when it
finishes. Before the fix, verification uses the pre-call timestamp and fails;
after the fix it uses time after the provider returns and passes.

## Fix (on `rc2-investigation-proposals`, not in frozen rc.2)

- `produce_plan_review`/`produce_result_review` pass `now` through unchanged.
- `_produce` computes a `current_time()` helper: explicit caller-supplied
  `now` remains deterministic, while the default is evaluated at each
  verification point.
- Newly returned reviewer evidence is verified using time **after** the
  provider call; cached evidence and explicit-test timestamps retain their
  existing deterministic semantics.
- A regression test covers provider completion across a second boundary.

The fix does not weaken signature, key, binding, freshness or trust decisions;
it only removes the producer's stale pre-call clock. Any future candidate
including this fix must rerun the full regression and packaged-stack
acceptance.

## Evidence

- `evidence/rc2/packaged-stack-first-attempt-failed.json` (retained failure)
- `evidence/rc2/packaged-stack-hardened-retry.json` and `hardened-1..3.json`
- `tests/release_validation/test_reviewer_evidence_timing.py`
