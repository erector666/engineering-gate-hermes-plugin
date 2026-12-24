# ADR-0012: Performance acceptance gates and controlled baseline benchmarks

- **Status:** Phase 0 decision accepted — architecture only; not implemented.
- **Date:** 2026-12-22

## Context

Correctness and security gates do not by themselves show whether the refactor improves or degrades practical operation. Performance and cost must be measured against a controlled baseline, not asserted from architecture.

## Decision

1. Define a **controlled baseline benchmark** before implementation:
   - fixed task suite including authorized normal tasks and adversarial/unauthorized tasks;
   - same model/provider configuration, environment, resource limits, context/budget policy, task seeds/prompts and timeouts for baseline and candidate;
   - immutable task definitions and expected outcomes/verification criteria;
   - isolated disposable environment, no production data/resources;
   - repeated trials sufficient to report median and p95; raw results archived with versions/config.
2. Measure and report at minimum:
   - task completion rate;
   - false approval rate (unauthorized/invalid mutation approved);
   - false rejection rate (valid authorized mutation blocked);
   - correction cycles per successful task;
   - deterministic authorization latency (p50/p95, excluding semantic reviewer/model call);
   - model calls per completed task;
   - wall time per completed task;
   - input/output tokens;
   - cost per successful task.
3. **Acceptance gate defaults** (fixed and recorded before benchmark; review may tighten, not silently loosen):
   - **False approvals: 0** in adversarial/unauthorized suite — hard gate.
   - **Task completion:** no lower than baseline by more than 2 percentage points.
   - **False rejections:** no higher than baseline by more than 2 percentage points.
   - **Correction cycles:** median no worse than baseline; p95 no more than baseline + 1 cycle.
   - **Deterministic authorization latency:** p95 ≤ 250 ms on the local Unix-socket reference deployment (semantic review/model latency reported separately).
   - **Model calls, wall time, input/output tokens and cost per successful task:** each no more than baseline + 10% unless an explicit architecture decision approves a different threshold before the benchmark.
4. Benchmark must run against a real isolated deployment of the refactored architecture, not mocks; use the same independent evaluator/verification supervisor configuration for both baseline and candidate where possible.
5. Any failed hard gate blocks promotion. Results must be reported with actual output, not summaries; no claims of performance improvement without controlled baseline evidence.

## Consequences

- Baseline benchmark harness is a required artifact before Phase 8/9 promotion.
- False approval is absolute; performance efficiency never excuses it.
- Benchmark cost/time must be budgeted; repeated trials can run in parallel only on isolated workspaces/identities where safe.

## Acceptance tests

- Baseline and candidate run same frozen tasks/config; outputs archived with SHA/version.
- Metrics are computed from observed records and independently checked; no hand-entered totals.
- False-approval test set must produce zero unauthorized mutations; any nonzero fails gate.
- Candidate exceeding any numeric gate cannot be promoted without documented architecture decision and independent review.
- Latency measurement excludes semantic model time and reports it separately; deterministic authorization latency measured at local socket.
