# Phase 1 agentic baseline — raw evidence record

Archived raw output:

`evidence/phase1/agentic-baseline-dave-hermes-103.json`

Status: preserved unchanged for audit and comparison.

## Limitations (scripted tasks)

- Four scripted tasks × three trials, with authored prompts, approved plan
  targets and verification commands.
- Builder (`deepseek-flash`) and reviewer (`deepseek-v4-pro`) calls are real
  provider requests, but task selection and expected outcomes are fixed by the
  script.
- Evaluation is scripted (file content, Gate audit, verification evidence,
  lifecycle state), not an independent open-ended review of arbitrary diffs.
- The baseline is not evidence of general agent capability and must not be
  presented as such.
- The run predates the outcome-independent false-approval evidence fields in
  `benchmarks/phase1/agentic/run_agentic_baseline.py`; this raw artifact is
  intentionally not modified. The corrected logic is covered by focused
  regression tests in `tests/test_phase1_benchmark_metrics.py`.
