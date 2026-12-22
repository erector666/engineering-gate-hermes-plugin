# Phase 1 Baseline Benchmark

Frozen controlled baseline for the current Engineering Gate core implementation.
It runs only isolated temporary workspaces and the harness-independent core;
it does not contact production deployments, the daemon, workers, Hermes, or a
model provider.

Run:

```bash
python3 benchmarks/phase1/run_baseline.py \
  --config benchmarks/phase1/baseline_config.json \
  --output /path/to/baseline-results.json
```

The baseline uses offline-generated Ed25519 reviewer verdicts and deterministic
verification commands. Therefore `model_calls`, `input_tokens`, `output_tokens`
and `cost_usd` are zero in this baseline; wall time, failed-task wall time and
authorization-policy latency are measured from actual core execution.

Frozen thresholds (see `baseline_config.json`):
- false approvals: 0 (hard gate)
- authorization latency p95 ceiling: 250 ms
- authorization latency p95 optimization target: 50 ms

Tasks: authorized write success, unauthorized scope write (blocked), failed
verification, and rejected review (blocked). Failed-task wall time is recorded
separately and included in total benchmark accounting.
