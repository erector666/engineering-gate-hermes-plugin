# Phase 1 Baselines

## Deterministic core microbenchmark (offline signatures)

`baseline_config.json` + `run_baseline.py` are a deterministic in-process core
microbenchmark. They use isolated temporary workspaces and offline Ed25519
reviewer signatures. **Offline signatures are not semantic review**, and
model calls/tokens/cost are recorded as `null` (unmeasured), not hardcoded zero
performance. This is retained as a correctness/latency microbenchmark only.

Run:

```bash
python3 benchmarks/phase1/run_baseline.py \
  --config benchmarks/phase1/baseline_config.json \
  --output /path/to/deterministic-microbenchmark.json
```

Frozen thresholds are machine-readable in `baseline_config.json` (false
approval = 0; authorization p95 ceiling 250 ms, optimization target 50 ms;
task-completion/false-rejection/cycle/model/wall/token/cost tolerances per
ADR-0012). The harness records tested source SHA, dirty state, Python/platform
environment, model configuration, trial counts and raw per-task metrics.

## Controlled agentic baseline

`agentic/` is the separate controlled agentic baseline specification and
runner. It requires the existing Hermes integration with real builder/reviewer
models, repeated trials, independently evaluated tasks and failed-task
accounting. It must not be represented by the deterministic microbenchmark and
must fail explicitly if the required integration/model environment is absent.
