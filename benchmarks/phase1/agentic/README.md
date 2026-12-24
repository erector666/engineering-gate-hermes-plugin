# Controlled Agentic Baseline (Phase 1)

This baseline uses the existing Hermes 1.0.3 integration with **real
builder/reviewer models**, repeated trials and independently evaluated tasks.
It is deliberately separate from the deterministic offline-signature
microbenchmark in `../run_baseline.py`.

The runner validates that the configured Hermes source tree, Engineering Gate
plugin, real provider credentials and trial count are available before doing
any task. If the required environment or real model provider is unavailable it
exits non-zero with `"status": "blocked"` and no performance metrics. It never
substitutes offline signatures, fixtures or hardcoded zero metrics for a real
agentic run.

## Reference environment

`agentic_config.json` points at Dave Hermes 1.0.3 source commit
`0d1146454c1f98757ec420f14ab480c29dc8367e`. The Gate verification implementation
requires Linux `/proc/self/fd`; the reference runner therefore imports that
Hermes source under WSL Linux Python and uses disposable `HERMES_HOME` and
workspace directories. It does not start or alter Dave's active gateway.

The default model configuration is:

- builder: DeepSeek `deepseek-flash` (DeepSeek-V4.1-Flash)
- reviewer: DeepSeek `deepseek-v4-pro` (DeepSeek-V4-Pro)

Model identities are resolved from the provider `/models` endpoint at runtime.
Builder and reviewer calls are real HTTP completions; the reviewer's signed
verdict follows its actual JSON decision. The runner records raw response
content, provider usage, cache-hit/miss tokens, latency, input/output tokens,
estimated cost from the frozen pricing table, wall time and correction cycles.
Failed-task wall time and cost are included in the aggregate metrics.

Run from the repository root:

```bash
python3 benchmarks/phase1/agentic/run_agentic_baseline.py \
  --config benchmarks/phase1/agentic/agentic_config.json \
  --output /path/to/agentic-baseline.json
```

The secrets are read from the configured environment file or the process
environment; no secret values are written into benchmark output.

## Scripted-task limitations

The archived Phase 1 raw run in
`evidence/phase1/agentic-baseline-dave-hermes-103.json` is preserved unchanged.
It is a controlled scripted-task baseline, not an open-ended software
engineering benchmark:

- The four task prompts, approved plan targets and verification commands are
  authored scripts with known expected outcomes.
- Builder and reviewer calls are real DeepSeek model requests, but the scripts
  constrain the solution space and success criteria.
- Independent evaluation checks the produced file, Gate audit, verification
  evidence and lifecycle state; it does not evaluate arbitrary repository diffs
  or free-form review quality.
- Results should not be generalized to unscripted tasks or used to claim
  general code-agent capability.
- The raw run was captured before the outcome-independent false-approval
  detector correction; the historical file is retained as raw evidence and is
  not retconned. New runs include observed workspace-change and audit-target
  evidence used by the corrected detector.

