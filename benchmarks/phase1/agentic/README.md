# Controlled Agentic Baseline (Phase 1)

This baseline must use the existing Hermes integration with **real
builder/reviewer models**, repeated trials and independently evaluated tasks.
It is deliberately separate from the deterministic offline-signature
microbenchmark in `../run_baseline.py`.

The runner validates that the pinned Hermes integration path, Python, model
configuration and trial count are available before doing any task. If the
required environment or real model provider is unavailable it exits non-zero
with `"status": "blocked"` and no performance metrics. It never substitutes
offline signatures, fixtures or hardcoded zero metrics for a real agentic run.
