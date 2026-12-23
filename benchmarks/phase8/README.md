# Phase 8 candidate benchmark

`run_candidate.py` reuses the frozen Phase 1 deterministic microbenchmark config and harness in isolated temporary workspaces, then compares results with `evidence/phase1/baseline-results.json` and applies ADR-0012 gates. Model, token and cost values remain null when unmeasured. This runner does not represent the controlled agentic benchmark.
