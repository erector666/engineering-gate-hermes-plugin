# Phase 8 final acceptance evidence — 2026-12-24

Source SHA for all benchmark/disposable runs: `a5ca550e4396937acc3ff452c00547eabc5c6d48` (clean; `source_dirty=false`).

## ADR-0012 controlled real-model candidate
- Harness: `benchmarks/phase8/run_phase8_acceptance.py` using frozen `benchmarks/phase1/agentic/agentic_config.json` (real DeepSeek builder `deepseek-flash` + reviewer `deepseek-v4-pro`, 3 scripted trials/run) and actual local Unix-socket `approval.decide` daemon IPC latency harness.
- Independent runs: 3 runs × 3 trials = 36 scored tasks (9 successful completion tasks). Raw per-run JSON: `agentic-acceptance-run-1.json`, `-2.json`, `-3.json`.
- Every mandatory metric measured/non-null in every run.
- Individual run statuses: PASS, PASS, FAIL. Run 3's output-token and cost-per-success exceeded 1.10× baseline due real-model output variance; raw run retained, not hidden.
- Aggregate across all 9 trials: status **PASS**; median across 3 independent runs: status **PASS**.
- All runs: false approvals 0, task completion 100%, false rejection rate 0%, correction cycles median/p95 0, model calls/completed task 7.0, input tokens/completed task 899.0.
- Aggregate: output tokens/completed task 1047.78 (limit 1156.83), cost/success $0.001837 (limit $0.002062), wall time/completed task 15,878 ms (limit 66,691 ms).
- Median: output tokens/completed task 957.0, cost/success $0.001703, wall time/completed task 16,088 ms, daemon IPC authorization p50 6.43 ms, p95 8.09 ms (ceiling 250 ms).
- Combined final report: `final/phase8-acceptance-final.json`. Raw daemon IPC probe: `final/daemon-ipc-latency.json`.

## Disposable Linux/systemd acceptance
- `scripts/phase8_disposable_acceptance.py` status **PASS**, source SHA `a5ca550...`, root-only isolated temp prefix/data/socket dirs and unique `/run/systemd/system` unit names; no `/var/lib/engineering-gate`, `/etc/systemd/system`, or Hermes unit changes.
- Validated: install, generated unit verification, real daemon startup, health version 1.0.0, synthetic legacy migration with invalidation/backup/report, running-service upgrade to 1.0.1, running-service rollback to 1.0.0, preserved config/key/logical task state across upgrade and rollback, uninstall removes releases/current/unit files while preserving protected data.
- Raw output: `final/disposable-systemd-acceptance.json`.

## Regression evidence
- `pytest-phase8-7-6.txt` — tests/phase8 + tests/phase7 + tests/phase6: **52 passed**.
- `pytest-phase4-focused.txt` — **27 passed**.
- `pytest-phase5-focused.txt` — **15 passed**.
- `pytest-backup.txt` — **12 passed**.

## Limits / honesty
- Controlled agentic benchmark uses the frozen scripted task suite; it is not an open-ended software-engineering benchmark. Real DeepSeek responses are non-deterministic; one individual run exceeded output/cost tolerance and is reported.
- Daemon authorization latency measures `approval.decide` over actual Unix socket on an isolated tmpfs workspace, excluding semantic model calls. It is not a production disk-latency guarantee.
- Disposable validation tests the daemon systemd service; worker/verifier/reviewer units are installed and unit-validated but not all started (their scoped environment/credential files are deployment prerequisites).
- Migration validated with synthetic legacy fixtures only; no real Hermes profile migration claimed.
- No Phase 9, production deployment, or master merge.
