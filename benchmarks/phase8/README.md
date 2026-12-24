# Phase 8 acceptance harnesses

`run_phase8_acceptance.py` is intended to run from a clean committed revision. It invokes the frozen Phase 1 agentic runner with its configured real builder and reviewer calls, records the raw tasks and revision, and never substitutes offline metrics. Dirty trees fail unless `--allow-dirty-for-tests` is supplied. A missing metric is `INCOMPLETE`; only all measured, passing ADR-0012 checks can produce `PASS`.

`run_daemon_ipc_latency.py` measures local Unix socket `approval.decide` authorization round trips, excluding semantic model calls. The process requires root on Linux. It currently fails closed pending the isolated identity and task seeding adapter; do not interpret the older `run_candidate.py` deterministic microbenchmark latency as daemon IPC.

Neither harness uses production resources. The disposable systemd acceptance flow is separately specified in the development document; this repository revision does not yet provide a complete runnable disposable systemd harness. Model usage, wall time, state-schema support, and task outcomes must come from real recorded evidence; unavailable fields remain unmeasured.
