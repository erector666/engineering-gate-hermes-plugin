# Integrated baseline validation evidence

Tested final code commit: `9b4e23204eb3b9d1d2df1fe07bc9a3e9c1b642e3`

Previous validated code commit: `d75b403346859742cf9e34e20eba5659300094c6`
(`integrated-baseline`).

## Results

- Full supported regression on final code commit: **552 passed, 88 subtests passed** in 1309.44s.
  Raw: `full-regression.log`.
- Windows W0 native platform proof: **verified**, all 8 capabilities verified,
  cleanup `root_removed: true`; raw `w0-native-proof.json`.
- Windows W1/W2 elevated SCM proof on `9b4e232`: **`verified_scm_service`**,
  all capabilities verified, service/root/profile cleanup complete; raw
  `windows-w1-w2-scm-proof.json` and GitHub run `51682685821`.
- Linux packaged stack: **PASS**, source SHA `d75b403`, full semantic
  plan/result review, worker write, accepted verification, handoff completed,
  verifier `ProtectSystem=strict` and `NoNewPrivileges=yes`; raw
  `linux-stack.json` / `linux-stack.log`.
- Packaging install/upgrade/rollback/uninstall + Phase 9 conformance:
  **7 passed**; raw `packaging-phase9-targeted.log`.
- Claude Code live lifecycle: **1 passed**; raw `claude-code-live.log`.
- Dashboard D4 + oversight targeted (on integrated dashboard candidate):
  **29 passed**; raw `evidence/dashboard-d4/pytest-integrated-d4.log`.
- Real governed daemon/worker/verifier/reviewer session: task
  `dashboard-real-task` completed the full lifecycle to `completed` with
  signed plan/result reviewer decisions, accepted verification evidence and
  handoff; `dashboard-blocked-task` produced a persisted `EXPIRED_ATTEMPT`
  blocked operation; raw `evidence/dashboard-real-session/real-governed-session.json`.

## Failure history preserved

- Dashboard/integrated attempt before final: daemon readiness failed under
  concurrent host load; isolated reruns passed. Diagnosis and bounded 60s
  readiness are documented in `docs/release/STARTUP_RELIABILITY_INVESTIGATION.md`.
- Full integrated attempt 2 (`full-regression-attempt-2.log`):
  `551 passed, 1 failed` — `test_concurrent_daemon_startup_is_single_writer`
  used a 10s fixed wait while the single winner was still initializing. Fixed
  with a bounded 60s readiness check and non-blocking failure diagnostics.
- Full integrated attempt 3 (`full-regression-attempt-3.log`):
  `551 passed, 1 failed` — `test_concurrent_execution_reserves_permit_once`
  used 2s thread-event waits that expired under host contention. Fixed with
  bounded 30s scheduling waits; isolated pass recorded in `a3-isolated.log`.
- Attempt 5 on the evidence/demo commit observed a flaky reviewer-socket timing failure and was stopped before summary; `test_review_socket_transport.py` waits were bounded to 30s and isolated tests passed.
- Final attempt on `9b4e232`: **552 passed, 88 subtests passed**.

## Boundaries

W3 (`w3-native-verification`, `d094c73`) is preserved separately and is not
merged into this baseline. Windows W3-W6 are unfinished. No production deploy,
master merge, tag move, or Dave environment modification was performed.
