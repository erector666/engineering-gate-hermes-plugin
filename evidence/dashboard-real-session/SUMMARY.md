# Real governed dashboard session

- Script: `scripts/dashboard_real_governed_session.py`
- Task: `dashboard-real-task`
- Real daemon + execution worker + restricted verifier; task reached `verifying`
  with daemon-owned approval, execution and accepted verification evidence.
- Dashboard indexer ran as the configured oversight UID and read the real
  daemon through `oversight.read`; the real read model contained the task.
- Screenshot: `dashboard-real-governed-session.png`
- Raw session report: `real-governed-session.json`
- The session demonstrates the real daemon/worker/verifier path, not a synthetic
  seed fixture. It does not claim an external AI agent model session or final
  result review/handoff.
