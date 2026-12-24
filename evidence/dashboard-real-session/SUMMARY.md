# Real governed dashboard session evidence

Script: `scripts/dashboard_real_governed_session.py`

- Real daemon, execution worker, restricted verifier and semantic reviewer
  service (disposable local identities and synthetic test backend).
- Primary task `dashboard-real-task` completed the full lifecycle:
  intake → inspect → analyze → plan → blast_radius → plan_review →
  approval request/decision/consumption → implementing → verifying →
  result_review → handoff → **completed**.
- Reviewer decisions are genuine signed evidence (`plan_review approve`,
  `result_review pass`, `signed_evidence_status: verified`).
- Verification evidence is accepted (`test-1`, exit 0); execution permit is
  `CONSUMED`; handoff evidence is recorded.
- A second real task `dashboard-blocked-task` produced a persisted
  `EXPIRED_ATTEMPT` receipt-expiry operation, visible in the dashboard blocked
  operations view.
- Dashboard indexer ran as the configured oversight UID against the daemon
  socket using `oversight.read`; read model was authoritative daemon data, not
  the synthetic seed demo.
- Screenshots:
  - `dashboard-real-completed.png` — primary task completed
  - `dashboard-real-all-blocked.png` — all tasks including blocked/expired event
- Raw session report: `real-governed-session.json`.

Limits: reviewer test backend is deterministic/synthetic; this demonstrates the
real daemon/IPC/worker/verifier/reviewer/dashboard path, not an external AI
model provider or production deployment. Dashboard remains optional/read-only.
