# D2/D3 oversight service + visual dashboard evidence

Branch: `d2-d3-oversight-dashboard-ui` based on D0/D1 `2c1f1b4`.
No governance mutation or approval controls; dashboard uses only the local read
model generated from authority `oversight.read`.

## Automated tests

```text
PYTHONPATH=engineering-gate:packaging pytest -q tests/oversight_service tests/oversight
17 passed in 12.99s
```

Raw log: `pytest-targeted.log`.

Coverage includes indexer pagination/checksums/atomic read model, unavailable
last-good preservation, operator auth/task scope server-side filtering, GET/HEAD
only API (405 otherwise), query bounds, rate limiting, freshness/stale status,
static path allowlist/traversal denial, token-free read audit, all eight UI
views present, and no mutation routes/controls.

## Screenshots of functioning demo server

Synthetic demo data was seeded with `scripts/seed_oversight_demo.py`; server:

```sh
PYTHONPATH=engineering-gate:packaging python -m engineering_gate_oversight_service.server \
  --state-dir /tmp/eg-dashboard-demo --operator-registry /tmp/eg-dashboard-demo/operators.json --port 8765
```

Browser: Chromium via Playwright, `http://127.0.0.1:8765/`, operator token
`demo-read-only-token` (dashboard-local demo credential only).

- `dashboard-overview-all-views.png` — all eight approved views with data
  (lifecycle, approvals, reviewer decisions, execution evidence, verification
  results, budgets, blocked operations, audit search), Fresh indicator.
- `dashboard-task-105.png` — selected task detail filtered across all eight
  views; shows rejected review, failed execution evidence, suspended budget
  overrun, blocked operation and audit row.
- `dashboard-unavailable-freshness.png` — unavailable verification view showing
  last-good timestamp and amber unavailable banner (freshness/unavailable state
  explicit, not zero/success).

Refresh/auto-refresh only reads the local projection; no action controls exist.
No production deployment, master merge, or governance DB access from dashboard.
