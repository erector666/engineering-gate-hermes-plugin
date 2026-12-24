# Dashboard D3: oversight interface

The bundled offline interface presents all D0 views: lifecycle progress, approvals and waivers, reviewer verdicts/findings/signed status, execution audit and permits, verification evidence, budget usage/reservations, persisted blocked operations, and audit search. The task selector and text search use bounded GET requests. Audit pagination is read-only. Values are rendered as text nodes, and the layout supports keyboard controls, visible labels, responsive widths, and status announcements.

The header shows freshness and last index time. Each unavailable view is labeled unavailable while showing its last-good timestamp; stale and unavailable states use amber/red indicators. Live refresh runs every three seconds and can be paused. Refresh only reads the local projection and never changes task state. There are no task mutation or approval controls.

## Synthetic screenshot/demo

The seed helper writes only a disposable dashboard-local read model and demo operator registry. It creates synthetic examples across every view and marks verification unavailable while retaining its last-good timestamp. It does not contact or modify a production authority.

```sh
mkdir -p /tmp/eg-dashboard-demo
python scripts/seed_oversight_demo.py --state-dir /tmp/eg-dashboard-demo \
  --operator-registry /tmp/eg-dashboard-demo/operators.json
PYTHONPATH=engineering-gate:packaging python -m engineering_gate_oversight_service.server \
  --state-dir /tmp/eg-dashboard-demo --operator-registry /tmp/eg-dashboard-demo/operators.json \
  --port 8765
```

Open `http://127.0.0.1:8765/` and use the printed demo token `demo-read-only-token`. Choose `demo-104` or `demo-105` to inspect scoped task details. The synthetic fixture is intentionally labeled as demo data by its source consistency metadata. Capture screenshots and raw test logs under `evidence/dashboard-d2-d3/` when preparing review evidence.
