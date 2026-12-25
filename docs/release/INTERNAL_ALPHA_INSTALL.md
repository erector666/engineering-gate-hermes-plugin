# Controlled internal alpha installation — Engineering Gate integrated baseline

Status: **controlled internal alpha only; not production-approved**. This guide
installs the consolidated `integrated-baseline` branch (proposed release
identifier `v1.0.0-rc.4`) on a dedicated Linux host/VM for local operator
testing. It includes the Linux packaging/verifier stack, dashboard D0-D4 and
native Windows W0-W2 proof code. Windows W3-W6 remain separate future work and
are not a Windows product-support claim.

## 1. Preconditions and safety boundary

- Use a **dedicated disposable Linux host/VM** (or isolated WSL environment) that
  does not run production workloads, production Hermes profiles, or real
  customer data. Do not install over `/var/lib/engineering-gate` from another
  deployment.
- Root is required only for host provisioning/install/service units. Keep the
  workspace, data directory, reviewer keys and approval CLI separated by OS
  identities; never put credentials in shell history, Git, or docs.
- Gate executes only exact `write_file` mutations in this alpha. Shell, remote
  API/MCP/DB/deployment operations remain unsupported/default-deny.
- Keep daemon/worker/verifier/reviewer sockets local-only; do not expose them.
  Do not enable remote connectors. Use synthetic/non-sensitive workspaces and a
  non-production reviewer provider key.
- Preserve the release tag: do not retag, force-push, or merge to `master`.
  Record the exact tag/commit used for the alpha installation.
- Startup can take up to 60 seconds under concurrent host load (see
  `STARTUP_RELIABILITY_INVESTIGATION.md`). Wait for the bounded readiness window
  and inspect process/journal before declaring a failure.

## 2. Checkout exact candidate

```bash
git clone <private-repo-url> engineering-gate-alpha
cd engineering-gate-alpha
git fetch --tags
git checkout integrated-baseline
git rev-parse HEAD
# use the exact integrated commit recorded in evidence/integrated-baseline/
```

Prerequisites on the dedicated host: Linux with systemd, `/usr/bin/python3`,
`cryptography>=46,<51`, and the provisioned system identities used by Gate
(`engineering-gate`, `engineering-gate-worker`, `engineering-gate-verifier`,
`engineering-gate-reviewer`) plus the configured approver/builder UIDs.
Use a dedicated reviewer-owned private directory and key for the external
reviewer provider; never use a real production credential for alpha.

## 3. Disposable smoke test first (recommended)

As root on the dedicated host, from the repository root:

```bash
PYTHONPATH=engineering-gate:packaging python3 scripts/phase9_disposable_stack_acceptance.py \
  --output /tmp/engineering-gate-alpha-smoke.json
```

This creates a disposable prefix/data/workspace, real systemd daemon/worker/
verifier/reviewer units with unique names, runs semantic plan/result review and
a full lifecycle to `COMPLETED`, and cleans up. It must be `status: PASS` with
source SHA matching the exact integrated commit. It never touches production
data or Hermes units.

## 4. Persistent controlled-alpha install

Choose explicit non-production UIDs for approver and builder identities and a
disposable protected workspace. Provision the workspace via
`provision_protected_workspace` (it makes the workspace worker-owned and
read-only to the builder UID). Example role setup and staged install:

```bash
export PYTHONPATH=engineering-gate:packaging
# Use the default alpha paths on a dedicated host with no existing Gate install
# (the packaging health command resolves its socket under <data-parent>/engineering-gate-run).
export EG_PREFIX=/opt/engineering-gate
export EG_DATA=/var/lib/engineering-gate
export EG_SOCKET_DIR=/var/lib/engineering-gate-run
export EG_POLICY=internal-alpha-v1

# Replace with real dedicated non-production UIDs/groups on this host.
export APPROVER_UID=<approver-uid>
export BUILDER_UID=<builder-uid>
export WORKSPACE=/srv/engineering-gate-alpha/workspace
```

Provision service identities/workspace as root:

```bash
python3 - <<'PY'
import os, pwd
from pathlib import Path
from engineering_gate_daemon.provision import (
    provision_worker_identity, provision_verifier_identity,
    provision_reviewer_identity, provision_protected_workspace,
)
provision_worker_identity(); provision_verifier_identity(); provision_reviewer_identity()
ws = Path(os.environ["WORKSPACE"]); ws.mkdir(parents=True, exist_ok=True, mode=0o755)
provision_protected_workspace(ws, builder_uid=int(os.environ["BUILDER_UID"]))
PY
```

Install the staged release through the packaging installer API so the configured
approver/builder UIDs are bound at provisioning time (the CLI defaults roles to
empty unless supplied programmatically):

```bash
python3 - <<'PY'
import os
from engineering_gate_packaging.installer import install
result = install(
    os.environ["EG_PREFIX"], "1.0.0", apply_system=True,
    data_dir=os.environ["EG_DATA"], socket_dir=os.environ["EG_SOCKET_DIR"],
    approver_uids=[int(os.environ["APPROVER_UID"])],
    builder_uids=[int(os.environ["BUILDER_UID"])],
    policy_version=os.environ["EG_POLICY"], required_for=("high", "critical"),
)
print(result)
PY
```

The generated daemon unit (`<prefix>-daemon.service` by default
`engineering-gate-daemon.service`) runs as `engineering-gate`, with
`ProtectSystem=strict`, `NoNewPrivileges=true`, `ProtectHome=true`, and bounded
`ReadWritePaths`. Worker/verifier/reviewer environment files and private keys
must be provisioned separately in reviewer/worker-owned directories before
enabling those transient or persistent units; follow
`engineering-gate/reviewer_service/README.md` and the Phase 8/9 packaging docs.
Do not copy private keys into the daemon state directory or expose them to the
builder UID.

Start/enable only the units for the dedicated alpha host, then verify:

```bash
systemctl daemon-reload
systemctl status engineering-gate-daemon.service --no-pager
journalctl -u engineering-gate-daemon.service --since "10 minutes ago" --no-pager
```

Wait up to **60 seconds** for first startup under load before declaring a
failure. Confirm the Unix socket exists and ownership/mode are service-owned.
Run packaged health/diagnose:

```bash
PYTHONPATH=engineering-gate python3 -m engineering_gate_packaging.cli health \
  --data-dir "$EG_DATA" --socket-dir "$EG_SOCKET_DIR"
PYTHONPATH=engineering-gate python3 -m engineering_gate_packaging.cli diagnose \
  --data-dir "$EG_DATA" --socket-dir "$EG_SOCKET_DIR"
```

`health`/`diagnose` are read-only and return JSON; missing/invalid manifests,
state, key/socket permissions or unreachable IPC must fail closed. Check the
daemon fingerprint and pending approvals only through the authenticated approval
CLI:

```bash
PYTHONPATH=engineering-gate python3 -m engineering_gate_daemon.approval_cli \
  --data-dir "$EG_DATA" pending --json
```

Use `--daemon-public-key "$EG_DATA/keys/daemon-authorization.pub"` or the
recorded fingerprint for endpoint pin verification. Do not approve an arbitrary
plan non-interactively; approval is for the exact displayed revision/digest/
request and requires the authenticated approver UID.

## 4a. Optional read-only dashboard

The dashboard is optional, read-only, and outside the authorization path. It
uses a dedicated non-login OS identity and an oversight-role socket credential;
do not reuse the approver or builder identity. Provision the identity once as
root:

```bash
groupadd --system engineering-gate-dashboard
useradd --system --gid engineering-gate-dashboard --home-dir /nonexistent \
  --shell /usr/sbin/nologin engineering-gate-dashboard
```

Include that UID in daemon provisioning, for example by passing
`oversight_uids=[<dashboard-uid>]` to `install(...)` or `upgrade(...)` (the
packaging CLI accepts repeatable `--oversight-uid <uid>`). The dashboard UID
must only have the daemon `oversight` role.

Provision the dashboard registry and optional units after the release exists:

```bash
export EG_DASHBOARD_STATE=/var/lib/engineering-gate-dashboard
export EG_DASHBOARD_REGISTRY=/etc/engineering-gate/dashboard-operators.json
PYTHONPATH=engineering-gate:packaging python3 -m engineering_gate_packaging.cli \
  dashboard-provision --prefix "$EG_PREFIX" --data-dir "$EG_DATA" \
  --socket-dir "$EG_SOCKET_DIR" --dashboard-state-dir "$EG_DASHBOARD_STATE" \
  --dashboard-registry "$EG_DASHBOARD_REGISTRY" \
  --dashboard-user engineering-gate-dashboard \
  --dashboard-group engineering-gate-dashboard --apply-system
```

The command validates the dedicated identity, writes a 0600 operator registry
containing only a SHA-256 token digest, records non-secret metadata in
`$EG_PREFIX/dashboard-config.json`, and installs the loopback units without
starting them. It prints the plaintext operator token **once**; store it in the
operator's password manager/secure channel and never paste it into tickets,
logs, Git, or documentation. It also reports `dashboard_uid`/`dashboard_gid`.
Use `--dashboard-host 127.0.0.1` (the default); public binding is refused.

Start the optional units and verify:

```bash
systemctl start engineering-gate-dashboard-indexer.service \
  engineering-gate-dashboard-server.service
PYTHONPATH=engineering-gate:packaging python3 -m engineering_gate_packaging.cli \
  dashboard-health --dashboard-state-dir "$EG_DASHBOARD_STATE" \
  --dashboard-registry "$EG_DASHBOARD_REGISTRY"
```

Open `http://127.0.0.1:8765/` locally and enter the operator token; the browser
stores it in `sessionStorage` only. From a remote workstation use SSH local
forwarding (`ssh -L 8765:127.0.0.1:8765 <host>`) rather than exposing the
dashboard port. The indexer reads projections through the daemon oversight
socket; `dashboard-health` reports non-zero until a valid read model exists.
Stopping the dashboard never affects governed work. `upgrade` and successful
`rollback` regenerate its units for the active release; `uninstall` removes the
optional units while retaining the dashboard registry and state.

## 5. Stop, rollback, uninstall and evidence retention

Before stopping, preserve evidence (daemon/unit journal, health JSON, approval
pending JSON, workspace diff and verification/audit outputs) in a protected
alpha evidence directory. Do not include secrets or raw private keys.

```bash
systemctl stop engineering-gate-daemon.service
# Stop any separately launched worker/verifier/reviewer units by their exact names.
# Pointer-only rollback (no automatic state schema reversal; backup first):
PYTHONPATH=engineering-gate python3 -m engineering_gate_packaging.cli rollback \
  --prefix "$EG_PREFIX" --data-dir "$EG_DATA" --socket-dir "$EG_SOCKET_DIR" --systemd-dir /etc/systemd/system
# Uninstall release files/units; protected data/keys/audit are intentionally retained:
PYTHONPATH=engineering-gate python3 -m engineering_gate_packaging.cli uninstall \
  --prefix "$EG_PREFIX" --systemd-dir /etc/systemd/system
```

Never use `--purge` on production-like data. Rollback changes the release
pointer; it does not reverse schema/data changes. Use protected backup/restore
only with a compatible release and while the daemon is stopped. Remove the
dedicated alpha host/VM after capture or keep it isolated; no production
deployment or `master` merge is authorized by this guide.

## 6. Known limits and reporting

- This baseline includes the RC.3 reviewer timing fix, bounded startup
  reliability work, the read-only dashboard D0-D4, and native Windows W0-W2
  development proof. Windows W3-W6 are not included; do not claim complete
  Windows product support.
- The dashboard is optional and read-only. It runs as separate local processes
  (`engineering_gate_oversight_service.indexer` and `.server`) with an
  oversight-role socket credential; stopping it does not interrupt governed
  work. See `docs/development/dashboard-d2-oversight-service.md`.
- External builder inference is not observable/metered by the daemon; external
  provider invoice reconciliation is not implemented; same-UID agents are not
  separated; unsupported remote operations remain default-deny.
- Report bugs with exact commit, host OS/kernel, unit names, timestamped
  journal snippets, health/diagnose JSON (redacted), and whether the 60-second
  bounded startup window elapsed. Never include credentials or private keys.
