#!/usr/bin/env python3
"""Disposable smoke test for optional dashboard packaging/unit lifecycle.

Uses temporary directories and an injected systemctl runner; it never touches
host systemd, governance data, or an existing installation. Run from repo root:
  PYTHONPATH=engineering-gate:packaging python3 scripts/dashboard_install_smoke.py \
    --dashboard-user nobody --dashboard-group nogroup
"""
from __future__ import annotations
import argparse, json, os, shutil, tempfile
from pathlib import Path


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--dashboard-user", required=True)
    p.add_argument("--dashboard-group", required=True)
    p.add_argument("--output")
    a = p.parse_args(argv)
    root = Path(__file__).resolve().parents[1]
    work = Path(tempfile.mkdtemp(prefix="eg-dashboard-smoke-"))
    try:
        from engineering_gate_packaging.cli import dashboard_provision
        from engineering_gate_packaging.dashboard import refresh_dashboard_units
        from engineering_gate_packaging.installer import install, upgrade, uninstall
        from engineering_gate_oversight_service.provision_dashboard import dashboard_health
        manifests = root / "packaging/manifests"
        prefix = work / "prefix"
        systemd = work / "systemd"
        systemd.mkdir(mode=0o755)
        os.chmod(systemd, 0o755)
        state = work / "dashboard-state"
        registry = work / "operators.json"
        install(prefix, "1.0.0", manifests=manifests)
        provisioned = dashboard_provision(
            prefix, data_dir=work / "data", socket_dir=work / "run",
            state_dir=state, registry_path=registry,
            user=a.dashboard_user, group=a.dashboard_group,
        )
        if provisioned["units"] != [
            "engineering-gate-dashboard-indexer.service",
            "engineering-gate-dashboard-server.service",
        ]:
            raise RuntimeError("unexpected dashboard unit set")
        calls = []
        refresh = refresh_dashboard_units(
            prefix, prefix / "current", systemd_dir=systemd, apply_system=True,
            runner=lambda args: calls.append(list(args)),
        )
        if not refresh.get("present") or calls != [["systemctl", "daemon-reload"]]:
            raise RuntimeError("dashboard unit refresh did not reload systemd")
        (state / "read-model.json").write_text(
            json.dumps({"views": {"lifecycle": {"availability": "available", "items": []}}})
        )
        health = dashboard_health(state, registry)
        if not health["ok"]:
            raise RuntimeError("dashboard health failed: " + json.dumps(health))
        upgrade(prefix, "1.0.1", manifests=manifests)
        release = prefix / "releases" / "1.0.1"
        refreshed = refresh_dashboard_units(
            prefix, release, systemd_dir=systemd, apply_system=True,
            runner=lambda args: calls.append(list(args)),
        )
        unit = (systemd / "engineering-gate-dashboard-indexer.service").read_text()
        if not refreshed.get("present") or "EG_RELEASE_VERSION=1.0.1" not in unit:
            raise RuntimeError("upgrade did not refresh dashboard units")
        removed = uninstall(prefix, systemd_dir=systemd)
        if not registry.exists() or (systemd / "engineering-gate-dashboard-server.service").exists():
            raise RuntimeError("uninstall did not preserve registry or remove optional units")
        result = {"status": "PASS", "workdir": str(work), "units": provisioned["units"],
                  "dashboard_uid": provisioned["dashboard_uid"], "health": health,
                  "removed": removed, "systemctl_calls": calls}
    except Exception as exc:
        result = {"status": "FAIL", "error": type(exc).__name__ + ": " + str(exc),
                  "workdir": str(work)}
    finally:
        if a.output:
            Path(a.output).write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
        shutil.rmtree(work, ignore_errors=True)
        result["workdir"] = None
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
