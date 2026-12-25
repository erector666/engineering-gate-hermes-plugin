#!/usr/bin/env python3
"""Elevated native Windows end-to-end proof for W5 lifecycle operations."""
from __future__ import annotations
import argparse, ctypes, json, os, subprocess, uuid
from pathlib import Path

SYSTEM = "S-1-5-18"

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--output", default="w5-install-evidence.json"); args = ap.parse_args()
    report = {"schema": "engineering-gate.windows-w5-install-proof.v1", "overall_status": "failed", "cleanup": {}}
    out = Path(args.output)
    if os.name != "nt" or not ctypes.windll.shell32.IsUserAnAdmin():
        report["error"] = "native Windows elevated administrator required"; out.write_text(json.dumps(report, indent=2)); return 2
    import win32api, win32security, win32serviceutil
    from engineering_gate_windows_packaging.installer import install, health, uninstall, upgrade, rollback, backup, restore, audit_export
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    admin = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(token, win32security.TokenUser)[0]); token.Close()
    root = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / ("EngineeringGate-W5-" + uuid.uuid4().hex)
    prefix, data, run = root / "install", root / "data", root / "run"
    name = "EngineeringGateW5" + uuid.uuid4().hex[:12]
    installed = None
    try:
        root.mkdir(); report["service_name"] = name
        installed = install(prefix, "5.0.0", data_dir=data, socket_dir=run, service_name=name, approver_sids=[admin])
        h = health(prefix)
        if not h.get("ok"): raise RuntimeError("health checks failed: " + json.dumps(h.get("errors")))
        if h["checks"]["ipc_health"].get("data", {}).get("release_version") != "5.0.0": raise RuntimeError("health release_version mismatch")
        if h["checks"]["manifest"].get("version") != "5.0.0": raise RuntimeError("manifest verification mismatch")
        protected = run_bootstrap = None
        from engineering_gate_windows_packaging.bootstrap import run_bootstrap
        protected = run_bootstrap(root,"inspect",data_dir=data,socket_dir=run)
        initial_digest=protected.get("config_sha256"); initial_schemas=protected.get("schema_versions")
        upgraded=upgrade(prefix,"5.0.1"); hu=health(prefix)
        if not hu.get("ok") or hu["checks"]["ipc_health"].get("data",{}).get("release_version")!="5.0.1": raise RuntimeError("upgrade health/version failed")
        after_upgrade=run_bootstrap(root,"inspect",data_dir=data,socket_dir=run)
        if after_upgrade.get("config_sha256")!=initial_digest or after_upgrade.get("schema_versions")!=initial_schemas: raise RuntimeError("upgrade changed protected config/schema")
        if any(isinstance(v,dict) and v.get("integrity_check")!="ok" for v in after_upgrade.get("schema_versions",{}).values()): raise RuntimeError("upgrade left protected database integrity failure")
        rolled=rollback(prefix); hr=health(prefix)
        if not hr.get("ok") or hr["checks"]["ipc_health"].get("data",{}).get("release_version")!="5.0.0": raise RuntimeError("rollback health/version failed")
        after_rollback=run_bootstrap(root,"inspect",data_dir=data,socket_dir=run)
        if after_rollback.get("config_sha256")!=initial_digest or after_rollback.get("schema_versions")!=initial_schemas: raise RuntimeError("rollback changed protected config/schema")
        if any(isinstance(v,dict) and v.get("integrity_check")!="ok" for v in after_rollback.get("schema_versions",{}).values()): raise RuntimeError("rollback left protected database integrity failure")
        backed=backup(prefix); bpath=backed.get("result",{}).get("backup_path")
        if not bpath or not backed.get("result",{}).get("backup_exists"): raise RuntimeError("backup file missing")
        restored=restore(prefix,bpath)
        if not restored.get("ok") or not health(prefix).get("ok"): raise RuntimeError("restore or post-restore health failed")
        audit_path=root/"audit-export.json"; audited=audit_export(prefix,audit_path)
        audit=json.loads(audit_path.read_text(encoding="utf-8"))
        if audit.get("schema")!="engineering-gate.audit-export.v1" or not isinstance(audit.get("tables"),dict) or not isinstance(audit.get("counts"),dict): raise RuntimeError("audit export structure invalid")
        query = subprocess.run(["sc.exe", "queryex", name], capture_output=True, text=True, check=True)
        import re
        match = re.search(r"PID\s*:\s*(\d+)", query.stdout, re.I)
        if not match: raise RuntimeError("service PID missing")
        proc = win32api.OpenProcess(0x1000, False, int(match.group(1)))
        try:
            pt = win32security.OpenProcessToken(proc, win32security.TOKEN_QUERY)
            sid = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(pt, win32security.TokenUser)[0]); pt.Close()
        finally: proc.Close()
        if sid != SYSTEM: raise RuntimeError("service process is not LocalSystem")
        report["install"] = installed; report["health"] = h; report["service_token_sid"] = sid
        report["upgrade"]={"result":upgraded,"health":hu,"protected_data_unchanged":True}
        report["rollback"]={"result":rolled,"health":hr,"protected_data_unchanged":True}
        report["backup"]={"result":backed,"path":bpath,"exists":True}; report["restore"]=restored
        report["audit_export"]={"result":audited,"path":str(audit_path),"counts":audit["counts"]}
        removed = uninstall(prefix)
        if not removed.get("data_preserved"): raise RuntimeError("uninstall did not report preserved data")
        preserved = run_bootstrap(root, "check", cleanup=(data, data / "daemon-config.json"))
        if not preserved.get("exists") or not all(preserved["exists"].values()): raise RuntimeError("uninstall did not preserve data/config")
        if Path(installed["state"]["release"]).exists() or (prefix / "install-state.json").exists() or Path(installed["state"]["release_pth"]).exists(): raise RuntimeError("release or .pth remains after uninstall")
        report["uninstall"] = removed
        report["preserved"] = preserved
    except Exception as exc: report["error"] = type(exc).__name__ + ": " + str(exc)
    finally:
        try:
            try: win32serviceutil.StopService(name)
            except Exception: pass
            try: win32serviceutil.RemoveService(name)
            except Exception: pass
            if installed:
                Path(installed["state"]["release_pth"]).unlink(missing_ok=True)
            from engineering_gate_windows_packaging.bootstrap import run_bootstrap
            run_bootstrap(root, "cleanup", cleanup=(data, run))
            import shutil
            shutil.rmtree(root, ignore_errors=False)
            report["cleanup"]["root_removed"] = not root.exists()
        except Exception as exc:
            report["cleanup"]["error"] = type(exc).__name__ + ": " + str(exc)
        if report.get("cleanup", {}).get("root_removed") and not report.get("error"):
            report["overall_status"] = "verified_w5_install"
    out.parent.mkdir(parents=True, exist_ok=True); out.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return 0 if report["overall_status"] == "verified_w5_install" else 1

if __name__ == "__main__": raise SystemExit(main())
