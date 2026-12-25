#!/usr/bin/env python3
"""Elevated native Windows proof for the W5 LocalService identity."""
from __future__ import annotations
import argparse, ctypes, json, os, re, subprocess, uuid
from pathlib import Path

LOCAL_SERVICE = "S-1-5-19"

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--output", default="artifacts/w5-identity-evidence.json"); args = ap.parse_args()
    report = {"schema": "engineering-gate.windows-w5-identity-proof.v1", "overall_status": "failed", "cleanup": {}}
    out = Path(args.output); root = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / ("EngineeringGate-W5-Identity-" + uuid.uuid4().hex)
    prefix, data, run = root / "install", root / "data", root / "run"
    name = "EngineeringGateW5I" + uuid.uuid4().hex[:12]; installed = None; win32serviceutil = None
    try:
        if os.name != "nt" or not ctypes.windll.shell32.IsUserAnAdmin(): raise RuntimeError("native Windows elevated administrator required")
        import win32api, win32security, win32serviceutil as service_util
        win32serviceutil = service_util
        from engineering_gate_windows_packaging.installer import install, health, backup, uninstall
        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
        admin = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(token, win32security.TokenUser)[0]); token.Close()
        root.mkdir(); report["service_name"] = name
        installed = install(prefix, "5.0.0", data_dir=data, socket_dir=run, service_name=name, service_sid=LOCAL_SERVICE, approver_sids=[admin])
        h = health(prefix)
        if not h.get("ok"): raise RuntimeError("LocalService health checks failed: " + json.dumps(h.get("errors")))
        q = subprocess.run(["sc.exe", "queryex", name], capture_output=True, text=True, check=True)
        m = re.search(r"PID\s*:\s*(\d+)", q.stdout, re.I)
        if not m: raise RuntimeError("service PID missing")
        proc = win32api.OpenProcess(0x1000, False, int(m.group(1)))
        try:
            pt = win32security.OpenProcessToken(proc, win32security.TOKEN_QUERY)
            sid = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(pt, win32security.TokenUser)[0]); pt.Close()
        finally: proc.Close()
        if sid != LOCAL_SERVICE: raise RuntimeError("service process token is not LocalService")
        backed = backup(prefix); bpath = backed.get("result", {}).get("backup_path")
        if not bpath or not backed.get("result", {}).get("backup_exists"): raise RuntimeError("LocalService backup path missing")
        removed = uninstall(prefix)
        if not removed.get("data_preserved"): raise RuntimeError("uninstall did not report preserved data")
        from engineering_gate_windows_packaging.bootstrap import run_bootstrap
        preserved = run_bootstrap(root, "check", cleanup=(data, data / "daemon-config.json"), service_sid=LOCAL_SERVICE)
        if not preserved.get("exists") or not all(preserved["exists"].values()): raise RuntimeError("uninstall did not preserve data/config")
        if Path(installed["state"]["release_pth"]).exists(): raise RuntimeError("release .pth remains after uninstall")
        report.update(install=installed, health=h, service_token_sid=sid, backup={"result": backed, "exists": True}, uninstall=removed, preserved_config=True, preserved=preserved)
    except Exception as exc: report["error"] = type(exc).__name__ + ": " + str(exc)
    finally:
        try:
            try: win32serviceutil.StopService(name)
            except Exception: pass
            try: win32serviceutil.RemoveService(name)
            except Exception: pass
            if installed: Path(installed["state"]["release_pth"]).unlink(missing_ok=True)
            from engineering_gate_windows_packaging.bootstrap import run_bootstrap
            if root.exists(): run_bootstrap(root, "cleanup", cleanup=(data, run))
            import shutil
            if root.exists(): shutil.rmtree(root)
            query = subprocess.run(["sc.exe", "query", name], capture_output=True, text=True)
            service_removed = query.returncode != 0
            report["cleanup"].update(root_removed=not root.exists(), service_removed=service_removed, pth_removed=not (Path(installed["state"]["release_pth"]) if installed else prefix / "missing.pth").exists())
        except Exception as exc: report["cleanup"]["error"] = type(exc).__name__ + ": " + str(exc)
    if not report.get("error") and report["cleanup"].get("root_removed") and report["cleanup"].get("pth_removed") and report["cleanup"].get("service_removed"):
        report["overall_status"] = "verified_w5_identity"
    out.parent.mkdir(parents=True, exist_ok=True); out.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return 0 if report["overall_status"] == "verified_w5_identity" else 1

if __name__ == "__main__": raise SystemExit(main())
