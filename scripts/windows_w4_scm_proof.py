#!/usr/bin/env python3
"""Native Windows SCM lifecycle proof for the shared authority."""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

SYSTEM = "S-1-5-18"
SCHEMA = "engineering-gate.windows-w4-scm-proof.v1"

HELPER = r'''
import json, shutil, sys, traceback
from pathlib import Path
root, mode, marker, admin_sid = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3]), sys.argv[4]
result = {"ok": False, "mode": mode}
try:
    from engineering_gate_platform.windows import WindowsAuthorityPlatform
    from engineering_gate_daemon.config import config_payload
    platform = WindowsAuthorityPlatform(expected_service_sid="S-1-5-18")
    ident = platform.configured_service_identity("w4-scm-proof")
    if mode == "provision":
        data = root / "data"
        platform.ensure_private_dir(data, identity=ident, mode=0o700)
        cfg = config_payload(approver_uids=[admin_sid], builder_uids=[], oversight_uids=[],
                             policy_version="w4-scm-proof", required_for=[])
        platform.create_private_file(data / "daemon-config.json",
                                     (json.dumps(cfg, sort_keys=True, indent=2) + "\n").encode(),
                                     identity=ident, mode=0o600)
        result.update(ok=True, data_dir=str(data), config_path=str(data / "daemon-config.json"))
    elif mode == "cleanup":
        removed = {}
        for name in ("data", "run"):
            target = root / name
            if target.exists():
                shutil.rmtree(target)
            removed[name] = not target.exists()
        result.update(ok=all(removed.values()), removed=removed)
    else:
        raise ValueError("unknown helper mode")
except BaseException as exc:
    result.update(error_type=type(exc).__name__, error=str(exc), traceback=traceback.format_exc())
try:
    marker.write_text(json.dumps(result, indent=2), encoding="utf-8")
except Exception:
    pass
'''


def write_report(path: Path, report: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run_task(task: str, python: Path, helper: Path, root: Path, mode: str, marker: Path,
             admin_sid: str, observations: dict) -> dict:
    marker.unlink(missing_ok=True)
    command = subprocess.list2cmdline([str(python), str(helper), str(root), mode, str(marker), admin_sid])
    wrapper = root / (mode + "_task.cmd")
    wrapper.write_text("@echo off\r\n" + command + "\r\n", encoding="utf-8")
    created = subprocess.run(["schtasks", "/Create", "/TN", task, "/SC", "ONCE", "/ST", "23:59",
                              "/SD", "01/01/2030", "/RU", "SYSTEM", "/RL", "HIGHEST", "/F", "/TR", str(wrapper)],
                             capture_output=True, text=True, timeout=30)
    observations[mode + "_task_create"] = {"returncode": created.returncode, "stdout": created.stdout,
                                              "stderr": created.stderr}
    if created.returncode:
        raise RuntimeError("could not create SYSTEM scheduled task")
    try:
        ran = subprocess.run(["schtasks", "/Run", "/TN", task], capture_output=True, text=True, timeout=30)
        observations[mode + "_task_run"] = {"returncode": ran.returncode, "stdout": ran.stdout, "stderr": ran.stderr}
        if ran.returncode:
            raise RuntimeError("could not run SYSTEM scheduled task")
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline and not marker.is_file():
            time.sleep(0.2)
        if not marker.is_file():
            raise TimeoutError("SYSTEM task did not write its marker within 45 seconds")
        result = json.loads(marker.read_text(encoding="utf-8"))
        observations[mode + "_task_result"] = result
        if not result.get("ok"):
            raise RuntimeError("SYSTEM helper failed: " + str(result))
        return result
    finally:
        deleted = subprocess.run(["schtasks", "/Delete", "/TN", task, "/F"], capture_output=True,
                                 text=True, timeout=30)
        observations[mode + "_task_delete"] = {"returncode": deleted.returncode, "stdout": deleted.stdout,
                                                  "stderr": deleted.stderr}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
                        default=Path("evidence/windows-w4/scm-proof-github-actions.json"))
    args = parser.parse_args()
    report = {"schema": SCHEMA, "started_at": datetime.now(timezone.utc).isoformat(),
              "overall_status": "failed", "environment": {"platform": platform.platform(),
              "python": sys.version, "native_windows": os.name == "nt"},
              "observations": {}, "limitations": ["Requires native elevated Windows; SCM and token observations are host-specific."],
              "cleanup": {"service_deleted": False, "tasks_deleted": [], "data_removed": False,
                          "root_removed": False, "pth_removed": False}}
    if os.name != "nt":
        report["error"] = "Native Windows Python is required; WSL and non-Windows hosts are unsupported."
        write_report(args.output, report)
        print(report["error"], file=sys.stderr)
        return 2
    if not bool(ctypes.windll.shell32.IsUserAnAdmin()):
        report["error"] = "Administrator elevation is required to install and control the disposable SCM service."
        report["observations"]["elevation_required"] = True
        write_report(args.output, report)
        print(report["error"], file=sys.stderr)
        return 2

    import win32api
    import win32security
    import win32service
    import win32serviceutil
    from engineering_gate_platform.windows import WindowsAuthorityPlatform
    from engineering_gate_daemon.ipc import request
    from engineering_gate_daemon.paths import DaemonPaths

    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    admin_sid = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(token, win32security.TokenUser)[0])
    token.Close()
    base = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
    root = base / ("EngineeringGate-W4-SCM-" + uuid.uuid4().hex)
    root.mkdir()
    helper = root / "system_helper.py"
    helper.write_text(HELPER, encoding="utf-8")
    site_packages = Path(sys.base_prefix) / "Lib" / "site-packages"
    pth = site_packages / ("engineering_gate_w4_" + uuid.uuid4().hex + ".pth")
    pth.write_text(str(Path(__file__).resolve().parents[1] / "engineering-gate"), encoding="utf-8")
    service_name = "EngineeringGateW4" + uuid.uuid4().hex[:12]
    task_name = "EngineeringGateW4" + uuid.uuid4().hex[:12]
    paths = DaemonPaths(root / "data", root / "run")
    report["observations"].update({"root": str(root), "service_name": service_name,
                                  "service_account_expected": "LocalSystem", "admin_sid": admin_sid,
                                  "python": sys.executable})
    service_installed = False
    try:
        run_task(task_name, Path(sys.executable), helper, root, "provision", root / "provision.json",
                 admin_sid, report["observations"])
        win32serviceutil.InstallService("engineering_gate_windows.shared_authority_service.SharedAuthorityService",
            service_name, "Engineering Gate W4 SCM Proof", startType=win32service.SERVICE_DEMAND_START,
            errorControl=win32service.SERVICE_ERROR_NORMAL)
        service_installed = True
        for key, value in (("data_dir", paths.data_dir), ("socket_dir", paths.socket_dir), ("service_sid", SYSTEM)):
            win32serviceutil.SetServiceCustomOption(service_name, key, str(value))
        win32serviceutil.StartService(service_name)
        authority = WindowsAuthorityPlatform(expected_service_sid=SYSTEM)
        health = None
        errors = []
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            try:
                health = request(paths.socket, operation="health", payload={}, request_id=uuid.uuid4().hex,
                                 platform=authority)
                if health.get("ok"):
                    break
            except Exception as exc:
                errors.append(type(exc).__name__ + ": " + str(exc)[:180])
            time.sleep(0.25)
        report["observations"]["health"] = {"response": health, "last_errors": errors[-8:]}
        if not (isinstance(health, dict) and health.get("ok") is True and
                isinstance(health.get("data"), dict) and type(health["data"].get("schema_version")) is int and
                health["data"]["schema_version"] >= 1):
            raise RuntimeError("shared authority health did not return plausible READY data")
        query = subprocess.run(["sc.exe", "queryex", service_name], capture_output=True, text=True, timeout=15)
        match = re.search(r"PID\s*:\s*(\d+)", query.stdout, re.I)
        pid = int(match.group(1)) if match else None
        service_sid = None
        if pid:
            process = win32api.OpenProcess(0x1000, False, pid)
            try:
                process_token = win32security.OpenProcessToken(process, win32security.TOKEN_QUERY)
                service_sid = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(process_token,
                                                                                                     win32security.TokenUser)[0])
                process_token.Close()
            finally:
                process.Close()
        running = query.returncode == 0 and "RUNNING" in query.stdout and pid is not None
        report["observations"]["running_service"] = {"query_exit": query.returncode, "query_output": query.stdout,
            "stderr": query.stderr, "pid": pid, "state_running": running, "token_user_sid": service_sid}
        if not running or service_sid != SYSTEM:
            raise RuntimeError("SCM service state or LocalSystem process token assertion failed")
        report["overall_status"] = "verified_scm_service"
    except Exception as exc:
        report["error"] = type(exc).__name__ + ": " + str(exc)
    finally:
        if service_installed:
            try:
                win32serviceutil.StopService(service_name)
                deadline = time.monotonic() + 30
                stopped = False
                while time.monotonic() < deadline:
                    q = subprocess.run(["sc.exe", "query", service_name], capture_output=True, text=True, timeout=10)
                    if "STOPPED" in q.stdout:
                        stopped = True
                        report["observations"]["stop_query"] = q.stdout
                        break
                    time.sleep(0.25)
                report["observations"]["service_stopped"] = stopped
                if not stopped:
                    report["overall_status"] = "failed"
                    report.setdefault("error", "service did not reach STOPPED")
            except Exception as exc:
                report["observations"]["stop_error"] = repr(exc)
                report["overall_status"] = "failed"
            try:
                win32serviceutil.RemoveService(service_name)
                report["cleanup"]["service_deleted"] = True
            except Exception as exc:
                report["cleanup"]["service_delete_error"] = repr(exc)
                report["overall_status"] = "failed"
        try:
            run_task(task_name + "C", Path(sys.executable), helper, root, "cleanup", root / "cleanup.json",
                     admin_sid, report["observations"])
            report["cleanup"]["data_removed"] = not (root / "data").exists()
        except Exception as exc:
            report["cleanup"]["data_cleanup_error"] = repr(exc)
            report["overall_status"] = "failed"
        try:
            pth.unlink(missing_ok=True)
            report["cleanup"]["pth_removed"] = not pth.exists()
        except Exception as exc:
            report["cleanup"]["pth_cleanup_error"] = repr(exc)
            report["overall_status"] = "failed"
        try:
            shutil.rmtree(root)
            report["cleanup"]["root_removed"] = not root.exists()
        except Exception as exc:
            report["cleanup"]["root_cleanup_error"] = repr(exc)
            report["overall_status"] = "failed"
    write_report(args.output, report)
    print(json.dumps(report, indent=2))
    return 0 if report["overall_status"] == "verified_scm_service" else 1


if __name__ == "__main__":
    raise SystemExit(main())
