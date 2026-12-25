#!/usr/bin/env python3
"""Native Windows shared-daemon full governed lifecycle proof."""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "engineering-gate.windows-w6-lifecycle-proof.v1"
SYSTEM = "S-1-5-18"

BUILDER_CLIENT = r'''import json, sys, uuid
from pathlib import Path
from engineering_gate_daemon.ipc import request
from engineering_gate_platform.windows import WindowsAuthorityPlatform
op, payload_path, marker, socket_path = sys.argv[1:]
try:
    payload = json.loads(Path(payload_path).read_text(encoding="utf-8"))
    result = request(socket_path, operation=op, payload=payload, request_id=uuid.uuid4().hex,
                     platform=WindowsAuthorityPlatform())
    data = {"ok": True, "response": result}
except BaseException as exc:
    data = {"ok": False, "error_type": type(exc).__name__, "error": str(exc)[:500]}
Path(marker).write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
'''

DAEMON_BOOTSTRAP = r'''import threading, time, sys
from pathlib import Path
from engineering_gate_daemon.paths import DaemonPaths
from engineering_gate_daemon.service import Daemon
stop = threading.Event()
def watch():
    marker = Path(sys.argv[3])
    while not stop.is_set():
        if marker.exists(): stop.set(); return
        time.sleep(.1)
threading.Thread(target=watch, daemon=True).start()
Daemon(DaemonPaths(Path(sys.argv[1]), Path(sys.argv[2]))).run(stop_event=stop)
'''

WORKER_BOOTSTRAP = r'''import sys, traceback
from pathlib import Path
log = Path(sys.argv[1])
try:
    log.write_text("worker bootstrap starting\n", encoding="utf-8")
    from engineering_gate_windows.execution_worker import main
    main(sys.argv[2:])
except BaseException:
    try:
        with log.open("a", encoding="utf-8") as stream:
            stream.write(traceback.format_exc()[-6000:])
    except Exception: pass
    raise
'''


def write_report(path: Path, report: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def acl(path: Path, grants, recursive=False):
    command = ["icacls", str(path)]
    if not recursive:
        command += ["/inheritance:r"]
    for sid, rights in grants:
        command += ["/grant:r", f"*{sid}:(OI)(CI){rights}"]
    if recursive:
        command += ["/T", "/C", "/Q"]
    result = subprocess.run(command, capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError(f"icacls failed for {path}: {result.stdout} {result.stderr}")


def run_client(k, helper, runtime, sid_ptr, code, workspace, op, payload, socket_path, timeout=35):
    output_dir = helper.parents[2] / "builder-output"
    input_path = output_dir / (uuid.uuid4().hex + ".request.json")
    marker = output_dir / (uuid.uuid4().hex + ".result.json")
    input_path.write_text(json.dumps(payload), encoding="utf-8")
    command = [str(runtime / "python.exe"), str(helper), op, str(input_path), str(marker), str(socket_path)]
    proc = __import__("windows_w1_w2_proof").start_appcontainer(
        k, command[0], sid_ptr, command[1:], code, restricted=True)
    try:
        code_value = __import__("windows_w1_w2_proof").wait_process(k, proc, timeout)
        if code_value != 0 or not marker.is_file():
            raise RuntimeError(f"AppContainer IPC client failed for {op}: exit={code_value}")
        value = json.loads(marker.read_text(encoding="utf-8"))
        if not value.get("ok"):
            raise RuntimeError(f"AppContainer IPC {op} failed: {value}")
        return value["response"]
    finally:
        __import__("windows_w1_w2_proof").close_process(k, proc)
        input_path.unlink(missing_ok=True)
        marker.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("artifacts/w6-lifecycle-evidence.json"))
    args = parser.parse_args()
    report = {"schema": SCHEMA, "started_at": datetime.now(timezone.utc).isoformat(),
              "overall_status": "failed", "environment": {"platform": platform.platform(),
              "python": sys.version, "native_windows": os.name == "nt"},
              "observations": {"steps": []}, "errors": [],
              "cleanup": {"daemon_stopped": False, "worker_stopped": False,
                          "profiles_deleted": [], "root_removed": False}}
    if os.name != "nt":
        report["errors"].append("Native Windows Python is required; WSL is unsupported.")
        write_report(args.output, report)
        return 2

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engineering-gate"))

    import win32api
    import win32security
    from engineering_gate_daemon.config import write_config
    from engineering_gate_daemon.paths import DaemonPaths
    from engineering_gate_platform.windows import WindowsAuthorityPlatform
    from engineering_gate_core.models import (AcceptanceCriterion, Evidence, EvidenceProvenance,
                                               InspectionEvidenceRef, NormalizedOperation, OperationKind,
                                               Plan, RequesterIdentity, VerificationCommand)
    from engineering_gate_core.governance_policy import RiskLevel
    from engineering_gate_core.state_store import StateStore
    from engineering_gate_core.workflow import Event, capture_workspace_identity, new_task

    helper_module = __import__("windows_w1_w2_proof")
    k, adv, userenv, wt = helper_module.win()
    userenv.CreateAppContainerProfile.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.LPCWSTR, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    userenv.CreateAppContainerProfile.restype = ctypes.c_long
    userenv.DeleteAppContainerProfile.argtypes = [wt.LPCWSTR]
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.LPWSTR)]
    k.LocalFree.argtypes = [ctypes.c_void_p]
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    admin_sid = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(token, win32security.TokenUser)[0])
    token.Close()
    if not ctypes.windll.shell32.IsUserAnAdmin():
        report["errors"].append("An elevated administrator identity is required.")
        write_report(args.output, report)
        return 2

    root = Path(tempfile.mkdtemp(prefix="engineering-gate-w6-", dir="C:/"))
    profiles, processes = {}, {}
    try:
        for role in ("builder", "worker", "verifier"):
            name = "EngineeringGate.W6." + role + "." + uuid.uuid4().hex
            ptr, sid = helper_module.appcontainer(userenv, adv, k, wt, name)
            profiles[role] = (name, ptr, sid)
            report.setdefault("assigned_sids", {})[role] = sid
        report["assigned_sids"]["admin"] = admin_sid

        runtime = root / "runtime"
        shutil.copytree(Path(sys.base_prefix), runtime, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        site = runtime / "Lib" / "site-packages"
        try:
            import site as site_module
            user_site = Path(site_module.getusersitepackages())
            for package in ("win32", "win32com", "win32comext", "pythonwin", "pywin32_system32", "cryptography", "cffi", "pycparser"):
                source, target = user_site / package, site / package
                if source.is_dir() and not target.exists(): shutil.copytree(source, target, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            for pattern in ("pywin32.pth", "_cffi_backend*.pyd"):
                for source in user_site.glob(pattern):
                    if source.is_file() and not (site / source.name).exists(): shutil.copy2(source, site / source.name)
        except Exception as exc:
            report["observations"].setdefault("package_copy_notes", []).append(repr(exc)[:180])

        code = root / "code" / "engineering-gate"
        code.parent.mkdir(parents=True)
        shutil.copytree(Path(__file__).resolve().parents[1] / "engineering-gate", code,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        helper = code / "builder_client.py"
        helper.write_text(BUILDER_CLIENT, encoding="utf-8")
        worker_bootstrap = code / "worker_bootstrap.py"
        worker_bootstrap.write_text(WORKER_BOOTSTRAP, encoding="utf-8")
        workspace = root / "workspace"
        (workspace / "src").mkdir(parents=True)
        (workspace / "tests").mkdir()
        (workspace / "src" / "out.txt").write_text("initial\n", encoding="utf-8")
        (workspace / "tests" / "__init__.py").write_text("", encoding="utf-8")
        fixture = workspace / "tests" / "test_acceptance.py"
        fixture.write_text('import unittest\nfrom pathlib import Path\nclass Acceptance(unittest.TestCase):\n def test_output(self): self.assertEqual(Path("src/out.txt").read_text(), "approved w6 lifecycle")\n', encoding="utf-8")
        paths = DaemonPaths(root / "data", root / "socket")
        authority = WindowsAuthorityPlatform()
        admin_identity = authority.identity_from_actor(admin_sid)
        for path in (paths.data_dir, paths.socket_dir):
            path.mkdir(parents=True, exist_ok=True)
            authority.ensure_private_dir(path, identity=admin_identity, mode=0o700)
        write_config(paths, approver_uids=[admin_sid], builder_uids=[profiles["builder"][2]],
                     policy_version="w6-lifecycle", required_for=[level.value for level in RiskLevel])

        worker_state = root / "worker-state"
        worker_state.mkdir()
        share = root / "share"
        share.mkdir()
        (root / "builder-output").mkdir()
        role_rx = [(profiles[r][2], "RX") for r in ("builder", "worker", "verifier")]
        acl(root, [(admin_sid, "F"), (SYSTEM, "F")] + role_rx)
        acl(paths.data_dir, [(admin_sid, "F"), (SYSTEM, "F")])
        acl(paths.socket_dir, [(admin_sid, "F"), (SYSTEM, "F"), (profiles["builder"][2], "RX")])
        acl(workspace, [(admin_sid, "F"), (SYSTEM, "F"), (profiles["builder"][2], "RX"), (profiles["worker"][2], "M")], recursive=True)
        acl(worker_state, [(admin_sid, "F"), (SYSTEM, "F"), (profiles["worker"][2], "M")])
        acl(root / "builder-output", [(admin_sid, "F"), (SYSTEM, "F"), (profiles["builder"][2], "M")])
        acl(runtime, [(admin_sid, "F"), (SYSTEM, "F")] + role_rx, recursive=True)
        acl(code, [(admin_sid, "F"), (SYSTEM, "F")] + role_rx, recursive=True)
        acl(share, [(admin_sid, "F"), (SYSTEM, "F"), (profiles["worker"][2], "RX")])

        os.environ.update({"EG_AUTHORITY_SERVICE_SID": admin_sid,
                           "EG_EXECUTION_WORKER_SID": profiles["worker"][2],
                           "EG_VERIFIER_SID": profiles["verifier"][2],
                           "EG_VERIFIER_RUNTIME": str(runtime), "EG_VERIFIER_CODE": str(code)})
        env = dict(os.environ, PYTHONPATH=str(code))
        daemon_script = root / "daemon_bootstrap.py"
        daemon_script.write_text(DAEMON_BOOTSTRAP, encoding="utf-8")
        daemon_log = (root / "daemon.log").open("w", encoding="utf-8")
        stop_marker = root / "stop-daemon"
        processes["daemon"] = subprocess.Popen([str(runtime / "python.exe"), str(daemon_script), str(paths.data_dir), str(paths.socket_dir), str(stop_marker)],
                                                cwd=code, env=env, stdout=daemon_log, stderr=subprocess.STDOUT)
        daemon_log.close()
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and (not paths.runtime_json.exists() or not paths.daemon_public_key.exists()):
            if processes["daemon"].poll() is not None: raise RuntimeError("daemon exited before readiness")
            time.sleep(.2)
        if not paths.daemon_public_key.is_file(): raise TimeoutError("daemon public key did not appear")
        public_key = share / "daemon-authorization.pub"
        public_key.write_text(paths.daemon_public_key.read_bytes().hex(), encoding="ascii")
        report["observations"]["daemon_ready"] = True

        # Seed state through the real core StateStore and workflow, as in Phase 6.
        store = StateStore(paths.state)
        task = new_task("w6-lifecycle-task", "write src/out.txt", RequesterIdentity("builder"))
        store.create(task)
        store.transition(task.task_id, Event.INSPECTION_RECORDED, InspectionEvidenceRef("inspect", "workspace inspected"))
        store.transition(task.task_id, Event.ANALYSIS_RECORDED, Evidence("analysis", "single low-risk output"))
        plan = Plan("write src/out.txt", (NormalizedOperation(OperationKind.WRITE, "src/out.txt", "write approved w6 lifecycle"),),
                    (AcceptanceCriterion("out", "output written", "read output"),), ("verify output",),
                    workspace_root=str(workspace), workspace_identity=capture_workspace_identity(str(workspace)),
                    verification_commands=(VerificationCommand((str(runtime / "python.exe"), "-m", "unittest", "-v",
                                                               "tests.test_acceptance.Acceptance.test_output"), ("out",), 30, 8192),))
        store.transition(task.task_id, Event.PLAN_RECORDED, plan)
        store.transition(task.task_id, Event.BLAST_RADIUS_RECORDED,
                         Evidence("blast", "one output file", provenance=EvidenceProvenance.GATE_OBSERVED))
        current = store.load("w6-lifecycle-task")
        binding = {"task_id": "w6-lifecycle-task", "plan_revision": int(current.revision), "plan_digest": str(current.plan_digest)}

        # Worker must be a persistent AppContainer process and connect via the daemon-created worker pipe.
        # Public key is copied to the worker-readable share before launch.
        worker_args = [str(worker_bootstrap), str(worker_state / "worker-bootstrap.log"),
                       "--worker-pipe",
                       str(authority.endpoint(paths.worker_socket)), "--workspace", str(workspace),
                       "--public-key", str(public_key), "--replay-ledger", str(worker_state / "ledger.sqlite3"),
                       "--allowed-authority-sid", admin_sid, "--worker-sid", profiles["worker"][2]]
        processes["worker"] = helper_module.start_appcontainer(
            k, runtime / "python.exe", profiles["worker"][1], worker_args, code, restricted=True)
        time.sleep(.75)
        exit_code = ctypes.c_ulong()
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        kernel32.GetExitCodeProcess.restype = ctypes.c_int
        kernel32.GetExitCodeProcess(ctypes.c_void_p(int(processes["worker"].hProcess)), ctypes.byref(exit_code))
        report["observations"]["worker_exit_code_after_start"] = exit_code.value
        report["observations"]["worker_pid"] = int(processes["worker"].dwProcessId)
        report["observations"]["worker_sid"] = profiles["worker"][2]
        report["observations"]["worker_started"] = True

        def admin_call(operation, payload):
            response = __import__("engineering_gate_daemon.ipc", fromlist=["request"]).request(
                paths.socket, operation=operation, payload=payload, request_id=uuid.uuid4().hex, platform=authority)
            if not response.get("ok"): raise RuntimeError(f"admin {operation} failed: {response}")
            report["observations"]["steps"].append(operation)
            return response["data"]

        def builder_call(operation, payload):
            response = run_client(k, helper, runtime, profiles["builder"][1], code, workspace,
                                  operation, payload, str(paths.socket))
            if not response.get("ok"): raise RuntimeError(f"builder {operation} failed: {response}")
            report["observations"]["steps"].append(operation)
            return response["data"]

        admin_call("task.assign_owner", {"task_id": "w6-lifecycle-task", "owner_uid": profiles["builder"][2]})
        builder_call("review.plan", binding)
        requested = builder_call("approval.request", binding)
        approval = {**binding, "approval_request_id": requested["request_id"]}
        decided = admin_call("approval.decide", {**approval, "decision": "approve"})
        consumed = builder_call("approval.consume", {**approval, "receipt_id": decided["receipt_id"]})
        builder_call("verification.freeze", binding)
        builder_call("execution.apply", {**approval, "operation_kind": "write", "target": "src/out.txt", "content": "approved w6 lifecycle"})
        verified = builder_call("verification.run", binding)
        if not verified.get("accepted"): raise AssertionError(f"verification did not accept: {verified}")
        report["observations"]["verification_result"] = verified
        report["observations"]["verifier_sid"] = profiles["verifier"][2]
        builder_call("review.result", binding)
        handoff = builder_call("handoff.record", binding)
        duplicate = __import__("engineering_gate_daemon.ipc", fromlist=["request"]).request(
            paths.socket, operation="handoff.record", payload=binding, request_id=uuid.uuid4().hex, platform=authority)
        if duplicate.get("ok"): raise AssertionError("duplicate handoff was unexpectedly accepted")
        report["observations"]["duplicate_handoff_rejected"] = True
        final = store.load("w6-lifecycle-task")
        if final.state.value != "completed": raise AssertionError(f"final task state is {final.state.value}")
        if (workspace / "src" / "out.txt").read_text(encoding="utf-8") != "approved w6 lifecycle": raise AssertionError("workspace target content mismatch")
        if not handoff or not final.handoff: raise AssertionError("handoff artifact missing")
        if not final.result_review or not final.verification: raise AssertionError("review or verification evidence missing")
        report["observations"].update({"final_state": final.state.value, "handoff": handoff,
                                      "verification_accepted": True, "review_evidence": True,
                                      "workspace_content": "approved w6 lifecycle", "approval_consumed": bool(consumed)})
        try:
            report["observations"]["worker_log_tail"] = (worker_state / "worker-bootstrap.log").read_text(
                encoding="utf-8", errors="replace")[-2000:]
        except Exception as exc:
            report["observations"]["worker_log_error"] = repr(exc)
    except BaseException as exc:
        report["errors"].append(type(exc).__name__ + ": " + str(exc)[:1000])
        report["observations"]["traceback"] = __import__("traceback").format_exc()[-5000:]
    finally:
        for name in ("worker", "daemon"):
            proc = processes.get(name)
            if proc is None: continue
            try:
                if name == "worker":
                    k.TerminateProcess(proc.hProcess, 0)
                    helper_module.wait_process(k, proc, 10)
                    helper_module.close_process(k, proc)
                else:
                    stop_marker.write_text("stop", encoding="ascii")
                    proc.wait(timeout=20)
                report["cleanup"][name + "_stopped"] = True
            except Exception as exc:
                report["errors"].append(f"{name} cleanup failed: {exc!r}")
                try:
                    if name == "daemon": proc.kill(); proc.wait(timeout=5)
                    else: k.TerminateProcess(proc.hProcess, 0xDEAD); helper_module.close_process(k, proc)
                except Exception: pass
        for name, ptr, sid in profiles.values():
            try:
                k.LocalFree(ptr)
                result = userenv.DeleteAppContainerProfile(name)
                if result != 0: raise RuntimeError(f"HRESULT 0x{result & 0xffffffff:08x}")
                report["cleanup"]["profiles_deleted"].append(name)
            except Exception as exc:
                report["errors"].append(f"profile cleanup failed: {exc!r}")
        try:
            if report["errors"]:
                try:
                    report["observations"]["daemon_log_tail"] = (root / "daemon.log").read_text(encoding="utf-8", errors="replace")[-4000:]
                except Exception as exc:
                    report["observations"]["daemon_log_error"] = repr(exc)
                try:
                    worker_log = root / "worker-state" / "worker-bootstrap.log"
                    if worker_log.exists():
                        report["observations"]["worker_log_tail"] = worker_log.read_text(encoding="utf-8", errors="replace")[-4000:]
                except Exception as exc:
                    report["observations"]["worker_log_error"] = repr(exc)
            shutil.rmtree(root)
            report["cleanup"]["root_removed"] = not root.exists()
        except Exception as exc:
            report["errors"].append(f"root cleanup failed: {exc!r}")
        if report["errors"]:
            report["overall_status"] = "failed"
        elif (report["cleanup"]["daemon_stopped"] and report["cleanup"]["worker_stopped"] and
              report["cleanup"]["root_removed"] and len(report["cleanup"]["profiles_deleted"]) == 3):
            report["overall_status"] = "verified_w6_lifecycle"
        else:
            report["errors"].append("cleanup did not fully complete")
    write_report(args.output, report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["overall_status"] == "verified_w6_lifecycle" else 1


if __name__ == "__main__":
    raise SystemExit(main())
