#!/usr/bin/env python3
"""Run a real governed daemon/worker/verifier session and project it to the dashboard.

This is a disposable local demonstration: one real task is seeded at plan-review
passed, then approved, consumed, executed and verified through daemon IPC. The
dashboard indexer runs as the configured oversight UID and reads the real
daemon; the dashboard server is then launched for screenshot capture.
"""
from __future__ import annotations
import json, os, pwd, shutil, subprocess, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))
from engineering_gate_daemon.paths import DaemonPaths
from engineering_gate_daemon.provision import provision, provision_protected_workspace
from engineering_gate_daemon.ipc import request
from engineering_gate_daemon.config import config_payload
from engineering_gate_core.governance_policy import RiskLevel

SERVICE = pwd.getpwnam("engineering-gate")
NOBODY = pwd.getpwnam("nobody")
WORKER = pwd.getpwnam("engineering-gate-worker")
VERIFIER = pwd.getpwnam("engineering-gate-verifier")
DAEMON_UID = pwd.getpwnam("daemon").pw_uid
PYTHON = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable


def drop(uid, gid, groups=()):
    def run():
        os.setgroups(list(groups)); os.setgid(gid); os.setuid(uid)
    return run


def child(env, uid, gid, operation, payload, socket_path, groups=()):
    code = ("import json,sys; from engineering_gate_daemon.ipc import request; "
            "print(json.dumps(request(sys.argv[1], operation=sys.argv[2], "
            "payload=json.loads(sys.argv[3]), request_id=sys.argv[4])))")
    p = subprocess.run([PYTHON, "-c", code, str(socket_path), operation, json.dumps(payload), f"dash-{operation}"],
                       env=env, preexec_fn=drop(uid, gid, groups), capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError(p.stderr[-2000:])
    return json.loads(p.stdout)


def main():
    if os.geteuid() != 0:
        raise SystemExit("requires root")
    root = Path(tempfile.mkdtemp(prefix="eg-dashboard-real-", dir="/tmp")); os.chmod(root, 0o755)
    workspace = root / "workspace"; (workspace / "src").mkdir(parents=True); (workspace / "tests").mkdir()
    (workspace / "src" / "out.txt").write_text("old\n")
    (workspace / "tests" / "__init__.py").write_text("")
    (workspace / "tests" / "test_acceptance.py").write_text(
        "import unittest\nfrom pathlib import Path\nclass Acceptance(unittest.TestCase):\n"
        " def test_output(self): self.assertEqual(Path('src/out.txt').read_text().strip(), 'approved dashboard session')\n")
    paths = DaemonPaths(root / "data")
    provision(paths, approver_uids=[DAEMON_UID], builder_uids=[NOBODY.pw_uid],
              oversight_uids=[0], policy_version="dashboard-real-session", required_for=None)
    provision_protected_workspace(workspace, builder_uid=NOBODY.pw_uid)
    repo = root / "repo"
    shutil.copytree(ROOT / "engineering-gate", repo / "engineering-gate", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    env = dict(os.environ, PYTHONPATH=str(repo / "engineering-gate"))
    procs = []
    try:
        daemon = subprocess.Popen([PYTHON, "-m", "engineering_gate_daemon.cli", "run",
                                   "--data-dir", str(paths.data_dir), "--socket-dir", str(paths.socket_dir)],
                                  env=env, preexec_fn=drop(SERVICE.pw_uid, SERVICE.pw_gid),
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        procs.append(daemon)
        for _ in range(600):
            if paths.socket.exists(): break
            if daemon.poll() is not None: raise RuntimeError("daemon start failed: " + daemon.stderr.read().decode(errors="replace")[-1000:])
            time.sleep(0.05)
        if not paths.socket.exists(): raise RuntimeError("daemon socket did not appear")
        health = request(paths.socket, operation="health", payload={}, request_id="dash-health")
        if not health.get("ok"): raise RuntimeError("health failed: " + json.dumps(health))
        overs_h = request(paths.socket, operation="oversight.read", payload={"view": "lifecycle"}, request_id="dash-oversight-check")
        worker = subprocess.Popen([PYTHON, "-m", "engineering_gate_worker.execution_worker",
            "--socket", str(paths.worker_socket), "--public-key", str(paths.worker_socket_dir / "daemon-authorization.pub"),
            "--workspace", str(workspace), "--daemon-uid", str(SERVICE.pw_uid)], env=env,
            preexec_fn=drop(WORKER.pw_uid, SERVICE.pw_gid), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        procs.append(worker)
        verifier = subprocess.Popen([PYTHON, "-m", "engineering_gate_verification.cli", "--socket", str(paths.verifier_socket),
            "--supervisor-uid", str(SERVICE.pw_uid)], env=env,
            preexec_fn=drop(VERIFIER.pw_uid, SERVICE.pw_gid), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        procs.append(verifier)
        for sock in (paths.worker_socket, paths.verifier_socket):
            for _ in range(600):
                if sock.exists(): break
                if worker.poll() is not None and sock == paths.worker_socket: raise RuntimeError("worker start failed")
                if verifier.poll() is not None and sock == paths.verifier_socket: raise RuntimeError("verifier start failed")
                time.sleep(0.05)
            if not sock.exists(): raise RuntimeError(f"socket did not appear: {sock}")
        seed = r'''
import json, sys
from engineering_gate_core.models import AcceptanceCriterion, ApprovalRequest, Evidence, InspectionEvidenceRef, NormalizedOperation, OperationKind, Plan, PlanReview, RequesterIdentity, ReviewVerdict, VerificationCommand
from engineering_gate_core.workflow import Event, capture_workspace_identity, new_task
from engineering_gate_core.state_store import StateStore
state_path, workspace, tid = sys.argv[1:4]
s = StateStore(state_path)
s.create(new_task(tid, "Real governed dashboard session", RequesterIdentity("dashboard-agent")))
s.transition(tid, Event.INSPECTION_RECORDED, InspectionEvidenceRef("i", "ok"))
s.transition(tid, Event.ANALYSIS_RECORDED, Evidence("a", "ok"))
plan = Plan("Real governed dashboard session", (NormalizedOperation(OperationKind.WRITE, "src/out.txt", "approved dashboard session target"),),
            (AcceptanceCriterion("c1", "out.txt content", "unittest verifies exact content"),), ("verify",), workspace_root=workspace,
            workspace_identity=capture_workspace_identity(workspace),
            verification_commands=(VerificationCommand(("/usr/bin/python3", "-m", "unittest", "-v", "tests.test_acceptance.Acceptance.test_output"), ("c1",), 20, 8192),))
s.transition(tid, Event.PLAN_RECORDED, plan)
s.transition(tid, Event.BLAST_RADIUS_RECORDED, Evidence("b", "one target"))
s.transition(tid, Event.PLAN_REVIEW_PASSED, PlanReview(ReviewVerdict.APPROVED, ("deterministic",)))
t = s.load(tid)
req = ApprovalRequest(tid, t.revision, t.plan_digest, f"dash-request-{tid}")
s.transition(tid, Event.APPROVAL_REQUESTED, req)
t = s.load(tid)
print(json.dumps({"task_id": tid, "plan_revision": int(t.revision), "plan_digest": str(t.plan_digest), "approval_request_id": req.request_id}))
'''
        p = subprocess.run([PYTHON, "-c", seed, str(paths.state), str(workspace), "dashboard-real-task"], env=env,
                           preexec_fn=drop(SERVICE.pw_uid, SERVICE.pw_gid, [SERVICE.pw_gid]), capture_output=True, text=True, timeout=30)
        if p.returncode != 0: raise RuntimeError(p.stderr[-2000:])
        binding = json.loads(p.stdout)
        owned = child(env, DAEMON_UID, DAEMON_UID, "task.assign_owner", {"task_id": binding["task_id"], "owner_uid": NOBODY.pw_uid}, paths.socket, [SERVICE.pw_gid])
        if not owned.get("ok"): raise RuntimeError("owner failed: " + json.dumps(owned))
        approved = child(env, DAEMON_UID, DAEMON_UID, "approval.decide", {**binding, "decision": "approve"}, paths.socket, [SERVICE.pw_gid])
        if not approved.get("ok"): raise RuntimeError("approve failed: " + json.dumps(approved))
        consumed = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.consume", {**binding, "receipt_id": approved["data"]["receipt_id"]}, paths.socket, [SERVICE.pw_gid])
        if not consumed.get("ok"): raise RuntimeError("consume failed: " + json.dumps(consumed))
        applied = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "execution.apply", {**binding, "operation_kind": "write", "target": "src/out.txt", "content": "approved dashboard session"}, paths.socket, [SERVICE.pw_gid])
        if not applied.get("ok"): raise RuntimeError("apply failed: " + json.dumps(applied))
        vbind = {k: binding[k] for k in ("task_id", "plan_revision", "plan_digest")}
        verified = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "verification.run", vbind, paths.socket, [SERVICE.pw_gid])
        if not (verified.get("ok") and verified.get("data", {}).get("accepted") is True): raise RuntimeError("verification failed: " + json.dumps(verified))
        state_proc = subprocess.run([PYTHON, "-c",
            "import json,sys; from engineering_gate_core.state_store import StateStore; t=StateStore(sys.argv[1]).load('dashboard-real-task'); print(json.dumps({'state':t.state.value,'revision':int(t.revision)}))", str(paths.state)],
            env=env, preexec_fn=drop(SERVICE.pw_uid, SERVICE.pw_gid, [SERVICE.pw_gid]), capture_output=True, text=True, timeout=30)
        if state_proc.returncode != 0: raise RuntimeError(state_proc.stderr[-2000:])
        state = json.loads(state_proc.stdout)
        state_dir = root / "dashboard-state"; state_dir.mkdir(); operators = state_dir / "operators.json"
        import hashlib
        token = "real-dashboard-token"
        operators.write_text(json.dumps({"operators": [{"operator_id": "real-operator", "token_sha256": hashlib.sha256(token.encode()).hexdigest(), "task_scopes": ["dashboard-real-task"]}]}))
        indexer = subprocess.Popen([PYTHON, "-m", "engineering_gate_oversight_service.indexer", "--authority-socket", str(paths.socket),
                                    "--state-dir", str(state_dir), "--interval", "3", "--stale-after", "30"], env=env)
        time.sleep(4)
        model = json.loads((state_dir / "read-model.json").read_text())
        report = {"root": str(root), "task_id": binding["task_id"], "state": state, "read_model": model.get("views", {}).get("lifecycle", {}), "token": token, "state_dir": str(state_dir), "authority_socket": str(paths.socket), "verified": verified.get("data"), "oversight_check": overs_h}
        print(json.dumps(report, indent=2, default=str))
        # Keep the dashboard state for screenshot capture; caller controls cleanup.
        indexer.terminate()
        try: indexer.wait(timeout=3)
        except Exception: indexer.kill()
    finally:
        for proc in reversed(procs):
            if proc.poll() is None:
                proc.terminate()
                try: proc.wait(timeout=5)
                except Exception: proc.kill(); proc.wait()


if __name__ == "__main__":
    main()
