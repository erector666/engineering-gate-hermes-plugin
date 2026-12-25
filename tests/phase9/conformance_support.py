"""Shared real-daemon fixture for Phase 9 harness conformance and Claude Code E2E."""
from __future__ import annotations
import json, os, pwd, shutil, subprocess, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SERVICE = pwd.getpwnam("engineering-gate")
WORKER = pwd.getpwnam("engineering-gate-worker")
VERIFIER = pwd.getpwnam("engineering-gate-verifier")
NOBODY = pwd.getpwnam("nobody")
PYTHON = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else __import__("sys").executable

from engineering_gate_daemon.paths import DaemonPaths
from engineering_gate_daemon.provision import provision, provision_protected_workspace
from engineering_gate_daemon.ipc import request


def drop(uid, gid, groups=()):
    def run():
        os.setgroups(list(groups)); os.setgid(gid); os.setuid(uid)
    return run


def child(env, uid, gid, operation, payload, socket_path, groups=()):
    code = ("import json,sys; from engineering_gate_daemon.ipc import request; "
            "print(json.dumps(request(sys.argv[1], operation=sys.argv[2], "
            "payload=json.loads(sys.argv[3]), request_id=sys.argv[4])))")
    p = subprocess.run([PYTHON, "-c", code, str(socket_path), operation, json.dumps(payload), f"p9-{operation}"],
                       env=env, preexec_fn=drop(uid, gid, groups), capture_output=True, text=True, timeout=20)
    if p.returncode != 0:
        raise RuntimeError(p.stderr[-2000:])
    return json.loads(p.stdout)


class DaemonStack:
    def __init__(self, root=None):
        self.root = Path(root) if root else Path(tempfile.mkdtemp(prefix="eg-phase9-", dir="/dev/shm" if Path("/dev/shm").is_dir() else None))
        os.chmod(self.root, 0o755)
        self.workspace = self.root / "workspace"
        (self.workspace / "src").mkdir(parents=True, mode=0o755)
        (self.workspace / "src" / "out.txt").write_text("old")
        (self.workspace / "tests").mkdir()
        (self.workspace / "tests" / "__init__.py").write_text("")
        (self.workspace / "tests" / "test_acceptance.py").write_text("import unittest\nfrom pathlib import Path\nclass Acceptance(unittest.TestCase):\n    def test_output(self):\n        self.assertTrue(Path(\"src/out.txt\").is_file())\n")
        self.paths = DaemonPaths(self.root / "data")
        provision(self.paths, approver_uids=[0], builder_uids=[NOBODY.pw_uid],
                  policy_version="phase9-conformance", required_for=None)
        provision_protected_workspace(self.workspace, builder_uid=NOBODY.pw_uid)
        self.repo = self.root / "repo"
        shutil.copytree(ROOT / "engineering-gate", self.repo / "engineering-gate",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        self.env = dict(os.environ, PYTHONPATH=str(self.repo / "engineering-gate"))
        self.worker_proc = subprocess.Popen([PYTHON, "-m", "engineering_gate_worker.execution_worker",
                                      "--socket", str(self.paths.worker_socket),
                                      "--public-key", str(self.paths.worker_socket_dir / "daemon-authorization.pub"),
                                      "--workspace", str(self.workspace), "--daemon-uid", str(SERVICE.pw_uid)],
                                     env=self.env, preexec_fn=drop(WORKER.pw_uid, WORKER.pw_gid),
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not self.paths.worker_socket.exists() and self.worker_proc.poll() is None:
            time.sleep(0.025)
        if not self.paths.worker_socket.exists():
            raise RuntimeError("execution worker failed to start")
        self.verifier_proc = subprocess.Popen([PYTHON, "-m", "engineering_gate_verification.cli",
                                        "--socket", str(self.paths.verifier_socket),
                                        "--supervisor-uid", str(SERVICE.pw_uid)],
                                       env=self.env, preexec_fn=drop(VERIFIER.pw_uid, VERIFIER.pw_gid),
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not self.paths.verifier_socket.exists() and self.verifier_proc.poll() is None:
            time.sleep(0.025)
        if not self.paths.verifier_socket.exists():
            raise RuntimeError("verification worker failed to start")
        self.proc = subprocess.Popen([PYTHON, "-m", "engineering_gate_daemon.cli", "run",
                                      "--data-dir", str(self.paths.data_dir), "--socket-dir", str(self.paths.socket_dir)],
                                     env=self.env, preexec_fn=drop(SERVICE.pw_uid, SERVICE.pw_gid),
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if self.paths.runtime_json.exists() or self.proc.poll() is not None:
                break
            time.sleep(0.025)
        if self.proc.poll() is not None or not self.paths.socket.exists():
            diag = (self.proc.stderr.read().decode(errors="replace")[-2000:] if self.proc.poll() is not None else "daemon did not initialize within bounded 60s readiness window")
            raise RuntimeError("daemon failed to start: " + diag)
        health = request(self.paths.socket, operation="health", payload={}, request_id="p9-health")
        self.fingerprint = health["data"]["daemon_key_fingerprint"]

    def close(self):
        for process in (getattr(self, "proc", None), getattr(self, "worker_proc", None), getattr(self, "verifier_proc", None)):
            if process is not None and process.poll() is None:
                process.terminate()
                try: process.wait(timeout=5)
                except subprocess.TimeoutExpired: process.kill(); process.wait()
        shutil.rmtree(self.root, ignore_errors=True)

    def __enter__(self): return self
    def __exit__(self, *exc): self.close()

    def seed_approval_task(self, task_id, *, target="src/out.txt"):
        script = r'''
import json, sys
from engineering_gate_core.models import AcceptanceCriterion, ApprovalRequest, Evidence, InspectionEvidenceRef, NormalizedOperation, OperationKind, Plan, PlanReview, RequesterIdentity, ReviewVerdict, VerificationCommand
from engineering_gate_core.workflow import Event, capture_workspace_identity, new_task
from engineering_gate_core.state_store import StateStore
state_path, workspace, tid, target = sys.argv[1:5]
s = StateStore(state_path)
s.create(new_task(tid, "phase9 conformance task", RequesterIdentity("phase9-builder")))
s.transition(tid, Event.INSPECTION_RECORDED, InspectionEvidenceRef("i", "ok"))
s.transition(tid, Event.ANALYSIS_RECORDED, Evidence("a", "ok"))
plan = Plan("phase9 conformance task", (NormalizedOperation(OperationKind.WRITE, target, "approved conformance target"),),
            (AcceptanceCriterion("c1", "task", "write accepted"),), ("verify",), workspace_root=workspace,
            workspace_identity=capture_workspace_identity(workspace),
            verification_commands=(VerificationCommand(("/usr/bin/python3", "-m", "unittest", "-v", "tests.test_acceptance.Acceptance.test_output"), ("c1",), 10, 4096),))
s.transition(tid, Event.PLAN_RECORDED, plan)
s.transition(tid, Event.BLAST_RADIUS_RECORDED, Evidence("b", "one target"))
s.transition(tid, Event.PLAN_REVIEW_PASSED, PlanReview(ReviewVerdict.APPROVED, ("deterministic",)))
t = s.load(tid)
req = ApprovalRequest(tid, t.revision, t.plan_digest, f"p9-request-{tid}")
s.transition(tid, Event.APPROVAL_REQUESTED, req)
t = s.load(tid)
print(json.dumps({"task_id": tid, "plan_revision": int(t.revision), "plan_digest": str(t.plan_digest), "approval_request_id": req.request_id}))
'''
        p = subprocess.run([PYTHON, "-c", script, str(self.paths.state), str(self.workspace), task_id, target],
                           env=self.env, preexec_fn=drop(SERVICE.pw_uid, SERVICE.pw_gid, [SERVICE.pw_gid]),
                           capture_output=True, text=True, timeout=30)
        if p.returncode != 0: raise RuntimeError(p.stderr[-2000:])
        binding = json.loads(p.stdout)
        owned = child(self.env, 0, 0, "task.assign_owner",
                      {"task_id": binding["task_id"], "owner_uid": NOBODY.pw_uid}, self.paths.socket)
        if not owned.get("ok"): raise RuntimeError(f"owner assignment failed: {owned}")
        return binding

    def approve_and_consume(self, binding):
        approved = child(self.env, 0, 0, "approval.decide", {**binding, "decision": "approve"}, self.paths.socket)
        if not approved.get("ok"): raise RuntimeError(f"approval failed: {approved}")
        receipt = approved["data"]["receipt_id"]
        consumed = child(self.env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.consume",
                         {**binding, "receipt_id": receipt}, self.paths.socket, [SERVICE.pw_gid])
        if not consumed.get("ok"): raise RuntimeError(f"consume failed: {consumed}")
        return receipt

    def call_thin_write(self, binding, *, path, content):
        script = r'''
import json, sys
from adapters.thin import ThinHarnessAdapter
socket_path, fingerprint, tid, rev, digest, reqid, path, content = sys.argv[1:9]
try:
    result = ThinHarnessAdapter(socket_path, expected_fingerprint=fingerprint).write_file(
        {"path": path, "content": content}, task_id=tid, plan_revision=int(rev), plan_digest=digest, approval_request_id=reqid)
    print(json.dumps({"threw": False, "response": result}))
except Exception as exc:
    print(json.dumps({"threw": True, "type": type(exc).__name__, "message": str(exc)}))
'''
        p = subprocess.run([PYTHON, "-c", script, str(self.paths.socket), self.fingerprint,
                            binding["task_id"], str(binding["plan_revision"]), binding["plan_digest"],
                            binding["approval_request_id"], path, content],
                           env=self.env, preexec_fn=drop(NOBODY.pw_uid, NOBODY.pw_gid, [SERVICE.pw_gid]),
                           capture_output=True, text=True, timeout=20)
        if p.returncode != 0: raise RuntimeError(p.stderr[-2000:])
        return json.loads(p.stdout)

    def exhaust_model_budget(self, binding):
        script = r'''
import sys
from engineering_gate_core.governance_policy import RiskLevel
from engineering_gate_core.operations_policy import OperationalPolicy
from engineering_gate_daemon.operations_store import OperationsStore
path, tid, rev, digest = sys.argv[1:5]
store = OperationsStore(path)
store.ensure_task(tid, int(rev), digest, RiskLevel.MEDIUM, OperationalPolicy().budget_for(RiskLevel.MEDIUM))
store.record_usage(tid, model_calls=1000)
store.db.close()
'''
        p = subprocess.run([PYTHON, "-c", script, str(self.paths.operations), binding["task_id"],
                            str(binding["plan_revision"]), binding["plan_digest"]],
                           env=self.env, preexec_fn=drop(SERVICE.pw_uid, SERVICE.pw_gid, [SERVICE.pw_gid]),
                           capture_output=True, text=True, timeout=30)
        if p.returncode != 0: raise RuntimeError(p.stderr[-2000:])
