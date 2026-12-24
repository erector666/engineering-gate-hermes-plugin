"""Real daemon + separate worker Phase 4 local execution integration."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))

from engineering_gate_daemon.paths import DaemonPaths
from engineering_gate_daemon.provision import provision, provision_protected_workspace, provision_worker_identity, provision_verifier_identity
from engineering_gate_daemon.ipc import request

SERVICE = pwd.getpwnam("engineering-gate")
NOBODY = pwd.getpwnam("nobody")
PYTHON = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable


def _drop(uid, gid, groups=()):
    def run():
        os.setgroups(list(groups))
        os.setgid(gid)
        os.setuid(uid)
    return run


def _child(env, uid, gid, operation, payload, groups=(), socket_path=None):
    code = ("import json,sys; from engineering_gate_daemon.ipc import request; "
            "print(json.dumps(request(sys.argv[1], operation=sys.argv[2], "
            "payload=json.loads(sys.argv[3]), request_id='phase4-child')))")
    result = subprocess.run(
        [PYTHON, "-c", code, str(socket_path), operation, json.dumps(payload)],
        env=env, preexec_fn=_drop(uid, gid, groups), capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.mark.skipif(os.geteuid() != 0, reason="Phase 4 OS boundary tests require root")
def test_real_daemon_and_separate_worker_execute_exact_write(tmp_path):
    provision_worker_identity()
    provision_verifier_identity()
    worker = pwd.getpwnam("engineering-gate-worker")
    verifier = pwd.getpwnam("engineering-gate-verifier")
    root = Path(tempfile.mkdtemp(prefix="eg-phase4-e2e-"))
    os.chmod(root, 0o755)
    workspace = root / "workspace"
    (workspace / "src").mkdir(parents=True)
    (workspace / "src" / "out.txt").write_text("old")
    (workspace / "src" / "keep.txt").write_text("untouched")
    (workspace / "tests" / "__init__.py").parent.mkdir(exist_ok=True)
    (workspace / "tests" / "__init__.py").write_text("")
    (workspace / "tests" / "test_acceptance.py").write_text("import unittest\nfrom pathlib import Path\nclass Acceptance(unittest.TestCase):\n def test_output(self): self.assertEqual(Path('src/out.txt').read_text(), 'hello phase4')\n")
    paths = DaemonPaths(root / "data")
    provision(paths, approver_uids=[0], builder_uids=[NOBODY.pw_uid],
              policy_version="phase4-policy", required_for=None)
    provision_protected_workspace(workspace, builder_uid=NOBODY.pw_uid)
    repo = root / "repo"
    repo.mkdir()
    shutil.copytree(ROOT / "engineering-gate", repo / "engineering-gate")
    env = dict(os.environ, PYTHONPATH=str(repo / "engineering-gate"))
    worker_proc = verifier_proc = daemon_proc = None
    try:
        worker_proc = subprocess.Popen(
            [PYTHON, "-m", "engineering_gate_worker.execution_worker",
             "--socket", str(paths.worker_socket),
             "--public-key", str(paths.worker_socket_dir / "daemon-authorization.pub"),
             "--workspace", str(workspace), "--daemon-uid", str(SERVICE.pw_uid)],
            env=env, preexec_fn=_drop(worker.pw_uid, worker.pw_gid),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        for _ in range(200):
            if paths.worker_socket.exists():
                break
            if worker_proc.poll() is not None:
                break
            time.sleep(0.025)
        assert paths.worker_socket.exists(), worker_proc.stderr.read().decode(errors="replace")
        verifier_proc = subprocess.Popen(
            [PYTHON, "-m", "engineering_gate_verification.cli", "--socket", str(paths.verifier_socket),
             "--supervisor-uid", str(SERVICE.pw_uid)],
            env=env, preexec_fn=_drop(verifier.pw_uid, verifier.pw_gid),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        for _ in range(200):
            if paths.verifier_socket.exists() or verifier_proc.poll() is not None: break
            time.sleep(0.025)
        assert paths.verifier_socket.exists(), verifier_proc.stderr.read().decode(errors="replace")
        daemon_proc = subprocess.Popen(
            [PYTHON, "-m", "engineering_gate_daemon.cli", "run", "--data-dir", str(paths.data_dir)],
            env=env, preexec_fn=_drop(SERVICE.pw_uid, SERVICE.pw_gid),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if paths.runtime_json.exists():
                break
            if daemon_proc.poll() is not None:
                break
            time.sleep(0.025)
        diag = (daemon_proc.stderr.read().decode(errors="replace")[-2000:] if daemon_proc.poll() is not None else "daemon did not initialize within bounded 60s readiness window")
        assert paths.runtime_json.exists(), diag

        # Seed a real lifecycle task as the daemon service identity.
        seed = f'''
import sys
from engineering_gate_core.models import AcceptanceCriterion, ApprovalRequest, Evidence, NormalizedOperation, OperationKind, Plan, PlanReview, RequesterIdentity, ReviewVerdict, VerificationCommand
from engineering_gate_core.workflow import Event, capture_workspace_identity, new_task
from engineering_gate_core.state_store import StateStore
s=StateStore({str(paths.state)!r})
t=new_task("phase4-task", "write exact file", RequesterIdentity("proposer")); s.create(t)
t=s.transition("phase4-task", Event.INSPECTION_RECORDED, __import__("engineering_gate_core.models", fromlist=["InspectionEvidenceRef"]).InspectionEvidenceRef("inspect", "ok"))
t=s.transition("phase4-task", Event.ANALYSIS_RECORDED, Evidence("analysis", "ok"))
plan=Plan("write exact file", (NormalizedOperation(OperationKind.WRITE, "src/out.txt", "write output"),), (AcceptanceCriterion("a", "written", "verify"),), ("verify",), workspace_root={str(workspace)!r}, workspace_identity=capture_workspace_identity({str(workspace)!r}), verification_commands=(VerificationCommand(("/usr/bin/python3", "-m", "unittest", "-v", "tests.test_acceptance.Acceptance.test_output"), ("a",), 10, 4096),))
t=s.transition("phase4-task", Event.PLAN_RECORDED, plan)
t=s.transition("phase4-task", Event.BLAST_RADIUS_RECORDED, Evidence("blast", "one file"))
t=s.transition("phase4-task", Event.PLAN_REVIEW_PASSED, PlanReview(ReviewVerdict.APPROVED, ("ok",)))
req=ApprovalRequest(t.task_id, t.revision, t.plan_digest, "phase4-request")
t=s.transition("phase4-task", Event.APPROVAL_REQUESTED, req)
print(int(t.revision), str(t.plan_digest), req.request_id)
'''
        seeded = subprocess.run(
            [PYTHON, "-c", seed], env=env, preexec_fn=_drop(SERVICE.pw_uid, SERVICE.pw_gid),
            capture_output=True, text=True, timeout=30,
        )
        assert seeded.returncode == 0, seeded.stderr
        revision, digest, request_id = seeded.stdout.strip().split()
        binding = {"task_id": "phase4-task", "plan_revision": int(revision),
                   "plan_digest": digest, "approval_request_id": request_id}
        owned = _child(env, 0, 0, "task.assign_owner", {"task_id": "phase4-task", "owner_uid": NOBODY.pw_uid},
                       socket_path=paths.socket)
        assert owned["ok"] is True, owned
        approved = _child(env, 0, 0, "approval.decide", {**binding, "decision": "approve"},
                          socket_path=paths.socket)
        assert approved["ok"] is True, approved
        receipt_id = approved["data"]["receipt_id"]
        consumed = _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.consume",
                          {**binding, "receipt_id": receipt_id}, groups=[SERVICE.pw_gid],
                          socket_path=paths.socket)
        assert consumed["ok"] is True, consumed

        apply_payload = {**binding, "operation_kind": "write", "target": "src/out.txt", "content": "hello phase4"}
        code = ("import json,sys; from engineering_gate_daemon.ipc import request; "
                "print(json.dumps(request(sys.argv[1], operation=sys.argv[2], "
                "payload=json.loads(sys.argv[3]), request_id='phase4-child')))")
        procs = [subprocess.Popen(
            [PYTHON, "-c", code, str(paths.socket), "execution.apply", json.dumps(apply_payload)],
            env=env, preexec_fn=_drop(NOBODY.pw_uid, NOBODY.pw_gid, [SERVICE.pw_gid]),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) for _ in range(2)]
        responses=[]
        for proc in procs:
            out, err=proc.communicate(timeout=10)
            assert proc.returncode==0, err
            responses.append(json.loads(out))
        assert sum(item["ok"] is True for item in responses)==1, responses
        result=next(item for item in responses if item["ok"] is True)
        assert (workspace / "src" / "out.txt").read_text() == "hello phase4"
        assert (workspace / "src" / "keep.txt").read_text() == "untouched"
        assert (workspace / "src" / "out.txt").stat().st_uid == worker.pw_uid
        assert result["data"]["artifact_digest"] == hashlib.sha256(b"hello phase4").hexdigest()

        verified = _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "verification.run",
                          {key: binding[key] for key in ("task_id", "plan_revision", "plan_digest")},
                          groups=[SERVICE.pw_gid], socket_path=paths.socket)
        assert verified["ok"] is True, verified
        assert verified["data"]["accepted"] is True, verified
        frozen, snapshot, manifest = __import__("engineering_gate_verification.frozen", fromlist=["FrozenStore"]).FrozenStore(paths.verification).get("phase4-task", int(revision), digest)
        assert snapshot and manifest and manifest["digest"] == verified["data"]["manifest_digest"]
        assert stat.S_IMODE(Path(snapshot["path"]).stat().st_mode) == 0o550
        assert stat.S_IMODE(Path(snapshot["path"]).parent.stat().st_mode) == 0o750
        assert all(stat.S_IMODE(p.stat().st_mode) in (0o440, 0o550) for p in Path(snapshot["path"]).rglob("*"))
        check_state = f"from engineering_gate_core.state_store import StateStore; from engineering_gate_core.models import TaskState; assert StateStore({str(paths.state)!r}).load('phase4-task').state is TaskState.VERIFYING"
        checked = subprocess.run([PYTHON, "-c", check_state], env=env, preexec_fn=_drop(SERVICE.pw_uid, SERVICE.pw_gid), capture_output=True, text=True)
        assert checked.returncode == 0, checked.stderr
        evidence_check = f"import sqlite3; c=sqlite3.connect({str(paths.verification)!r}); r=c.execute('select accepted,manifest from evidence').fetchall(); assert len(r)==1 and r[0][0]==1 and 'snapshot_tree_digest' in r[0][1]; c.execute('delete from evidence')"
        blocked_delete = subprocess.run([PYTHON, "-c", evidence_check], env=env, preexec_fn=_drop(SERVICE.pw_uid, SERVICE.pw_gid), capture_output=True, text=True)
        assert blocked_delete.returncode != 0

        # Replay is denied and cannot rewrite.
        (workspace / "src" / "out.txt").write_text("external-change")
        replay = _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "execution.apply", apply_payload,
                        groups=[SERVICE.pw_gid], socket_path=paths.socket)
        assert replay["ok"] is False
        assert (workspace / "src" / "out.txt").read_text() == "external-change"

        # Builder can read but cannot write; daemon/worker isolation.
        script_write = f"from pathlib import Path; Path({str(workspace / 'src' / 'out.txt')!r}).write_text('bad')"
        for account in (NOBODY, SERVICE):
            denied = subprocess.run([PYTHON, "-c", script_write], preexec_fn=_drop(account.pw_uid, account.pw_gid),
                                    capture_output=True, text=True, timeout=10)
            assert denied.returncode != 0
        read = subprocess.run(
            [PYTHON, "-c", f"from pathlib import Path; assert Path({str(workspace / 'src' / 'out.txt')!r}).read_text() == 'external-change'"],
            preexec_fn=_drop(NOBODY.pw_uid, NOBODY.pw_gid), capture_output=True, text=True, timeout=10,
        )
        assert read.returncode == 0, read.stderr
        for protected in (paths.state, paths.approvals, paths.config, paths.daemon_private_key):
            denied = subprocess.run(
                [PYTHON, "-c", f"from pathlib import Path; Path({str(protected)!r}).read_bytes()"],
                preexec_fn=_drop(worker.pw_uid, worker.pw_gid), capture_output=True, text=True, timeout=10,
            )
            assert denied.returncode != 0, (protected, denied.stdout, denied.stderr)
    finally:
        for proc in (daemon_proc, worker_proc, verifier_proc):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        shutil.rmtree(root, ignore_errors=True)
