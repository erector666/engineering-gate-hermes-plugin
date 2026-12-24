"""Bounded end-to-end approval coverage through the real daemon Unix socket."""
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))

from engineering_gate_daemon.paths import DaemonPaths
from engineering_gate_daemon.provision import provision
from engineering_gate_core.models import (AcceptanceCriterion, ApprovalRequest, Evidence, EvidenceProvenance,
    InspectionEvidenceRef, OperationKind, NormalizedOperation, Plan, PlanReview, RequesterIdentity,
    ReviewVerdict, TaskID)
from engineering_gate_core.state_store import StateStore, _record_json
from engineering_gate_core.workflow import Event, canonical_plan_digest, new_task
from engineering_gate_daemon.ipc import MAX_FRAME_BYTES, recv_frame, request


SERVICE = pwd.getpwnam("engineering-gate")
NOBODY = pwd.getpwnam("nobody")
PYTHON = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable


def _drop(uid, gid, groups=()):
    def run():
        os.setgroups(list(groups)); os.setgid(gid); os.setuid(uid)
    return run


def _fixture(tmp_path, *, policy="policy-v1", required=None):
    root = Path(tempfile.mkdtemp(prefix="eg-phase3-" + os.urandom(4).hex() + "-"))
    os.chmod(root, 0o755)
    paths = DaemonPaths(root / "data")
    provision(paths, approver_uids=[0], builder_uids=[NOBODY.pw_uid],
              policy_version=policy, required_for=required)
    repo = root / "repo"; repo.mkdir()
    shutil.copytree(ROOT / "engineering-gate", repo / "engineering-gate")
    env = dict(os.environ, PYTHONPATH=str(repo / "engineering-gate"))
    proc = subprocess.Popen([PYTHON, "-m", "engineering_gate_daemon.cli", "run", "--data-dir", str(paths.data_dir)],
        env=env, preexec_fn=_drop(SERVICE.pw_uid, SERVICE.pw_gid), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for _ in range(2400):
            if paths.runtime_json.exists(): break
            if proc.poll() is not None: break
            time.sleep(.025)
        assert paths.runtime_json.exists(), proc.stderr.read().decode(errors="replace") if proc.poll() is not None else "daemon did not initialize within 60s"
        yield root, paths, env, proc
    finally:
        if proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=5)
            except subprocess.TimeoutExpired: proc.kill(); proc.wait()
        shutil.rmtree(root, ignore_errors=True)


def _seed(paths, env, task_id="task-phase3", target="docs/release-notes.md"):
    code = r'''import sys
from engineering_gate_core.models import *
from engineering_gate_core.workflow import *
from engineering_gate_core.state_store import StateStore, _record_json
p=sys.argv[1]; s=StateStore(p)
t=new_task(TaskID("task-phase3"), "Authoritative objective: inspect the release notes", RequesterIdentity("proposer")); s.create(t)
t=transition(t, Event.INSPECTION_RECORDED, InspectionEvidenceRef("inspect-1", "Reviewed repository context"))
t=transition(t, Event.ANALYSIS_RECORDED, Evidence("analysis-1", "Read-only analysis", True, EvidenceProvenance.AGENT_CLAIM))
plan=Plan("Authoritative objective: inspect the release notes", (NormalizedOperation(OperationKind.READ, "docs/release-notes.md", "Read the release notes"),), (AcceptanceCriterion("ac-1", "Content is understood", "Confirm the release notes are readable"),), ("Check the release notes",), ("Do not edit files",))
t=transition(t, Event.PLAN_RECORDED, plan)
t=transition(t, Event.BLAST_RADIUS_RECORDED, Evidence("blast-1", "Blast radius: one documentation file", True, EvidenceProvenance.AGENT_CLAIM))
t=transition(t, Event.PLAN_REVIEW_PASSED, PlanReview(ReviewVerdict.APPROVED, ("Plan is bounded",)))
req=ApprovalRequest(t.task_id, t.revision, t.plan_digest, "approval-request-1")
t=transition(t, Event.APPROVAL_REQUESTED, req)
import sqlite3
db=sqlite3.connect(p); db.execute("UPDATE task_state SET payload=? WHERE task_id=?", (_record_json(t), str(t.task_id))); db.commit(); db.close()
print(int(t.revision), str(t.plan_digest), req.request_id)
'''
    code = code.replace("docs/release-notes.md", target)
    values = subprocess.run([PYTHON, "-c", code, str(paths.state)], env=env,
        preexec_fn=_drop(SERVICE.pw_uid, SERVICE.pw_gid), check=True, capture_output=True, text=True).stdout.strip().split()
    assigned = request(env["EG_SOCKET"], operation="task.assign_owner",
                       payload={"task_id": "task-phase3", "owner_uid": NOBODY.pw_uid}, request_id="phase3-owner")
    assert assigned.get("ok") is True, assigned
    return values


def _child(env, uid, gid, operation, payload, groups=()):
    code = "import json,sys; from engineering_gate_daemon.ipc import request; print(json.dumps(request(sys.argv[1], operation=sys.argv[2], payload=json.loads(sys.argv[3]), request_id='integration-child')))"
    result = subprocess.run([PYTHON, "-c", code, env["EG_SOCKET"], operation, json.dumps(payload)], env=env,
        preexec_fn=_drop(uid, gid, groups), capture_output=True, text=True, timeout=5)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def _binding(task_id, revision, digest):
    return {"task_id": task_id, "plan_revision": int(revision), "plan_digest": digest,
            "approval_request_id": "approval-request-1"}


def _state(paths, task_id="task-phase3"):
    db = __import__("sqlite3").connect(f"file:{paths.state}?mode=ro", uri=True)
    try:
        from engineering_gate_core.state_store import _record_from_json
        return _record_from_json(db.execute("SELECT payload FROM task_state WHERE task_id=?", (task_id,)).fetchone()[0])
    finally: db.close()


def test_real_daemon_cli_role_and_human_receipt_flow(tmp_path):
    for root, paths, env, proc in _fixture(tmp_path):
        env = dict(env, EG_SOCKET=str(paths.socket))
        revision, digest, request_id = _seed(paths, env)
        pending = subprocess.run([PYTHON, "-m", "engineering_gate_daemon.approval_cli", "--socket", str(paths.socket), "pending", "--task-id", "task-phase3"], env=env, capture_output=True, text=True, timeout=5)
        assert pending.returncode == 0, pending.stderr
        for item in ("Authoritative objective", "docs/release-notes.md", "Blast radius", "Confirm the release notes", "Do not edit files", digest, "Revision:", "Risk: low", "policy-v1", request_id): assert item in pending.stdout
        args = [PYTHON, "-m", "engineering_gate_daemon.approval_cli", "--socket", str(paths.socket), "approve", "--task-id", "task-phase3", "--revision", str(int(revision)+1), "--digest", digest, "--request-id", request_id, "--yes"]
        bad = subprocess.run(args, env=env, capture_output=True, text=True, timeout=5); assert bad.returncode != 0
        assert _state(paths).state.value == "awaiting_approval" and _state(paths).approval is None
        args[args.index("--revision") + 1] = revision
        good = subprocess.run(args, env=env, capture_output=True, text=True, timeout=5); assert good.returncode == 0, good.stderr
        assert _state(paths).state.value == "approved"
        receipt = json.loads(good.stdout[good.stdout.rfind("{"):])
        payload = {**_binding("task-phase3", revision, digest), "receipt_id": receipt["receipt_id"]}
        denied = _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.decide", {**_binding("task-phase3", revision, digest), "decision": "approve"}, [SERVICE.pw_gid])
        assert denied["ok"] is False
        consumed = _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.consume", payload, [SERVICE.pw_gid]); assert consumed["ok"] is True
        assert _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.consume", payload, [SERVICE.pw_gid])["ok"] is False
        unauthorized = _child(env, SERVICE.pw_uid, SERVICE.pw_gid, "approval.decide", {**_binding("task-phase3", revision, digest), "decision": "approve"})
        assert unauthorized["ok"] is False


def test_real_daemon_policy_waiver_and_single_use(tmp_path):
    for root, paths, env, proc in _fixture(tmp_path, policy="waiver-v1", required=["high", "critical"]):
        env = dict(env, EG_SOCKET=str(paths.socket)); revision, digest, _ = _seed(paths, env)
        binding = _binding("task-phase3", revision, digest)
        pending = subprocess.run([PYTHON, "-m", "engineering_gate_daemon.approval_cli", "--socket", str(paths.socket), "pending", "--task-id", "task-phase3"], env=env, capture_output=True, text=True, timeout=5)
        assert "Requires human: False" in pending.stdout
        waiver = _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.waiver", binding, [SERVICE.pw_gid]); assert waiver["ok"] is True
        artifact = waiver["data"]; assert artifact["policy_version"] == "waiver-v1" and artifact["risk_level"] == "low" and artifact["decision"] == "waived" and "approver_uid" not in artifact
        assert _state(paths).state.value == "approved"
        assert "No pending approvals" in subprocess.run([PYTHON, "-m", "engineering_gate_daemon.approval_cli", "--socket", str(paths.socket), "pending"], env=env, capture_output=True, text=True, timeout=5).stdout
        assert _child(env, 0, 0, "approval.waiver", binding)["ok"] is False
        consume = {**binding, "waiver_id": artifact["waiver_id"]}
        assert _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.consume_waiver", consume, [SERVICE.pw_gid])["ok"] is True
        assert _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.consume_waiver", consume, [SERVICE.pw_gid])["ok"] is False
    for root, paths, env, proc in _fixture(tmp_path, policy="required-v1", required=["low", "high", "critical"]):
        env = dict(env, EG_SOCKET=str(paths.socket)); revision, digest, _ = _seed(paths, env)
        denied = _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.waiver", _binding("task-phase3", revision, digest), [SERVICE.pw_gid])
        assert denied["ok"] is False and _state(paths).state.value == "awaiting_approval"
        db = __import__("sqlite3").connect(f"file:{paths.approvals}?mode=ro", uri=True)
        try: assert db.execute("SELECT count(*) FROM policy_waivers").fetchone()[0] == 0
        finally: db.close()


def test_sensitive_remote_and_cross_workspace_plans_cannot_use_low_medium_waiver(tmp_path):
    for target in (".env.production", "https://example.test/api", "../outside"):
        for root, paths, env, proc in _fixture(tmp_path, policy="low-medium-waiver", required=["high", "critical"]):
            env = dict(env, EG_SOCKET=str(paths.socket)); revision, digest, _ = _seed(paths, env, target=target)
            denied = _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.waiver",
                _binding("task-phase3", revision, digest), [SERVICE.pw_gid])
            assert denied["ok"] is False
            assert _state(paths).state.value == "awaiting_approval"


def _raw_socket(paths, raw):
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(5)
    connection.connect(str(paths.socket))
    try:
        connection.sendall(struct.pack("!I", len(raw)) + raw)
        return recv_frame(connection)
    finally:
        connection.close()


def test_socket_permissions_and_malformed_frames_fail_closed(tmp_path):
    for root, paths, env, proc in _fixture(tmp_path):
        env = dict(env, EG_SOCKET=str(paths.socket))
        _seed(paths, env)
        assert stat.S_IMODE(paths.socket_dir.stat().st_mode) == 0o710
        assert stat.S_IMODE(paths.socket.stat().st_mode) == 0o660
        # A UID outside the service group cannot traverse the socket directory.
        denied = subprocess.run(
            [PYTHON, "-c", "import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])",
             str(paths.socket)],
            env=env, preexec_fn=_drop(NOBODY.pw_uid, NOBODY.pw_gid),
            capture_output=True, text=True, timeout=5,
        )
        assert denied.returncode != 0
        for raw in (b'{"version":1,"version":1}',
                    b'{"version":99,"request_id":"x","operation":"health","payload":{}}'):
            response = _raw_socket(paths, raw)
            assert response["ok"] is False
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(5)
        connection.connect(str(paths.socket))
        try:
            connection.sendall(struct.pack("!I", MAX_FRAME_BYTES + 1))
            assert recv_frame(connection)["ok"] is False
        finally:
            connection.close()
        assert _state(paths).state.value == "awaiting_approval"


def test_policy_version_change_invalidates_waiver_on_real_socket(tmp_path):
    for root, paths, env, proc in _fixture(tmp_path, policy="waiver-v1", required=["high", "critical"]):
        env = dict(env, EG_SOCKET=str(paths.socket)); revision, digest, _ = _seed(paths, env); binding = _binding("task-phase3", revision, digest)
        waiver = _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.waiver", binding, [SERVICE.pw_gid])["data"]
        proc.terminate(); assert proc.wait(timeout=5) == 0
        config = json.loads(paths.config.read_text()); config["approval_policy"]["version"] = "waiver-v2"
        paths.config.write_text(json.dumps(config)); os.chown(paths.config, SERVICE.pw_uid, SERVICE.pw_gid); os.chmod(paths.config, 0o600)
        restarted = subprocess.Popen([PYTHON, "-m", "engineering_gate_daemon.cli", "run", "--data-dir", str(paths.data_dir)], env=env, preexec_fn=_drop(SERVICE.pw_uid, SERVICE.pw_gid), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            for _ in range(2400):
                if paths.runtime_json.exists(): break
                if restarted.poll() is not None: break
                time.sleep(.025)
            assert paths.runtime_json.exists(), restarted.stderr.read().decode(errors="replace") if restarted.poll() is not None else "daemon did not initialize within 60s"
            consume = {**binding, "waiver_id": waiver["waiver_id"]}
            assert _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.consume_waiver", consume, [SERVICE.pw_gid])["ok"] is False
            assert _state(paths).state.value == "approved"
        finally:
            if restarted.poll() is None: restarted.terminate(); restarted.wait(timeout=5)

