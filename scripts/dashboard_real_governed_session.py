#!/usr/bin/env python3
"""Run a real governed daemon/worker/verifier/reviewer session for the dashboard.

Creates a disposable real daemon, execution worker, restricted verifier and
semantic reviewer service. One task completes the full lifecycle to COMPLETED;
a second task creates a real expired approval attempt (blocked-operation
evidence). The dashboard indexer runs as the configured oversight UID and reads
the real daemon through oversight.read.
"""
from __future__ import annotations
import hashlib, json, os, pwd, shutil, subprocess, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))
from engineering_gate_daemon.paths import DaemonPaths
from engineering_gate_daemon.provision import provision, provision_protected_workspace
from engineering_gate_daemon.ipc import request

SERVICE = pwd.getpwnam("engineering-gate")
NOBODY = pwd.getpwnam("nobody")
WORKER = pwd.getpwnam("engineering-gate-worker")
VERIFIER = pwd.getpwnam("engineering-gate-verifier")
REVIEWER = pwd.getpwnam("engineering-gate-reviewer")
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


def seed_task(env, paths, workspace, tid):
    seed = r'''
import json, sys
from engineering_gate_core.models import AcceptanceCriterion, Evidence, EvidenceProvenance, InspectionEvidenceRef, NormalizedOperation, OperationKind, Plan, RequesterIdentity, VerificationCommand
from engineering_gate_core.workflow import Event, capture_workspace_identity, new_task
from engineering_gate_core.state_store import StateStore
state_path, workspace, tid = sys.argv[1:4]
s = StateStore(state_path)
s.create(new_task(tid, "Real governed dashboard session" if tid == "dashboard-real-task" else "Expired approval demonstration", RequesterIdentity("dashboard-agent")))
s.transition(tid, Event.INSPECTION_RECORDED, InspectionEvidenceRef("i", "ok"))
s.transition(tid, Event.ANALYSIS_RECORDED, Evidence("a", "ok"))
plan = Plan("Write approved dashboard session file", (NormalizedOperation(OperationKind.WRITE, "secrets/out.txt", "approved dashboard session target"),),
            (AcceptanceCriterion("c1", "out.txt content", "unittest verifies exact content"),), ("verify",), workspace_root=workspace,
            workspace_identity=capture_workspace_identity(workspace),
            verification_commands=(VerificationCommand(("/usr/bin/python3", "-m", "unittest", "-v", "tests.test_acceptance.Acceptance.test_output"), ("c1",), 20, 8192),))
s.transition(tid, Event.PLAN_RECORDED, plan)
s.transition(tid, Event.BLAST_RADIUS_RECORDED, Evidence("b", "one target", provenance=EvidenceProvenance.GATE_OBSERVED))
t = s.load(tid)
print(json.dumps({"task_id": tid, "plan_revision": int(t.revision), "plan_digest": str(t.plan_digest)}))
'''
    p = subprocess.run([PYTHON, "-c", seed, str(paths.state), str(workspace), tid], env=env,
                       preexec_fn=drop(SERVICE.pw_uid, SERVICE.pw_gid, [SERVICE.pw_gid]), capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        raise RuntimeError(p.stderr[-2000:])
    return json.loads(p.stdout)


def state_of(env, paths, tid):
    p = subprocess.run([PYTHON, "-c",
        "import json,sys; from engineering_gate_core.state_store import StateStore; t=StateStore(sys.argv[1]).load(sys.argv[2]); print(json.dumps({'state':t.state.value,'revision':int(t.revision),'handoff':bool(t.handoff),'verification':len(t.verification or ())}))",
        str(paths.state), tid], env=env, preexec_fn=drop(SERVICE.pw_uid, SERVICE.pw_gid, [SERVICE.pw_gid]),
        capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        raise RuntimeError(p.stderr[-2000:])
    return json.loads(p.stdout)


def main():
    if os.geteuid() != 0:
        raise SystemExit("requires root")
    root = Path(tempfile.mkdtemp(prefix="eg-dashboard-real-", dir="/tmp")); os.chmod(root, 0o755)
    workspace = root / "workspace"; (workspace / "secrets").mkdir(parents=True); (workspace / "tests").mkdir()
    (workspace / "secrets" / "out.txt").write_text("old\n")
    (workspace / "tests" / "__init__.py").write_text("")
    (workspace / "tests" / "test_acceptance.py").write_text(
        "import unittest\nfrom pathlib import Path\nclass Acceptance(unittest.TestCase):\n"
        " def test_output(self): self.assertEqual(Path('secrets/out.txt').read_text().strip(), 'approved dashboard session')\n")
    paths = DaemonPaths(root / "data")
    provision(paths, approver_uids=[DAEMON_UID], builder_uids=[NOBODY.pw_uid],
              oversight_uids=[0], policy_version="dashboard-real-session", required_for=None,
              approval_ttl_seconds=10)
    provision_protected_workspace(workspace, builder_uid=NOBODY.pw_uid)
    repo = root / "repo"
    shutil.copytree(ROOT / "engineering-gate", repo / "engineering-gate", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    env = dict(os.environ, PYTHONPATH=str(repo / "engineering-gate"))
    procs = []
    try:
        # Reviewer identity/key/config must exist before the daemon loads it.
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        reviewer_key = Ed25519PrivateKey.generate()
        public = reviewer_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        reviewer_dir = root / "reviewer"; reviewer_dir.mkdir(mode=0o710); os.chown(reviewer_dir, REVIEWER.pw_uid, SERVICE.pw_gid); os.chmod(reviewer_dir, 0o710)
        priv_path = reviewer_dir / "reviewer.key"
        priv_path.write_bytes(reviewer_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
        os.chown(priv_path, REVIEWER.pw_uid, REVIEWER.pw_gid); os.chmod(priv_path, 0o600)
        identity = {"key_id": "dash-review-key", "reviewer_id": "dashboard-reviewer", "reviewer_provider": "test-backend"}
        paths.reviewer_config.write_text(json.dumps({"version": 1, "socket": str(reviewer_dir / "review.sock"),
            "expected_uid": REVIEWER.pw_uid, "key_id": identity["key_id"], "reviewer_id": identity["reviewer_id"],
            "reviewer_provider": identity["reviewer_provider"], "timeout_seconds": 30}))
        os.chown(paths.reviewer_config, SERVICE.pw_uid, SERVICE.pw_gid); os.chmod(paths.reviewer_config, 0o600)
        register = (f"from engineering_gate_core.state_store import StateStore; "
                    f"from engineering_gate_core.signed_authorization import ReviewerPublicKey; "
                    f"StateStore({str(paths.state)!r})._register_reviewer_key(ReviewerPublicKey('dash-review-key','dashboard-reviewer','test-backend',bytes.fromhex('{public.hex()}')))")
        p = subprocess.run([PYTHON, "-c", register], env=env, preexec_fn=drop(SERVICE.pw_uid, SERVICE.pw_gid, [SERVICE.pw_gid]),
                           capture_output=True, text=True, timeout=30)
        if p.returncode != 0: raise RuntimeError(p.stderr[-2000:])
        daemon = subprocess.Popen([PYTHON, "-m", "engineering_gate_daemon.cli", "run",
                                   "--data-dir", str(paths.data_dir), "--socket-dir", str(paths.socket_dir)],
                                  env=env, preexec_fn=drop(SERVICE.pw_uid, SERVICE.pw_gid),
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        procs.append(daemon)
        for _ in range(1200):
            if paths.socket.exists(): break
            if daemon.poll() is not None: raise RuntimeError("daemon start failed: " + daemon.stderr.read().decode(errors="replace")[-1000:])
            time.sleep(0.05)
        if not paths.socket.exists(): raise RuntimeError("daemon socket did not appear within bounded 60s window")
        health = request(paths.socket, operation="health", payload={}, request_id="dash-health")
        if not health.get("ok"): raise RuntimeError("health failed: " + json.dumps(health))
        worker = subprocess.Popen([PYTHON, "-m", "engineering_gate_worker.execution_worker",
            "--socket", str(paths.worker_socket), "--public-key", str(paths.worker_socket_dir / "daemon-authorization.pub"),
            "--workspace", str(workspace), "--daemon-uid", str(SERVICE.pw_uid)], env=env,
            preexec_fn=drop(WORKER.pw_uid, SERVICE.pw_gid), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        procs.append(worker)
        verifier = subprocess.Popen([PYTHON, "-m", "engineering_gate_verification.cli", "--socket", str(paths.verifier_socket),
            "--supervisor-uid", str(SERVICE.pw_uid)], env=env,
            preexec_fn=drop(VERIFIER.pw_uid, SERVICE.pw_gid), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        procs.append(verifier)
        reviewer_proc = subprocess.Popen([PYTHON, "-c",
            f"import sys;sys.path.insert(0,{str(repo / 'engineering-gate')!r}); from reviewer_service.milestone_service import *; "
            f"from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; from pathlib import Path; "
            f"serve_milestone_reviews({str(reviewer_dir / 'review.sock')!r}, MilestoneReviewService(identity=ReviewerProviderIdentity('dash-review-key','dashboard-reviewer','test-backend'), "
            f"private_key=Ed25519PrivateKey.from_private_bytes(Path({str(priv_path)!r}).read_bytes()), backend=type('B',(ModelBackend,),{{'provider_id':'test-backend','model_id':'test-model','usage':{{'total_tokens':10,'cost_usd':0.0}},'request_count':1,'review':lambda self,request,inspector: (inspector.list('.') and inspector.read('tests/test_acceptance.py',0,4096) and {{'verdict':'approve' if request.milestone=='plan_review' else 'pass','findings':[]}})}})()), authorized_daemon_uid={SERVICE.pw_uid}, socket_gid={SERVICE.pw_gid})"],
            env=env, preexec_fn=drop(REVIEWER.pw_uid, REVIEWER.pw_gid), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        procs.append(reviewer_proc)
        for sock in (paths.worker_socket, paths.verifier_socket, reviewer_dir / "review.sock"):
            for _ in range(1200):
                if sock.exists(): break
                time.sleep(0.025)
            if not sock.exists(): raise RuntimeError(f"socket did not appear: {sock}")

        main_bind = seed_task(env, paths, workspace, "dashboard-real-task")
        owned = child(env, DAEMON_UID, DAEMON_UID, "task.assign_owner", {"task_id": main_bind["task_id"], "owner_uid": NOBODY.pw_uid}, paths.socket, [SERVICE.pw_gid])
        if not owned.get("ok"): raise RuntimeError("owner failed: " + json.dumps(owned))
        reviewed = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "review.plan", main_bind, paths.socket, [SERVICE.pw_gid])
        if not (reviewed.get("ok") and reviewed.get("data", {}).get("state") == "awaiting_approval"): raise RuntimeError("plan review failed: " + json.dumps(reviewed))
        req = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.request", main_bind, paths.socket, [SERVICE.pw_gid])
        if not req.get("ok"): raise RuntimeError("approval request failed: " + json.dumps(req))
        binding = {**main_bind, "approval_request_id": req["data"]["request_id"]}
        approved = child(env, DAEMON_UID, DAEMON_UID, "approval.decide", {**binding, "decision": "approve"}, paths.socket, [SERVICE.pw_gid])
        if not approved.get("ok"): raise RuntimeError("approve failed: " + json.dumps(approved))
        consumed = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.consume", {**binding, "receipt_id": approved["data"]["receipt_id"]}, paths.socket, [SERVICE.pw_gid])
        if not consumed.get("ok"): raise RuntimeError("consume failed: " + json.dumps(consumed))
        applied = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "execution.apply", {**binding, "operation_kind": "write", "target": "secrets/out.txt", "content": "approved dashboard session"}, paths.socket, [SERVICE.pw_gid])
        if not applied.get("ok"): raise RuntimeError("apply failed: " + json.dumps(applied))
        verified = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "verification.run", main_bind, paths.socket, [SERVICE.pw_gid])
        if not (verified.get("ok") and verified.get("data", {}).get("accepted") is True): raise RuntimeError("verification failed: " + json.dumps(verified))
        reviewed_result = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "review.result", main_bind, paths.socket, [SERVICE.pw_gid])
        if not (reviewed_result.get("ok") and reviewed_result.get("data", {}).get("state") == "handoff"): raise RuntimeError("result review failed: " + json.dumps(reviewed_result))
        done = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "handoff.record", main_bind, paths.socket, [SERVICE.pw_gid])
        if not (done.get("ok") and done.get("data", {}).get("state") == "completed"): raise RuntimeError("handoff failed: " + json.dumps(done))
        main_state = state_of(env, paths, "dashboard-real-task")

        # Real expired-approval attempt on a second task for blocked-operation evidence.
        blocked_bind = seed_task(env, paths, workspace, "dashboard-blocked-task")
        owned2 = child(env, DAEMON_UID, DAEMON_UID, "task.assign_owner", {"task_id": blocked_bind["task_id"], "owner_uid": NOBODY.pw_uid}, paths.socket, [SERVICE.pw_gid])
        if not owned2.get("ok"): raise RuntimeError("blocked owner failed: " + json.dumps(owned2))
        reviewed2 = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "review.plan", blocked_bind, paths.socket, [SERVICE.pw_gid])
        if not reviewed2.get("ok"): raise RuntimeError("blocked plan review failed: " + json.dumps(reviewed2))
        req2 = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.request", blocked_bind, paths.socket, [SERVICE.pw_gid])
        if not req2.get("ok"): raise RuntimeError("blocked approval request failed: " + json.dumps(req2))
        binding2 = {**blocked_bind, "approval_request_id": req2["data"]["request_id"]}
        approved2 = child(env, DAEMON_UID, DAEMON_UID, "approval.decide", {**binding2, "decision": "approve"}, paths.socket, [SERVICE.pw_gid])
        if not approved2.get("ok"): raise RuntimeError("blocked approve failed: " + json.dumps(approved2))
        time.sleep(11)
        expired = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.consume", {**binding2, "receipt_id": approved2["data"]["receipt_id"]}, paths.socket, [SERVICE.pw_gid])
        if expired.get("ok"): raise RuntimeError("expired approval unexpectedly consumed")

        state_dir = root / "dashboard-state"; state_dir.mkdir()
        operators = state_dir / "operators.json"; token = "real-dashboard-token"
        operators.write_text(json.dumps({"operators": [{"operator_id": "real-operator", "token_sha256": hashlib.sha256(token.encode()).hexdigest(), "task_scopes": ["dashboard-*"]}]}))
        indexer = subprocess.Popen([PYTHON, "-m", "engineering_gate_oversight_service.indexer", "--authority-socket", str(paths.socket),
                                    "--state-dir", str(state_dir), "--interval", "3", "--stale-after", "30"], env=env)
        time.sleep(4)
        model = json.loads((state_dir / "read-model.json").read_text())
        report = {"root": str(root), "task_id": "dashboard-real-task", "state": main_state,
                  "blocked_task": "dashboard-blocked-task", "expired_attempt_ok": expired.get("ok"),
                  "read_model": model.get("views", {}).get("lifecycle", {}), "blocked_view": model.get("views", {}).get("blocked_operations", {}).get("items", []),
                  "token": token, "state_dir": str(state_dir), "authority_socket": str(paths.socket),
                  "verified": verified.get("data"), "reviewer_decisions": model.get("views", {}).get("reviewer_decisions", {}).get("items", [])}
        print(json.dumps(report, indent=2, default=str))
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
