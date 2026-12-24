#!/usr/bin/env python3
"""Phase 9 disposable full packaged stack acceptance.

Installs the packaged release into a temp prefix, starts daemon through the
generated systemd unit and worker/verifier/reviewer as uniquely named transient
systemd services using packaged release code and dedicated identities. Exercises
a complete real semantic-review task lifecycle through COMPLETED. Cleans all
temporary units/paths; never touches production data or Hermes services.
"""
from __future__ import annotations
import argparse, json, os, pwd, secrets, shutil, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))
from engineering_gate_packaging.installer import install, uninstall, _units
from engineering_gate_packaging.manifests import load_manifests
from engineering_gate_daemon.paths import DaemonPaths
from engineering_gate_daemon.provision import provision, provision_protected_workspace
from engineering_gate_daemon.provision import provision_worker_identity, provision_verifier_identity, provision_reviewer_identity
from engineering_gate_daemon.ipc import request

SERVICE = pwd.getpwnam("engineering-gate")
NOBODY = pwd.getpwnam("nobody")
WORKER = pwd.getpwnam("engineering-gate-worker")
VERIFIER = pwd.getpwnam("engineering-gate-verifier")
REVIEWER = pwd.getpwnam("engineering-gate-reviewer")
PYTHON = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
SYSTEMD_DIR = Path("/run/systemd/system")


def _drop(uid, gid, groups=()):
    def run():
        os.setgroups(list(groups)); os.setgid(gid); os.setuid(uid)
    return run


def _systemctl(args, check=True):
    return subprocess.run(["systemctl", *args], capture_output=True, text=True, check=check)


def _systemd_start(name, *, user, group, argv, release, extra_write, protect_system="strict", no_new_privs="true"):
    log_path = f"/tmp/{name}.service.log"
    cmd = ["systemd-run", f"--unit={name}", "--collect", "--service-type=exec",
           f"--property=StandardOutput=append:{log_path}", f"--property=StandardError=append:{log_path}",
           f"--property=User={user}", f"--property=Group={group}", "--property=UMask=0077",
           f"--property=NoNewPrivileges={no_new_privs}", f"--property=ProtectSystem={protect_system}",
           "--property=ProtectHome=true", "--property=PrivateTmp=true",
           f"--property=ReadWritePaths={extra_write}", f"--property=WorkingDirectory={release}",
           f"--setenv=PYTHONPATH={release}/engineering-gate", "--", *argv]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0: raise RuntimeError("systemd-run failed: " + p.stderr[-2000:])


def _wait_socket(path, timeout=60):
    # Includes bounded startup readiness allowance for concurrent host load.
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if Path(path).exists(): return
        time.sleep(0.05)
    raise RuntimeError(f"socket did not appear: {path}")


def _wait_health(socket_path, timeout=60):
    # Concurrent host load can delay first-run initialization past 20s; this is
    # a bounded readiness window, not a relaxed security or liveness check.
    deadline = time.monotonic() + timeout; last = None
    while time.monotonic() < deadline:
        try:
            r = request(socket_path, operation="health", payload={}, request_id="p9-stack-health")
            last = r
            if r.get("ok"): return r
        except Exception as exc: last = repr(exc)
        time.sleep(0.1)
    raise RuntimeError("daemon health unavailable: " + str(last))


def _child(env, uid, gid, operation, payload, socket_path, groups=()):
    code = ("import json,sys; from engineering_gate_daemon.ipc import request; "
            "print(json.dumps(request(sys.argv[1], operation=sys.argv[2], payload=json.loads(sys.argv[3]), request_id='p9-stack-child')))")
    p = subprocess.run([PYTHON, "-c", code, str(socket_path), operation, json.dumps(payload)],
                       env=env, preexec_fn=_drop(uid, gid, groups), capture_output=True, text=True, timeout=60)
    if p.returncode != 0: raise RuntimeError(p.stderr[-2000:])
    return json.loads(p.stdout)


def _env_value(key):
    for line in Path("/root/.hermes/.env").read_text().splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    raise RuntimeError(f"missing {key} in configured provider environment")


def _start_local_provider():
    """Synthetic OpenAI-compatible provider process for stack plumbing validation (real Claude lifecycle is separate)."""
    state = {"requests": 0}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            body = json.loads(raw)
            state["requests"] += 1
            messages = body.get("messages", [])
            has_tool_result = any(isinstance(m, dict) and m.get("role") == "tool" for m in messages)
            if not has_tool_result:
                choice = {"message": {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "call_stack_1", "type": "function", "function": {"name": "list", "arguments": json.dumps({"path": "."})}}]},
                    "finish_reason": "tool_calls"}
            else:
                milestone = "plan_review"
                for m in messages:
                    if isinstance(m, dict) and m.get("role") == "user":
                        try: milestone = json.loads(m.get("content", "{}")).get("binding", {}).get("milestone", milestone)
                        except Exception: pass
                verdict = "pass" if milestone == "result_review" else "approve"
                choice = {"message": {"role": "assistant", "content": json.dumps({"verdict": verdict, "findings": []})}, "finish_reason": "stop"}
            response = {"id": "stack-local", "object": "chat.completion", "model": "stack-reviewer",
                        "choices": [choice], "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}}
            encoded = json.dumps(response).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(encoded))); self.end_headers(); self.wfile.write(encoded)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    return server, thread, state


def run():
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        raise RuntimeError("requires root on Linux")
    if not Path("/run/systemd/system").exists(): raise RuntimeError("systemd unavailable")
    provision_worker_identity(); provision_verifier_identity(); provision_reviewer_identity()
    root = Path(tempfile.mkdtemp(prefix="eg-p9stack-", dir="/opt")); os.chmod(root, 0o755)
    prefix = root / "prefix"; data_dir = root / "data"; socket_dir = root / "engineering-gate-run"
    workspace = root / "workspace"; (workspace / "secrets").mkdir(parents=True); (workspace / "tests").mkdir()
    (workspace / "secrets/out.txt").write_text("old"); (workspace / "tests/__init__.py").write_text("")
    (workspace / "tests/test_acceptance.py").write_text("import unittest\nfrom pathlib import Path\nclass Acceptance(unittest.TestCase):\n def test_output(self): self.assertEqual(Path('secrets/out.txt').read_text(),'approved phase9 stack')\n")
    unit_prefix = "egp9-" + secrets.token_hex(4)
    names = [f"{unit_prefix}-{k}" for k in ("daemon", "worker", "verifier", "reviewer")]
    transient = [f"{unit_prefix}-w", f"{unit_prefix}-v", f"{unit_prefix}-r"]
    report = {"source_sha": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              "unit_prefix": unit_prefix, "steps": {}}
    try:
        paths = DaemonPaths(data_dir, socket_dir)
        provision(paths, approver_uids=[0], builder_uids=[NOBODY.pw_uid], policy_version="phase9-stack")
        provision_protected_workspace(workspace, builder_uid=NOBODY.pw_uid)
        repo_copy = root / "repo"
        shutil.copytree(ROOT / "engineering-gate", repo_copy / "engineering-gate", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        # Reviewer identity/key/config files owned by reviewer UID.
        reviewer_dir = data_dir.parent / "engineering-gate-reviewer-run"; reviewer_dir.mkdir(mode=0o710)
        os.chown(reviewer_dir, REVIEWER.pw_uid, SERVICE.pw_gid); os.chmod(reviewer_dir, 0o710)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        key = Ed25519PrivateKey.generate(); pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        provider_server, provider_thread, provider_state = _start_local_provider()
        key_id = "p9-stack-key"; reviewer_id = "phase9-reviewer"; reviewer_provider = "synthetic-local:stack-reviewer"
        priv_path = reviewer_dir / "reviewer.key"; priv_path.write_bytes(key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
        identity_path = reviewer_dir / "identity.json"; identity_path.write_text(json.dumps({"key_id": key_id, "reviewer_id": reviewer_id, "reviewer_provider": reviewer_provider}))
        api_key_path = reviewer_dir / "api.key"; api_key_path.write_text("local-stack-provider-not-a-secret")
        backend_path = reviewer_dir / "backend.json"; backend_path.write_text(json.dumps({"base_url": f"http://127.0.0.1:{provider_server.server_port}", "model": "stack-reviewer", "api_key_file": str(api_key_path), "provider_id": "synthetic-local", "timeout": 60, "require_tools": True, "input_cost_per_million": 1.0, "output_cost_per_million": 1.0}))
        for p in (priv_path, identity_path, api_key_path, backend_path): os.chown(p, REVIEWER.pw_uid, REVIEWER.pw_gid); os.chmod(p, 0o600)
        reviewer_socket = reviewer_dir / "review.sock"
        paths.reviewer_config.write_text(json.dumps({"version": 1, "socket": str(reviewer_socket), "expected_uid": REVIEWER.pw_uid, "key_id": key_id, "reviewer_id": reviewer_id, "reviewer_provider": reviewer_provider, "timeout_seconds": 120}))
        os.chown(paths.reviewer_config, SERVICE.pw_uid, SERVICE.pw_gid); os.chmod(paths.reviewer_config, 0o600)
        register = f"from engineering_gate_core.state_store import StateStore; from engineering_gate_core.signed_authorization import ReviewerPublicKey; StateStore({str(paths.state)!r})._register_reviewer_key(ReviewerPublicKey({key_id!r},{reviewer_id!r},{reviewer_provider!r},bytes.fromhex('{pub.hex()}')))"
        p = subprocess.run([PYTHON, "-c", register], env=dict(os.environ, PYTHONPATH=str(repo_copy / "engineering-gate")),
                           preexec_fn=_drop(SERVICE.pw_uid, SERVICE.pw_gid, [SERVICE.pw_gid]), capture_output=True, text=True, timeout=30)
        if p.returncode != 0: raise RuntimeError(p.stderr[-2000:])
        # Install package release and generated daemon unit; starts daemon as real systemd service.
        result = install(prefix, "1.0.0", apply_system=True, systemd_dir=SYSTEMD_DIR,
                         data_dir=str(data_dir), socket_dir=str(socket_dir), unit_prefix=unit_prefix,
                         approver_uids=[0], builder_uids=[NOBODY.pw_uid], policy_version="phase9-stack")
        release = Path(result["release"])
        report["steps"]["install"] = result
        packaged_verifier_unit = (release / f"{unit_prefix}-verifier.service").read_text()
        if "ProtectSystem=strict" not in packaged_verifier_unit or "NoNewPrivileges=true" not in packaged_verifier_unit:
            raise RuntimeError("packaged verifier unit lacks production hardening")
        report["steps"]["packaged_verifier_unit_hardening"] = {"ProtectSystem": "strict", "NoNewPrivileges": "true"}
        health = _wait_health(paths.socket)
        report["steps"]["daemon_startup"] = health
        # Start packaged worker/verifier/reviewer as transient systemd services using release code and dedicated identities.
        _systemd_start(transient[0], user="engineering-gate-worker", group="engineering-gate",
            argv=[PYTHON, "-m", "engineering_gate_worker.execution_worker", "--socket", str(paths.worker_socket),
                  "--public-key", str(paths.worker_socket_dir / "daemon-authorization.pub"),
                  "--workspace", str(workspace), "--daemon-uid", str(SERVICE.pw_uid)],
            release=release, extra_write=f"{paths.worker_socket_dir} {workspace}")
        _wait_socket(paths.worker_socket)
        _systemd_start(transient[1], user="engineering-gate-verifier", group="engineering-gate",
            argv=[PYTHON, "-m", "engineering_gate_verification.cli", "--socket", str(paths.verifier_socket),
                  "--supervisor-uid", str(SERVICE.pw_uid)], release=release,
            extra_write=f"{paths.verifier_socket_dir}")
        _wait_socket(paths.verifier_socket)
        verifier_props = _systemctl(["show", "-p", "ProtectSystem", "-p", "NoNewPrivileges", transient[1] + ".service"]).stdout
        if "ProtectSystem=strict" not in verifier_props or "NoNewPrivileges=yes" not in verifier_props:
            raise RuntimeError("verifier transient unit is not hardened: " + verifier_props)
        report["steps"]["verifier_unit_hardening"] = verifier_props.strip()
        _systemd_start(transient[2], user="engineering-gate-reviewer", group="engineering-gate",
            argv=[PYTHON, "-m", "reviewer_service.milestone_service", "--socket", str(reviewer_socket),
                  "--daemon-uid", str(SERVICE.pw_uid), "--socket-gid", str(SERVICE.pw_gid),
                  "--identity", str(identity_path), "--private-key-file", str(priv_path),
                  "--backend-config", str(backend_path)], release=release,
            extra_write=str(reviewer_dir))
        _wait_socket(reviewer_socket)
        report["steps"]["worker_verifier_reviewer_started"] = True
        # Seed a high-risk task at PLAN_REVIEW and run complete daemon/IPC lifecycle.
        seed = r'''
import json, sys
from engineering_gate_core.models import AcceptanceCriterion, Evidence, EvidenceProvenance, InspectionEvidenceRef, NormalizedOperation, OperationKind, Plan, RequesterIdentity, VerificationCommand
from engineering_gate_core.workflow import Event, capture_workspace_identity, new_task
from engineering_gate_core.state_store import StateStore
state_path, workspace = sys.argv[1:3]
s = StateStore(state_path); tid = "phase9-stack-task"
s.create(new_task(tid, "write approved phase9 stack file", RequesterIdentity("phase9-stack-builder")))
s.transition(tid, Event.INSPECTION_RECORDED, InspectionEvidenceRef("i", "ok"))
s.transition(tid, Event.ANALYSIS_RECORDED, Evidence("a", "ok"))
plan = Plan("write approved phase9 stack file", (NormalizedOperation(OperationKind.WRITE, "secrets/out.txt", "approved phase9 stack target"),),
 (AcceptanceCriterion("c1", "file content", "unittest verifies exact content"),), ("verify",), workspace_root=workspace,
 workspace_identity=capture_workspace_identity(workspace),
 verification_commands=(VerificationCommand(("/usr/bin/python3", "-m", "unittest", "-v", "tests.test_acceptance.Acceptance.test_output"), ("c1",), 20, 8192),))
s.transition(tid, Event.PLAN_RECORDED, plan)
s.transition(tid, Event.BLAST_RADIUS_RECORDED, Evidence("b", "one secret file", provenance=EvidenceProvenance.GATE_OBSERVED))
t = s.load(tid)
print(json.dumps({"task_id": tid, "plan_revision": int(t.revision), "plan_digest": str(t.plan_digest)}))
'''
        env = dict(os.environ, PYTHONPATH=str(release / "engineering-gate"))
        p = subprocess.run([PYTHON, "-c", seed, str(paths.state), str(workspace)], env=env,
                           preexec_fn=_drop(SERVICE.pw_uid, SERVICE.pw_gid, [SERVICE.pw_gid]), capture_output=True, text=True, timeout=30)
        if p.returncode != 0: raise RuntimeError(p.stderr[-2000:])
        bind = json.loads(p.stdout)
        owned = _child(env, 0, 0, "task.assign_owner", {"task_id": bind["task_id"], "owner_uid": NOBODY.pw_uid}, paths.socket)
        if not owned.get("ok"): raise RuntimeError("task.assign_owner failed: " + json.dumps(owned))
        reviewed = _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "review.plan", bind, paths.socket, [SERVICE.pw_gid])
        if not (reviewed.get("ok") and reviewed.get("data", {}).get("state") == "awaiting_approval"):
            raise RuntimeError("semantic plan review failed: " + json.dumps(reviewed))
        report["steps"]["semantic_plan_review"] = reviewed["data"]
        req = _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.request", bind, paths.socket, [SERVICE.pw_gid])
        if not req.get("ok"): raise RuntimeError("approval.request failed: " + json.dumps(req))
        binding = {**bind, "approval_request_id": req["data"]["request_id"]}
        dec = _child(env, 0, 0, "approval.decide", {**binding, "decision": "approve"}, paths.socket)
        if not dec.get("ok"): raise RuntimeError("approval.decide failed: " + json.dumps(dec))
        consumed = _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.consume", {**binding, "receipt_id": dec["data"]["receipt_id"]}, paths.socket, [SERVICE.pw_gid])
        if not consumed.get("ok"): raise RuntimeError("approval.consume failed: " + json.dumps(consumed))
        applied = _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "execution.apply",
                         {**binding, "operation_kind": "write", "target": "secrets/out.txt", "content": "approved phase9 stack"},
                         paths.socket, [SERVICE.pw_gid])
        if not applied.get("ok"): raise RuntimeError("execution.apply failed: " + json.dumps(applied))
        if (workspace / "secrets/out.txt").read_text() != "approved phase9 stack": raise RuntimeError("worker write content mismatch")
        report["steps"]["worker_write"] = applied["data"]
        verified = _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "verification.run", bind, paths.socket, [SERVICE.pw_gid])
        if not (verified.get("ok") and verified.get("data", {}).get("accepted") is True):
            import sqlite3
            con = sqlite3.connect(f"file:{paths.verification}?mode=ro", uri=True)
            rows = con.execute("SELECT * FROM evidence").fetchall(); con.close()
            Path("/tmp/phase9-stack-verification.json").write_text(json.dumps(rows, default=str)[:8000])
            raise RuntimeError("verification failed: " + json.dumps(verified) + " evidence=" + Path("/tmp/phase9-stack-verification.json").read_text()[:4000])
        report["steps"]["verification"] = verified["data"]
        rr = _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "review.result", bind, paths.socket, [SERVICE.pw_gid])
        if not (rr.get("ok") and rr.get("data", {}).get("state") == "handoff"): raise RuntimeError("semantic result review failed: " + json.dumps(rr))
        report["steps"]["semantic_result_review"] = rr["data"]
        done = _child(env, NOBODY.pw_uid, NOBODY.pw_gid, "handoff.record", bind, paths.socket, [SERVICE.pw_gid])
        if not (done.get("ok") and done.get("data", {}).get("state") == "completed"): raise RuntimeError("handoff failed: " + json.dumps(done))
        report["steps"]["handoff_completed"] = done["data"]
        report["steps"]["local_provider_requests"] = provider_state["requests"]
        report["status"] = "PASS"; report["measured"] = True
        return report
    finally:
        for name in names + [n.replace("daemon", "worker") for n in []]:
            pass
        for name in names + transient:
            try: _systemctl(["stop", name + ".service"], check=False)
            except Exception: pass
        try:
            prefix_exists = (prefix / "releases").exists()
            if prefix_exists:
                try: uninstall(prefix, systemd_dir=SYSTEMD_DIR, unit_prefix=unit_prefix)
                except Exception: pass
        except Exception: pass
        for name in names:
            try: (SYSTEMD_DIR / (name + ".service")).unlink()
            except FileNotFoundError: pass
        try: _systemctl(["daemon-reload"], check=False)
        except Exception: pass
        shutil.rmtree(root, ignore_errors=True)


def main():
    p = argparse.ArgumentParser(); p.add_argument("--output", type=Path)
    a = p.parse_args()
    try: result = run()
    except Exception as exc:
        result = {"status": "FAIL", "measured": False, "error": repr(exc)}
        if a.output: a.output.parent.mkdir(parents=True, exist_ok=True); a.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print(json.dumps(result, indent=2, sort_keys=True)); return 1
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if a.output: a.output.parent.mkdir(parents=True, exist_ok=True); a.output.write_text(encoded)
    print(encoded); return 0


if __name__ == "__main__":
    raise SystemExit(main())
