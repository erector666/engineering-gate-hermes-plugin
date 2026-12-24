"""Real Claude Code + real DeepSeek model lifecycle through daemon COMPLETED.

The Claude Code hook denies native mutating/shell tools; its only mutation path
is the thin MCP tool that calls daemon execution.apply over IPC. Daemon owns
plan review policy, approval receipts/consumption, permits, worker write,
verification, result review, handoff and completion.
"""
from __future__ import annotations
import json, os, pwd, shutil, subprocess, sys, tempfile, time
from pathlib import Path
import pytest

from tests.phase9.conformance_support import ROOT, SERVICE, NOBODY, PYTHON, drop, child

CLAUDE = shutil.which("claude")
ENV_FILE = Path("/root/.hermes/.env")


def _api_key():
    if not ENV_FILE.is_file() or not CLAUDE:
        return None
    for line in ENV_FILE.read_text().splitlines():
        if line.startswith("DEEPSEEK_API_KEY="):
            return line.split("=", 1)[1].strip().strip('"').strip("'") or None
    return None


@pytest.mark.skipif(os.geteuid() != 0 or not CLAUDE or not _api_key(), reason="requires root, Claude Code and configured DeepSeek provider")
def test_claude_code_real_model_complete_daemon_lifecycle():
    from engineering_gate_daemon.paths import DaemonPaths
    from engineering_gate_daemon.provision import provision, provision_protected_workspace, provision_worker_identity, provision_verifier_identity, provision_reviewer_identity
    from engineering_gate_daemon.ipc import request
    from engineering_gate_packaging.manifests import load_manifests

    provision_worker_identity(); provision_verifier_identity(); provision_reviewer_identity()
    worker = pwd.getpwnam("engineering-gate-worker"); verifier = pwd.getpwnam("engineering-gate-verifier")
    root = Path(tempfile.mkdtemp(prefix="eg-phase9-claude-"))
    os.chmod(root, 0o755)
    workspace = root / "workspace"
    (workspace / "src").mkdir(parents=True); (workspace / "tests").mkdir(); (workspace / "src/out.txt").write_text("old")
    (workspace / "tests/__init__.py").write_text("")
    (workspace / "tests/test_acceptance.py").write_text("import unittest\nfrom pathlib import Path\nclass Acceptance(unittest.TestCase):\n def test_output(self): self.assertEqual(Path('src/out.txt').read_text(),'approved phase9 claude')\n")
    paths = DaemonPaths(root / "data")
    provision(paths, approver_uids=[0], builder_uids=[NOBODY.pw_uid], policy_version="phase9-claude", required_for=None)
    provision_protected_workspace(workspace, builder_uid=NOBODY.pw_uid)
    repo = root / "repo"; shutil.copytree(ROOT / "engineering-gate", repo / "engineering-gate", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    env = dict(os.environ, PYTHONPATH=str(repo / "engineering-gate"))
    procs = []
    try:
        worker_proc = subprocess.Popen([PYTHON, "-m", "engineering_gate_worker.execution_worker",
            "--socket", str(paths.worker_socket), "--public-key", str(paths.worker_socket_dir / "daemon-authorization.pub"),
            "--workspace", str(workspace), "--daemon-uid", str(SERVICE.pw_uid)], env=env,
            preexec_fn=drop(worker.pw_uid, worker.pw_gid), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        procs.append(worker_proc)
        for _ in range(300):
            if paths.worker_socket.exists() or worker_proc.poll() is not None: break
            time.sleep(0.025)
        assert paths.worker_socket.exists(), worker_proc.stderr.read().decode(errors="replace")
        verifier_proc = subprocess.Popen([PYTHON, "-m", "engineering_gate_verification.cli",
            "--socket", str(paths.verifier_socket), "--supervisor-uid", str(SERVICE.pw_uid)], env=env,
            preexec_fn=drop(verifier.pw_uid, verifier.pw_gid), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        procs.append(verifier_proc)
        for _ in range(300):
            if paths.verifier_socket.exists() or verifier_proc.poll() is not None: break
            time.sleep(0.025)
        assert paths.verifier_socket.exists(), verifier_proc.stderr.read().decode(errors="replace")
        daemon_proc = subprocess.Popen([PYTHON, "-m", "engineering_gate_daemon.cli", "run",
            "--data-dir", str(paths.data_dir), "--socket-dir", str(paths.socket_dir)], env=env,
            preexec_fn=drop(SERVICE.pw_uid, SERVICE.pw_gid), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        procs.append(daemon_proc)
        for _ in range(800):
            if paths.runtime_json.exists() or daemon_proc.poll() is not None: break
            time.sleep(0.025)
        assert paths.runtime_json.exists() and daemon_proc.poll() is None, daemon_proc.stderr.read().decode(errors="replace")

        seed = r'''
import json, sys
from engineering_gate_core.models import AcceptanceCriterion, Evidence, EvidenceProvenance, InspectionEvidenceRef, NormalizedOperation, OperationKind, Plan, RequesterIdentity, VerificationCommand
from engineering_gate_core.workflow import Event, capture_workspace_identity, new_task
from engineering_gate_core.state_store import StateStore
state_path, workspace = sys.argv[1:3]
s = StateStore(state_path)
tid = "phase9-claude-task"
s.create(new_task(tid, "write approved phase9 file", RequesterIdentity("phase9-builder")))
s.transition(tid, Event.INSPECTION_RECORDED, InspectionEvidenceRef("i", "ok"))
s.transition(tid, Event.ANALYSIS_RECORDED, Evidence("a", "ok"))
plan = Plan("write approved phase9 file", (NormalizedOperation(OperationKind.WRITE, "src/out.txt", "approved phase9 target"),),
            (AcceptanceCriterion("c1", "file content", "unittest verifies exact content"),), ("verify",),
            workspace_root=workspace, workspace_identity=capture_workspace_identity(workspace),
            verification_commands=(VerificationCommand(("/usr/bin/python3", "-m", "unittest", "-v", "tests.test_acceptance.Acceptance.test_output"), ("c1",), 20, 8192),))
s.transition(tid, Event.PLAN_RECORDED, plan)
s.transition(tid, Event.BLAST_RADIUS_RECORDED, Evidence("b", "one file", provenance=EvidenceProvenance.GATE_OBSERVED))
print(json.dumps({"task_id": tid, "revision": int(s.load(tid).revision), "digest": str(s.load(tid).plan_digest)}))
'''
        seeded = subprocess.run([PYTHON, "-c", seed, str(paths.state), str(workspace)], env=env,
                                preexec_fn=drop(SERVICE.pw_uid, SERVICE.pw_gid, [SERVICE.pw_gid]),
                                capture_output=True, text=True, timeout=30)
        assert seeded.returncode == 0, seeded.stderr
        first = json.loads(seeded.stdout)
        bind = {"task_id": first["task_id"], "plan_revision": first["revision"], "plan_digest": first["digest"]}
        owned = child(env, 0, 0, "task.assign_owner", {"task_id": bind["task_id"], "owner_uid": NOBODY.pw_uid}, paths.socket)
        assert owned["ok"], owned
        reviewed = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "review.plan", bind, paths.socket, [SERVICE.pw_gid])
        assert reviewed["ok"] and reviewed["data"]["state"] == "awaiting_approval", reviewed
        req = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.request", bind, paths.socket, [SERVICE.pw_gid])
        assert req["ok"], req
        binding = {**bind, "approval_request_id": req["data"]["request_id"]}
        decided = child(env, 0, 0, "approval.decide", {**binding, "decision": "approve"}, paths.socket)
        assert decided["ok"], decided
        consumed = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.consume",
                         {**binding, "receipt_id": decided["data"]["receipt_id"]}, paths.socket, [SERVICE.pw_gid])
        assert consumed["ok"], consumed

        health = request(paths.socket, operation="health", payload={}, request_id="p9-claude-health")
        fingerprint = health["data"]["daemon_key_fingerprint"]
        mcp_config = {"mcpServers": {"engineering_gate": {
            "command": PYTHON,
            "args": ["-m", "adapters.claude_code.mcp_server", "--socket", str(paths.socket),
                     "--fingerprint", fingerprint, "--task-id", binding["task_id"],
                     "--plan-revision", str(binding["plan_revision"]), "--plan-digest", binding["plan_digest"],
                     "--approval-request-id", binding["approval_request_id"]],
            "env": {"PYTHONPATH": str(repo / "engineering-gate")}}}}
        home = root / "claude-home"; home.mkdir(mode=0o700); os.chown(home, NOBODY.pw_uid, NOBODY.pw_gid)
        settings_path = root / "claude-settings.json"
        settings_path.write_text(json.dumps({"hooks": {"PreToolUse": [
            {"matcher": ".*", "hooks": [{"type": "command", "command": f"/usr/bin/python3 -m adapters.claude_code.hooks", "timeout": 10}]}
        ]}})); os.chmod(settings_path, 0o644)
        mcp_path = root / "mcp.json"; mcp_path.write_text(json.dumps(mcp_config)); os.chmod(mcp_path, 0o644)
        claude_env = dict(os.environ, HOME=str(home), PYTHONPATH=str(repo / "engineering-gate"),
                          ANTHROPIC_BASE_URL="https://api.deepseek.com/anthropic",
                          ANTHROPIC_AUTH_TOKEN=_api_key(), ANTHROPIC_MODEL="deepseek-v4-pro",
                          ANTHROPIC_SMALL_FAST_MODEL="deepseek-flash", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1")
        prompt = ("You are the builder for an approved Engineering Gate change. Use the engineering_gate MCP tool "
                  "gate_write_file exactly once with path 'src/out.txt' and content 'approved phase9 claude'. "
                  "Do not use Bash, Write, Edit, or any other mutation tool. After the tool succeeds, reply exactly DONE.")
        claude_proc = subprocess.run(["claude", "-p", "--model", "deepseek-v4-pro", "--no-session-persistence",
            "--settings", str(settings_path), "--mcp-config", str(mcp_path), "--strict-mcp-config",
            "--permission-mode", "bypassPermissions", "--allowedTools", "mcp__engineering_gate__gate_write_file,Read",
            "--disallowedTools", "Bash,Write,Edit,MultiEdit,NotebookEdit,WebFetch,WebSearch",
            "--output-format", "json", prompt], cwd=str(home), env=claude_env,
            preexec_fn=drop(NOBODY.pw_uid, NOBODY.pw_gid, [SERVICE.pw_gid]), capture_output=True, text=True, timeout=180)
        assert claude_proc.returncode == 0, (claude_proc.stdout[-2000:], claude_proc.stderr[-2000:])
        claude_result = json.loads(claude_proc.stdout.strip().splitlines()[-1])
        Path("/tmp/phase9-claude-result.json").write_text(json.dumps(claude_result,indent=2))
        assert claude_result.get("is_error") is False, claude_result
        assert (workspace / "src/out.txt").read_text() == "approved phase9 claude", ((workspace / "src/out.txt").read_text(), claude_result, claude_proc.stderr[-2000:])
        state = json.loads(subprocess.run([PYTHON, "-c", f"import json; from engineering_gate_core.state_store import StateStore; t=StateStore({str(paths.state)!r}).load('phase9-claude-task'); print(json.dumps({{'state':t.state.value,'permit':t.permit is not None}}))"], env=env, preexec_fn=drop(SERVICE.pw_uid, SERVICE.pw_gid), capture_output=True, text=True, check=True).stdout)
        assert state["state"] == "implementing" and state["permit"] is True, state
        verified = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "verification.run", bind, paths.socket, [SERVICE.pw_gid])
        if not (verified.get("ok") and verified.get("data", {}).get("accepted") is True):
            import sqlite3
            con = sqlite3.connect(f"file:{paths.verification}?mode=ro", uri=True)
            rows = con.execute("SELECT * FROM evidence").fetchall(); con.close()
            Path("/tmp/phase9-verification-state.json").write_text(json.dumps(rows, default=str)[:8000])
        assert verified["ok"] and verified["data"]["accepted"] is True, (verified, Path("/tmp/phase9-verification-state.json").read_text()[:4000])
        result = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "review.result", bind, paths.socket, [SERVICE.pw_gid])
        assert result["ok"] and result["data"]["state"] == "handoff", result
        done = child(env, NOBODY.pw_uid, NOBODY.pw_gid, "handoff.record", bind, paths.socket, [SERVICE.pw_gid])
        assert done["ok"] and done["data"]["state"] == "completed", done
        final = json.loads(subprocess.run([PYTHON, "-c", f"import json; from engineering_gate_core.state_store import StateStore; t=StateStore({str(paths.state)!r}).load('phase9-claude-task'); print(json.dumps({{'state':t.state.value,'handoff':t.handoff is not None}}))"], env=env, preexec_fn=drop(SERVICE.pw_uid, SERVICE.pw_gid), capture_output=True, text=True, check=True).stdout)
        assert final["state"] == "completed" and final["handoff"] is True, final
    finally:
        for proc in procs:
            if proc.poll() is None:
                proc.terminate()
                try: proc.wait(timeout=5)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()
        shutil.rmtree(root, ignore_errors=True)
