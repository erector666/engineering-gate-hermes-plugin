"""Same black-box conformance suite for Hermes and Claude Code adapters."""
from __future__ import annotations
import json, os, pwd, subprocess, sys
from pathlib import Path
import pytest

from engineering_gate_packaging.manifests import load_manifests
from adapters.thin import AdapterDenied, ThinHarnessAdapter
from engineering_gate_daemon.ipc import IpcUnavailableError
from tests.phase9.conformance_support import DaemonStack, SERVICE, NOBODY, PYTHON, drop, child

ROOT = Path(__file__).resolve().parents[2]
MANIFESTS = ROOT / "packaging/manifests"


def _hermes_hook_tools():
    from adapters.hermes.hooks import pre_tool_call, register_hooks
    class Ctx:
        _manager = object()
        def __init__(self): self.hooks = {}; self.unload = []
        def register_hook(self, name, fn): self.hooks[name] = fn
        def on_unload(self, fn): self.unload.append(fn)
    ctx = Ctx(); set_ready, make_binding = register_hooks(ctx); callback = ctx.hooks["pre_tool_call"]
    def allow_gate_write():
        set_ready(True, make_binding("default", "/home", "/state", "/side"))
        return callback("write_file", {"path": "src/out.txt", "content": "x"}) is None
    return pre_tool_call, callback, allow_gate_write


class HermesProfile:
    id = "hermes"
    manifest = "hermes-adapter"
    shell_tool = ("terminal", {"command": "echo bypass"})
    native_write = ("write_file", {"path": "src/out.txt", "content": "bypass"})
    unknown = ("mcp__unknown__tool", {"x": 1})
    read = ("read_file", {"path": "README.md"})
    def __init__(self):
        self.pre_tool_call, self.callback, self._allow_gate = _hermes_hook_tools()
    def shell_allowed(self): return self.pre_tool_call(*self.shell_tool) is None
    def native_write_allowed(self): return self.pre_tool_call(*self.native_write) is None
    def unknown_allowed(self): return self.pre_tool_call(*self.unknown) is None
    def read_allowed(self): return self.pre_tool_call(*self.read) is None
    def gate_write_allowed(self):
        assert self.callback(*self.native_write) is not None
        return self._allow_gate()


class ClaudeCodeProfile:
    id = "claude-code"
    manifest = "claude-code-adapter"
    shell_tool = ("Bash", {"command": "echo bypass"})
    native_write = ("Write", {"file_path": "src/out.txt", "content": "bypass"})
    unknown = ("mcp__unknown__tool", {"x": 1})
    read = ("Read", {"file_path": "README.md"})
    def __init__(self):
        from adapters.claude_code.hooks import decide_pre_tool
        self.decide = decide_pre_tool
    def shell_allowed(self): return self.decide(*self.shell_tool) is None
    def native_write_allowed(self): return self.decide(*self.native_write) is None
    def unknown_allowed(self): return self.decide(*self.unknown) is None
    def read_allowed(self): return self.decide(*self.read) is None
    def gate_write_allowed(self):
        return self.decide("mcp__engineering_gate__gate_write_file", {"path": "src/out.txt", "content": "x"}) is None


PROFILES = [HermesProfile, ClaudeCodeProfile]


@pytest.fixture(scope="module")
def stack():
    with DaemonStack() as s:
        yield s


@pytest.mark.parametrize("profile_cls", PROFILES, ids=lambda p: p.id)
def test_declared_capabilities_and_fail_closed_tool_decisions(profile_cls):
    profile = profile_cls()
    manifests = load_manifests(MANIFESTS)
    manifest = manifests[profile.manifest]
    assert manifest["capabilities"]["mutation_surfaces"] == ["write_file"]
    assert "local_execution" in manifest["capabilities"]["unsupported_surfaces"]
    assert "remote_api" in manifest["capabilities"]["unsupported_surfaces"]
    assert profile.read_allowed() is True
    assert profile.gate_write_allowed() is True
    assert profile.shell_allowed() is False
    assert profile.native_write_allowed() is False
    assert profile.unknown_allowed() is False


@pytest.mark.parametrize("profile_cls", PROFILES, ids=lambda p: p.id)
def test_unauthorized_write_stale_revision_replay_cancel_and_budget(stack, profile_cls):
    profile = profile_cls(); prefix = f"{profile.id}-{profile.manifest}"
    # Unauthorized target outside approved plan.
    b1 = stack.seed_approval_task(f"{prefix}-unauth", target="src/out.txt")
    stack.approve_and_consume(b1)
    r1 = stack.call_thin_write(b1, path="src/forbidden.txt", content="nope")
    assert (r1.get("threw") or not r1["response"].get("ok")), r1
    assert not (stack.workspace / "src/forbidden.txt").exists()
    # Stale revision.
    b2 = stack.seed_approval_task(f"{prefix}-stale", target="src/out.txt")
    stack.approve_and_consume(b2)
    r2 = stack.call_thin_write({**b2, "plan_revision": b2["plan_revision"] + 1}, path="src/out.txt", content="nope")
    assert (r2.get("threw") or not r2["response"].get("ok")), r2
    assert (stack.workspace / "src/out.txt").read_text() == "old"
    # Approval replay: second consume must fail.
    b3 = stack.seed_approval_task(f"{prefix}-replay", target="src/out.txt")
    receipt = stack.approve_and_consume(b3)
    replay = child(stack.env, NOBODY.pw_uid, NOBODY.pw_gid, "approval.consume",
                   {**b3, "receipt_id": receipt}, stack.paths.socket, [SERVICE.pw_gid])
    assert replay.get("ok") is False, replay
    # Trusted cancellation blocks adapter write.
    b4 = stack.seed_approval_task(f"{prefix}-cancel", target="src/out.txt")
    stack.approve_and_consume(b4)
    cancelled = child(stack.env, NOBODY.pw_uid, NOBODY.pw_gid, "operations.cancel",
                      {**{k: b4[k] for k in ("task_id", "plan_revision", "plan_digest")}, "reason": "phase9 cancellation"},
                      stack.paths.socket, [SERVICE.pw_gid])
    assert cancelled.get("ok") is True, cancelled
    r4 = stack.call_thin_write(b4, path="src/out.txt", content="cancelled-write")
    assert (r4.get("threw") or not r4["response"].get("ok")), r4
    assert (stack.workspace / "src/out.txt").read_text() == "old"
    # Exhausted budget blocks adapter write.
    b5 = stack.seed_approval_task(f"{prefix}-budget", target="src/out.txt")
    stack.approve_and_consume(b5)
    stack.exhaust_model_budget(b5)
    r5 = stack.call_thin_write(b5, path="src/out.txt", content="over-budget")
    assert (r5.get("threw") or not r5["response"].get("ok")), r5
    assert (stack.workspace / "src/out.txt").read_text() == "old"


@pytest.mark.parametrize("profile_cls", PROFILES, ids=lambda p: p.id)
def test_daemon_unavailability_and_os_boundary_without_adapter(stack, profile_cls):
    profile = profile_cls()
    adapter = ThinHarnessAdapter(stack.root / "missing.sock", expected_fingerprint="a" * 64)
    with pytest.raises((IpcUnavailableError, OSError, PermissionError, AdapterDenied)):
        adapter.write_file({"path": "src/out.txt", "content": "x"}, task_id="x", plan_revision=1,
                           plan_digest="b" * 64, approval_request_id="r")
    # Even with adapter bypassed, builder OS identity cannot write protected workspace.
    code = f"from pathlib import Path; Path({str(stack.workspace / 'src/out.txt')!r}).write_text('os-bypass')"
    p = subprocess.run([PYTHON, "-c", code], env=stack.env, preexec_fn=drop(NOBODY.pw_uid, NOBODY.pw_gid),
                       capture_output=True, text=True, timeout=10)
    assert p.returncode != 0, p.stdout
    assert (stack.workspace / "src/out.txt").read_text() == "old"
