"""Focused pytest suite for the T4 bridge (engineering-gate/bridge.py) and the
minimal plugin (engineering-gate/__init__.py)."""

import hashlib
import importlib.util
import time
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PKG_DIR = REPO_ROOT / "engineering-gate"


def _load_package():
    spec = importlib.util.spec_from_file_location(
        "engineering_gate",
        PKG_DIR / "__init__.py",
        submodule_search_locations=[str(PKG_DIR)],
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules["engineering_gate"] = mod
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


engineering_gate = _load_package()
bridge = engineering_gate.bridge


# ── Helpers ──────────────────────────────────────────────────────────────────


def valid_write_args(**overrides):
    a = {
        "path": "src/a.py",
        "content": "print(1)\n",
        "scope": "/repo",
        "capability": "cap-1",
        "plan_hash": "plan-1",
        "lease_nonce": "nonce-1",
        "risk": "R1",
        "repository_realpath": "/repo",
        "working_directory": "/repo",
        "content_hash": hashlib.sha256("print(1)\n".encode()).hexdigest(),
    }
    a.update(overrides)
    return a


def valid_patch_hunk_args(**overrides):
    a = {
        "path": "src/a.py",
        "hunks": [{"start_line": 3, "lines": ["-old", "+new"]}],
        "scope": "/repo",
        "capability": "cap-1",
    }
    a.update(overrides)
    return a


def valid_kwargs(**overrides):
    k = {"session_id": "s1", "task_id": "t1", "turn_id": "u1", "request_id": "r1"}
    k.update(overrides)
    return k


class CapturingAdapter:
    def __init__(self, result=None, exc=None):
        self.result = result
        self.exc = exc
        self.calls = []

    def mutate(self, request):
        self.calls.append(request)
        if self.exc is not None:
            raise self.exc
        if self.result == "valid":
            return SimpleNamespace(
                authorized=True, revoked=False, expires_at=int(time.time() * 1000) + 60000,
                version=request.version, request_id=request.request_id,
                session_id=request.session_id, task_id=request.task_id, turn_id=request.turn_id,
                operation=request.operation, capability=request.capability,
                plan_hash=request.plan_hash, lease_nonce=request.lease_nonce, risk=request.risk,
                repository_realpath=request.repository_realpath, working_directory=request.working_directory,
                scope=request.scope, path=request.path, content_hash=request.content_hash,
            )
        return self.result


class FakeCtx:
    def __init__(self):
        self.hooks = {}

    def register_hook(self, name, fn):
        self.hooks[name] = fn


# ── Registration ─────────────────────────────────────────────────────────────


def test_register_only_pre_tool_call():
    ctx = FakeCtx()
    engineering_gate.register(ctx)
    assert set(ctx.hooks.keys()) == {"pre_tool_call"}
    assert ctx.hooks["pre_tool_call"] is engineering_gate.pre_tool_call


# ── Read-only / unrelated tools ──────────────────────────────────────────────


@pytest.mark.parametrize(
    "tool",
    ["read_file", "search_files", "terminal", "browser_navigate", "web_search", ""],
)
def test_read_only_and_unrelated_always_allowed(tool):
    b = bridge.MutationBridge(adapter=None)
    result = b.handle_pre_tool_call(tool, {"path": "x", "command": "echo hi"})
    assert result is None


def test_plugin_allows_read_only():
    assert engineering_gate.pre_tool_call("read_file", {"path": "x"}) is None


def test_plugin_blocks_mutation_when_daemon_socket_is_unavailable():
    result = engineering_gate.pre_tool_call(
        "write_file", valid_write_args(), **valid_kwargs()
    )
    assert result["action"] == "block"
    assert "authorization failed" in result["message"]


# ── Adapter unavailable / authorized / denied / error ────────────────────────


def test_adapter_unavailable_blocks():
    b = bridge.MutationBridge(adapter=None, id_factory=lambda: "fixed-id")
    result = b.handle_pre_tool_call("write_file", valid_write_args(), **valid_kwargs())
    assert result == {"action": "block", "message": "no authorizer configured"}


def test_authorized_write_file_maps_fields():
    adapter = CapturingAdapter(result="valid")
    b = bridge.MutationBridge(adapter=adapter, id_factory=lambda: "fixed-id")
    result = b.handle_pre_tool_call("write_file", valid_write_args(), **valid_kwargs())
    assert result is None
    assert len(adapter.calls) == 1
    req = adapter.calls[0]
    assert isinstance(req, bridge.MutationRequest)
    assert req.version == bridge.SHIM_VERSION
    assert req.request_id == "r1"
    assert req.session_id == "s1"
    assert req.task_id == "t1"
    assert req.turn_id == "u1"
    assert req.operation == bridge.OP_WRITE_FILE
    assert req.capability == "cap-1"
    assert req.scope == "/repo"
    assert req.path == "src/a.py"
    assert req.spec == {"content": "print(1)\n"}


def test_authorized_write_file_file_path_alias():
    adapter = CapturingAdapter(result="valid")
    b = bridge.MutationBridge(adapter=adapter, id_factory=lambda: "fixed-id")
    args = valid_write_args()
    del args["path"]
    args["file_path"] = "src/b.py"
    result = b.handle_pre_tool_call("write_file", args, **valid_kwargs())
    assert result is None
    assert adapter.calls[0].path == "src/b.py"


def test_patch_is_blocked_without_adapter_dispatch():
    adapter = CapturingAdapter(result=SimpleNamespace(authorized=True))
    b = bridge.MutationBridge(adapter=adapter, id_factory=lambda: "fixed-id")
    kwargs = valid_kwargs()
    del kwargs["request_id"]  # exercise the id_factory fallback
    result = b.handle_pre_tool_call("patch", valid_patch_hunk_args(), **kwargs)
    assert result == {"action": "block", "message": "PATCH_FILE is not enabled in V5-A1"}
    assert adapter.calls == []


def test_patch_content_is_blocked_without_adapter_dispatch():
    adapter = CapturingAdapter(result=None)
    b = bridge.MutationBridge(adapter=adapter, id_factory=lambda: "fixed-id")
    patch_text = "--- a.py\n+++ b.py\n@@ -1 +1 @@\n-x\n+y\n"
    args = {
        "file_path": "src/a.py",
        "patch": patch_text,
        "scope": "/repo",
        "capability": "cap-1",
    }
    result = b.handle_pre_tool_call("patch", args, **valid_kwargs())
    assert result == {"action": "block", "message": "PATCH_FILE is not enabled in V5-A1"}
    assert adapter.calls == []


def test_denied_adapter_blocks():
    adapter = CapturingAdapter(
        result=SimpleNamespace(authorized=False, revoked=False, expires_at=int(time.time() * 1000) + 60000, reason="policy says no")
    )
    b = bridge.MutationBridge(adapter=adapter, id_factory=lambda: "fixed-id")
    result = b.handle_pre_tool_call("write_file", valid_write_args(), **valid_kwargs())
    assert result == {"action": "block", "message": "policy says no"}


def test_denied_adapter_default_reason():
    adapter = CapturingAdapter(result=SimpleNamespace(authorized=False, revoked=False, expires_at=int(time.time() * 1000) + 60000))
    b = bridge.MutationBridge(adapter=adapter, id_factory=lambda: "fixed-id")
    result = b.handle_pre_tool_call("write_file", valid_write_args(), **valid_kwargs())
    assert result["action"] == "block"
    assert "denied" in result["message"]


def test_adapter_exception_blocks():
    adapter = CapturingAdapter(exc=RuntimeError("adapter crashed"))
    b = bridge.MutationBridge(adapter=adapter, id_factory=lambda: "fixed-id")
    result = b.handle_pre_tool_call("write_file", valid_write_args(), **valid_kwargs())
    assert result["action"] == "block"
    assert "adapter crashed" in result["message"]


# ── Missing context ──────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "field,container",
    [
        ("session_id", "kwargs"),
        ("task_id", "kwargs"),
        ("turn_id", "kwargs"),
        ("capability", "args"),
        ("scope", "args"),
        ("path", "args"),
    ],
)
def test_missing_required_field_blocks(field, container):
    adapter = CapturingAdapter(result=None)
    b = bridge.MutationBridge(adapter=adapter, id_factory=lambda: "fixed-id")
    args = valid_write_args()
    kwargs = valid_kwargs()
    (kwargs if container == "kwargs" else args).pop(field, None)
    result = b.handle_pre_tool_call("write_file", args, **kwargs)
    assert result["action"] == "block"
    assert adapter.calls == []  # adapter never consulted after validation failure


# ── Malformed / oversized args ───────────────────────────────────────────────


def test_unknown_argument_rejected():
    adapter = CapturingAdapter(result=None)
    b = bridge.MutationBridge(adapter=adapter, id_factory=lambda: "fixed-id")
    args = valid_write_args(command="evil-cmd")
    result = b.handle_pre_tool_call("write_file", args, **valid_kwargs())
    assert result["action"] == "block"
    assert "command" in result["message"]
    assert adapter.calls == []


def test_bool_where_string_expected_rejected():
    adapter = CapturingAdapter(result=None)
    b = bridge.MutationBridge(adapter=adapter, id_factory=lambda: "fixed-id")
    args = valid_write_args(path=True)
    result = b.handle_pre_tool_call("write_file", args, **valid_kwargs())
    assert result["action"] == "block"
    assert adapter.calls == []


def test_bool_session_id_rejected():
    adapter = CapturingAdapter(result=None)
    b = bridge.MutationBridge(adapter=adapter, id_factory=lambda: "fixed-id")
    result = b.handle_pre_tool_call(
        "write_file", valid_write_args(), **valid_kwargs(session_id=False)
    )
    assert result["action"] == "block"
    assert adapter.calls == []


def test_shell_meta_in_path_rejected():
    adapter = CapturingAdapter(result=None)
    b = bridge.MutationBridge(adapter=adapter, id_factory=lambda: "fixed-id")
    args = valid_write_args(path="a; b")
    result = b.handle_pre_tool_call("write_file", args, **valid_kwargs())
    assert result["action"] == "block"
    assert adapter.calls == []


def test_oversized_content_rejected():
    adapter = CapturingAdapter(result=None)
    b = bridge.MutationBridge(adapter=adapter, id_factory=lambda: "fixed-id")
    args = valid_write_args(content="x" * (bridge.MAX_CONTENT_BYTES + 1))
    result = b.handle_pre_tool_call("write_file", args, **valid_kwargs())
    assert result["action"] == "block"
    assert adapter.calls == []


def test_patch_is_blocked_before_payload_validation():
    adapter = CapturingAdapter(result=None)
    b = bridge.MutationBridge(adapter=adapter, id_factory=lambda: "fixed-id")
    result = b.handle_pre_tool_call("patch", {"hunks": "not parsed"}, **valid_kwargs())
    assert result == {"action": "block", "message": "PATCH_FILE is not enabled in V5-A1"}
    assert adapter.calls == []


def test_version_mismatch_rejected():
    adapter = CapturingAdapter(result=None)
    b = bridge.MutationBridge(adapter=adapter, id_factory=lambda: "fixed-id")
    args = valid_write_args(version="9.9")
    result = b.handle_pre_tool_call("write_file", args, **valid_kwargs())
    assert result["action"] == "block"
    assert adapter.calls == []


def test_non_dict_args_rejected():
    adapter = CapturingAdapter(result=None)
    b = bridge.MutationBridge(adapter=adapter, id_factory=lambda: "fixed-id")
    result = b.handle_pre_tool_call("write_file", ["not", "a", "dict"], **valid_kwargs())
    assert result["action"] == "block"
    assert adapter.calls == []


def test_request_id_fallback_called_once():
    adapter = CapturingAdapter(result="valid")
    calls = []

    def make_id():
        calls.append(1)
        return "gen-id"

    b = bridge.MutationBridge(adapter=adapter, id_factory=make_id)
    kwargs = valid_kwargs(request_id="")
    b.handle_pre_tool_call("write_file", valid_write_args(), **kwargs)
    assert calls == [1]
    assert adapter.calls[0].request_id == "gen-id"


# ── Source purity ────────────────────────────────────────────────────────────


def test_bridge_source_has_no_subprocess_or_state():
    src = (PKG_DIR / "bridge.py").read_text()
    assert "subprocess" not in src
    assert "STATE_FILE" not in src
    assert "engineering-gate-state" not in src
    assert "open(" not in src
    assert "import os" not in src


def test_plugin_source_has_no_legacy_machinery():
    src = (PKG_DIR / "__init__.py").read_text()
    assert "subprocess" not in src
    assert "STATE_FILE" not in src
    assert "engineering-gate-state" not in src
    assert "open(" not in src
    assert "on_session_start" not in src
    assert "on_session_end" not in src
    assert "post_tool_call" not in src


def test_plugin_yaml_lists_only_pre_tool_call():
    text = (PKG_DIR / "plugin.yaml").read_text()
    assert "- pre_tool_call" in text
    assert "on_session_start" not in text
    assert "on_session_end" not in text
    assert "post_tool_call" not in text


def test_none_and_true_are_not_daemon_grants():
    for sentinel in (None, True):
        adapter = CapturingAdapter(result=sentinel)
        b = bridge.MutationBridge(adapter=adapter, id_factory=lambda: "fixed-id")
        result = b.handle_pre_tool_call("write_file", valid_write_args(), **valid_kwargs())
        assert result["action"] == "block"

