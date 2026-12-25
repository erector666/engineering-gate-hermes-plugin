"""Daemon-backed Hermes middleware contract checks."""
import json

from adapters.hermes import register


class Ctx:
    def __init__(self, home):
        self._manager = type("M", (), {"home_path": str(home)})()
        self.hooks = {}
        self.tools = {}
        self.middleware = {}
    def register_hook(self, name, callback): self.hooks[name] = callback
    def register_tool(self, **kwargs): self.tools[kwargs["name"]] = kwargs
    def register_middleware(self, name, callback): self.middleware[name] = callback


def test_gate_write_middleware_routes_gate_and_never_calls_next(tmp_path, monkeypatch):
    ctx = Ctx(tmp_path)
    register(ctx)
    calls = []
    monkeypatch.setattr("adapters.hermes._adapter", lambda home: (type("A", (), {
        "write_file": lambda self, args, **binding: {"ok": True, "binding": binding}
    })(), {"task_id": "task", "plan_revision": 1, "plan_digest": "a" * 64,
         "approval_request_id": "request"}))
    next_calls = []
    result = ctx.middleware["tool_execution"]("gate_write_file", {"path": "x", "content": "y"},
                                                lambda args: next_calls.append(args))
    assert json.loads(result)["ok"] is True
    assert next_calls == []
    blocked = ctx.middleware["tool_execution"]("terminal", {"command": "x"}, lambda args: next_calls.append(args))
    assert json.loads(blocked)["error"]
    assert next_calls == []
    assert ctx.hooks["pre_tool_call"]("write_file", {"path": "x", "content": "y"})["action"] == "block"
    assert ctx.tools["gate_write_file"]["toolset"] == "engineering_gate"


def test_invalid_optional_fallback_blocks_all_tools(monkeypatch):
    from adapters.hermes.hooks import pre_tool_call
    monkeypatch.setenv("ENGINEERING_GATE_FALLBACK_COMMAND", "")
    assert pre_tool_call("read_file", {"path": "README.md"})["action"] == "block"
    assert pre_tool_call("gate_write_file", {"path": "x", "content": "x"})["action"] == "block"


def test_valid_fallback_is_attached_to_block_reason(monkeypatch):
    from adapters.hermes.hooks import pre_tool_call
    monkeypatch.setenv("ENGINEERING_GATE_FALLBACK_COMMAND", "engineering-gate approval pending")
    result = pre_tool_call("terminal", {"command": "echo blocked"})
    assert "engineering-gate approval pending" in result["message"]
