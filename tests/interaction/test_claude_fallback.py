import json

import pytest

from adapters.claude_code import hooks, mcp_server


def _serve(monkeypatch, adapter_result=None, adapter_error=None, fallback_command=None):
    sent = []
    class Adapter:
        def __init__(self, *args, **kwargs):
            pass

        def write_file(self, *args, **kwargs):
            if adapter_error:
                raise adapter_error
            return adapter_result

    monkeypatch.setattr(mcp_server, "ThinHarnessAdapter", Adapter)
    monkeypatch.setattr(mcp_server, "_recv", lambda: next(messages, None))
    monkeypatch.setattr(mcp_server, "_send", sent.append)
    messages = iter([
        {"id": 1, "method": "tools/call", "params": {"name": "gate_write_file", "arguments": {"path": "x", "content": "y"}}},
        {"id": 2, "method": "tools/call", "params": {"name": "other", "arguments": {}}},
    ])
    mcp_server.serve(socket_path="sock", fingerprint="f", task_id="t", plan_revision=1,
                     plan_digest="d", approval_request_id="a", fallback_command=fallback_command)
    return sent


@pytest.mark.parametrize("value", ["", "x" * 8001, "x\x00y"])
def test_cli_fallback_command_rejects_invalid_values(value):
    with pytest.raises(Exception):
        mcp_server._fallback_command_arg(value)


def test_cli_fallback_command_accepts_exact_text_and_is_optional(monkeypatch):
    assert mcp_server._fallback_command_arg("  run exactly  ") == "  run exactly  "
    calls = []
    monkeypatch.setattr(mcp_server, "serve", lambda **kwargs: calls.append(kwargs))
    mcp_server.main(["--socket", "s", "--fingerprint", "a" * 64, "--task-id", "t",
                     "--plan-revision", "1", "--plan-digest", "d", "--approval-request-id", "a"])
    assert calls[0]["fallback_command"] is None


def test_successful_write_unchanged_and_unsupported_remains_unsupported(monkeypatch):
    sent = _serve(monkeypatch, {"ok": True, "data": {"written": True}}, fallback_command="do exact thing")
    assert sent[0]["result"]["isError"] is False
    assert json.loads(sent[0]["result"]["content"][0]["text"]) == {"written": True}
    assert json.loads(sent[1]["result"]["content"][0]["text"]) == {"error": "unsupported tool"}


@pytest.mark.parametrize("mode", ["denied", "exception"])
def test_write_denial_and_exception_include_configured_fallback(monkeypatch, mode):
    kwargs = ({"adapter_result": {"ok": False, "error": "denied"}} if mode == "denied"
              else {"adapter_error": RuntimeError("offline")})
    sent = _serve(monkeypatch, **kwargs, fallback_command="exact fallback")
    payload = json.loads(sent[0]["result"]["content"][0]["text"])
    assert payload["fallback_command"] == "exact fallback"
    assert payload["error"] == ("denied" if mode == "denied" else "offline")


def test_hook_fallback_is_appended_only_when_valid(monkeypatch):
    monkeypatch.delenv("ENGINEERING_GATE_FALLBACK_COMMAND", raising=False)
    assert "fallback command" not in hooks.decide_pre_tool("Bash", {})
    monkeypatch.setenv("ENGINEERING_GATE_FALLBACK_COMMAND", "run this exact command")
    assert hooks.decide_pre_tool("Bash", {}).endswith("run this exact command")


@pytest.mark.parametrize("value", ["", "x" * 8001, "secret\x00value"])
def test_invalid_hook_fallback_fails_closed_without_echo(monkeypatch, value):
    env = dict(hooks.os.environ)
    env["ENGINEERING_GATE_FALLBACK_COMMAND"] = value
    monkeypatch.setattr(hooks.os, "environ", env)
    reason = hooks.decide_pre_tool("Bash", {})
    assert "fallback configuration is invalid" in reason
    assert not value or value not in reason
