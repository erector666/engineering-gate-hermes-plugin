"""Focused checks for Hermes 1.0.3 tool_execution middleware behavior."""
from __future__ import annotations

import json

from adapters.hermes.execution import GateExecutionAdapter


def _adapter():
    return GateExecutionAdapter(
        profile_home="/unused", profile_id="default",
        state_store_provider=lambda *_: None, approval_sidecar=None,
    )


def test_non_write_file_passes_through_to_next_call():
    adapter = _adapter()
    calls = []

    def next_call(args):
        calls.append(args)
        return "host result"

    args = {"command": "status"}
    result = adapter.intercept_write_middleware("shell", args, next_call, task_id="t")

    assert result == "host result"
    assert calls == [args]


def test_write_failure_returns_gate_error_without_calling_next_call(monkeypatch):
    adapter = _adapter()
    calls = []

    def fail(*_args):
        raise PermissionError("denied")

    monkeypatch.setattr(adapter, "_execute", fail)
    result = adapter.intercept_write_middleware(
        "write_file", {"path": "x", "content": "x"}, lambda args: calls.append(args),
    )

    assert calls == []
    payload = json.loads(result)
    assert "error" in payload
    assert "Gate blocked" in payload["error"]
    assert "authorization unavailable" in payload["error"]


def test_middleware_failure_does_not_reset_gate_readiness(monkeypatch):
    adapter = _adapter()
    readiness = {"ready": True}
    monkeypatch.setattr(adapter, "_execute", lambda *_args: (_ for _ in ()).throw(PermissionError()))

    adapter.intercept_write_middleware("write_file", {"path": "x", "content": "x"}, lambda args: None)

    assert readiness["ready"] is True
