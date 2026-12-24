import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "engineering-gate"))

from adapters.claude_code import mcp_server


ARGS = ["--socket", "/unused/socket", "--fingerprint", "a" * 64,
        "--task-id", "task", "--plan-revision", "1",
        "--plan-digest", "b" * 64, "--approval-request-id", "request"]


def test_run_as_uid_mismatch_fails_before_serve(monkeypatch):
    monkeypatch.setattr(mcp_server.os, "geteuid", lambda: 1001)
    monkeypatch.setattr(mcp_server, "serve", lambda **kwargs: pytest.fail("serve called"))
    with pytest.raises(SystemExit, match="run-as-uid mismatch"):
        mcp_server.main(ARGS + ["--run-as-uid", "1002"])


def test_run_as_uid_match_serves(monkeypatch):
    calls = []
    monkeypatch.setattr(mcp_server.os, "geteuid", lambda: 1001)
    monkeypatch.setattr(mcp_server, "serve", lambda **kwargs: calls.append(kwargs))
    mcp_server.main(ARGS + ["--run-as-uid", "1001"])
    assert len(calls) == 1


def test_run_as_uid_negative_fails_before_serve(monkeypatch):
    monkeypatch.setattr(mcp_server.os, "geteuid", lambda: 1001)
    monkeypatch.setattr(mcp_server, "serve", lambda **kwargs: pytest.fail("serve called"))
    with pytest.raises(SystemExit, match="non-negative"):
        mcp_server.main(ARGS + ["--run-as-uid", "-1"])
