from pathlib import Path
import hashlib
import os
import socket
import struct
import sys
import threading
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))

from engineering_gate_core.models import AcceptanceCriterion, NormalizedOperation, OperationKind, Plan
from engineering_gate_core.governance_policy import RiskLevel, normalize_plan_risk
from engineering_gate_daemon.ipc import IpcServer, request
from engineering_gate_daemon.paths import DaemonPaths
from engineering_gate_daemon import approval_cli


def plan(target, kind=OperationKind.READ, root=""):
    return Plan("objective", (NormalizedOperation(kind, target, "rationale"),),
        (AcceptanceCriterion("a", "done", "verify"),), ("verify",), workspace_root=root)


@pytest.mark.parametrize(("target", "expected"), [
    (".env.production", RiskLevel.CRITICAL), ("keys/id_rsa", RiskLevel.CRITICAL),
    ("https://example.test/api", RiskLevel.HIGH), ("deploy/app", RiskLevel.CRITICAL),
    ("../outside", RiskLevel.CRITICAL), ("/other/workspace/file", RiskLevel.CRITICAL),
])
def test_plan_risk_normalizes_target_flags(target, expected):
    assert normalize_plan_risk(plan(target)) is expected


def test_plan_risk_rejects_unknown_and_malformed_operations():
    with pytest.raises(ValueError): normalize_plan_risk(plan("file", OperationKind.UNKNOWN))
    broken = Plan("objective", (), (AcceptanceCriterion("a", "done", "verify"),), ("verify",))
    with pytest.raises(ValueError): normalize_plan_risk(broken)


def test_ipc_absolute_deadline_releases_slow_client_and_serves_next_request(tmp_path):
    paths = DaemonPaths(tmp_path / "data", tmp_path / "run")
    paths.data_dir.mkdir(); paths.socket_dir.mkdir(mode=0o710)
    calls = []
    server = IpcServer(paths, lambda *args: calls.append(args[2]) or {"ok": True}, read_timeout=.06, request_deadline=.16)
    server.start()
    slow = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); slow.connect(str(paths.socket))
    slow.sendall(struct.pack("!I", 80) + b"{")
    started = time.monotonic()
    worker = threading.Thread(target=lambda: server.poll(1), daemon=True); worker.start()
    time.sleep(.11); slow.sendall(b" ")
    worker.join(.5)
    assert not worker.is_alive() and time.monotonic() - started < .4
    slow.close()
    worker = threading.Thread(target=lambda: server.poll(1), daemon=True); worker.start()
    assert request(paths.socket, operation="health", payload={}, request_id="next")["ok"]
    worker.join(1); server.close()
    assert calls == ["health"]


def test_approval_cli_checks_endpoint_pin_before_decisions(tmp_path, monkeypatch):
    key = b"k" * 32
    key_path = tmp_path / "daemon.pub"; key_path.write_bytes(key)
    pin = hashlib.sha256(key).hexdigest()
    args = type("Args", (), {"daemon_public_key": str(key_path), "daemon_fingerprint": pin,
                              "data_dir": str(tmp_path), "socket": "/run/gate.sock"})()
    seen = []
    monkeypatch.setattr(approval_cli, "request", lambda *a, **kw: seen.append(kw["operation"]) or
        {"ok": True, "data": {"daemon_key_fingerprint": pin}})
    approval_cli._authenticate_endpoint(args)
    assert seen == ["health"]
    monkeypatch.setattr(approval_cli, "request", lambda *a, **kw: {"ok": True, "data": {"daemon_key_fingerprint": "f" * 64}})
    with pytest.raises(SystemExit, match="fingerprint mismatch"):
        approval_cli._authenticate_endpoint(args)
    args.daemon_fingerprint = "0" * 64
    seen.clear()
    with pytest.raises(SystemExit, match="does not match fingerprint"):
        approval_cli._authenticate_endpoint(args)
    assert seen == []
    args.daemon_fingerprint = pin
    key_path.write_bytes(b"bad")
    with pytest.raises(SystemExit, match="exactly 32 bytes"):
        approval_cli._authenticate_endpoint(args)
    key_path.unlink()
    with pytest.raises(SystemExit, match="pin unavailable"):
        approval_cli._authenticate_endpoint(args)

