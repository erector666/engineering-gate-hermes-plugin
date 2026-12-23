import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))

from adapters.thin import AdapterDenied, CAPABILITY_MANIFEST, ThinHarnessAdapter
from engineering_gate_daemon.remote import RemoteConnectorRegistry, RemoteOperation, RemoteDenied
from engineering_gate_daemon.ipc import ProtocolError, ROLE_PERMISSIONS, validate_request


def test_thin_manifest_and_preflight_rejections_do_not_touch_socket():
    calls = []
    adapter = ThinHarnessAdapter("/unused", expected_fingerprint="a" * 64,
                                 request_fn=lambda *a, **kw: calls.append((a, kw)))
    assert CAPABILITY_MANIFEST == {"version": 1, "tools": {"write_file": {"arguments": {"path": "relative_posix_path", "content": "str"}, "operation_kind": "write"}}, "supported_operation_kinds": ["write"], "remote_operations": [], "human_approval": False, "model_escalation": False}
    binding = dict(task_id="t", plan_revision=1, plan_digest="b" * 64, approval_request_id="r")
    for name, args in (("exec", {}), ("write_file", {"path": "a", "content": "x", "role": "approver"}), ("write_file", {"path": "a"}), ("write_file", {"path": "../escape", "content": "x"})):
        with pytest.raises(AdapterDenied): adapter.call(name, args, **binding)
    assert calls == []


def test_thin_adapter_pins_health_and_sends_exact_apply_payload():
    calls = []
    def request(path, *, operation, payload, request_id):
        calls.append((operation, payload))
        return {"ok": True, "data": {"daemon_key_fingerprint": "c" * 64}} if operation == "health" else {"ok": True}
    adapter = ThinHarnessAdapter("/socket", expected_fingerprint="c" * 64, request_fn=request)
    result = adapter.write_file({"path": "src/out.txt", "content": "ok"}, task_id="t", plan_revision=2, plan_digest="d"*64, approval_request_id="r")
    assert result["ok"] and calls == [("health", {}), ("execution.apply", {"task_id":"t","plan_revision":2,"plan_digest":"d"*64,"approval_request_id":"r","operation_kind":"write","target":"src/out.txt","content":"ok"})]
    mismatch = ThinHarnessAdapter("/socket", expected_fingerprint="e"*64, request_fn=request)
    before = len(calls)
    with pytest.raises(AdapterDenied): mismatch.write_file({"path":"a","content":"x"}, task_id="t", plan_revision=0, plan_digest="d"*64, approval_request_id="r")
    assert len(calls) == before + 1


def test_remote_registry_exact_allowlist_and_default_deny(monkeypatch):
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "ambient-secret-must-not-be-forwarded")
    calls = []
    class Fake:
        def execute(self, operation): calls.append(operation); return "ok"
    registry = RemoteConnectorRegistry()
    allowed = RemoteOperation("fake", "repo/item", "update", "a"*64, "credential:opaque")
    registry.register("fake", Fake(), allowed={"repo/item": {"update"}})
    assert registry.dispatch(allowed) == "ok" and calls == [allowed]
    for op in (RemoteOperation("fake","repo/other","update","a"*64), RemoteOperation("fake","repo/item","delete","a"*64), RemoteOperation("missing","repo/item","update","a"*64)):
        with pytest.raises(RemoteDenied): registry.dispatch(op)
    registry.register("off", Fake(), allowed={"r": {"a"}}, enabled=False)
    with pytest.raises(RemoteDenied): registry.dispatch(RemoteOperation("off","r","a","b"*64))
    assert calls == [allowed]
    assert calls[0].credential_ref == "credential:opaque"
    assert "ambient-secret-must-not-be-forwarded" not in repr(calls[0])
    with pytest.raises(ValueError): RemoteOperation("x","r","a","bad")
    with pytest.raises(ValueError): RemoteOperation("x","r","a","a"*64,"secret value")


def test_remote_ipc_is_builder_only_bounded_and_daemon_default_denies():
    payload = {"task_id":"t","plan_revision":1,"plan_digest":"a"*64,"approval_request_id":"r","connector_id":"c","resource":"r","action":"a","parameters_digest":"b"*64,"credential_ref":None}
    assert validate_request({"version":1,"request_id":"r","operation":"execution.apply_remote","payload":payload})[0] == "execution.apply_remote"
    assert "execution.apply_remote" in ROLE_PERMISSIONS["builder"] and "execution.apply_remote" not in ROLE_PERMISSIONS["approver"]
    with pytest.raises(ProtocolError): validate_request({"version":1,"request_id":"r","operation":"execution.apply_remote","payload":{**payload,"permit":"x"}})
    from engineering_gate_daemon.service import Daemon
    daemon = Daemon(None)
    daemon._require_execution_binding = lambda _: (None, None)
    with pytest.raises(PermissionError, match="not configured"):
        daemon._execution_apply_remote(payload)


def test_adapter_does_not_replace_os_workspace_boundary():
    # The Phase 4 provisioning test exercises this OS enforcement without plugin callbacks.
    from tests.test_phase4_execution_permit import test_protected_workspace_denies_builder_and_daemon_os_writes
    assert callable(test_protected_workspace_denies_builder_and_daemon_os_writes)
