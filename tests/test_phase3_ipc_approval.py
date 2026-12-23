"""Adversarial Phase 3 IPC, config and approval storage contracts."""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import sqlite3
import struct
import sys
import threading
from datetime import datetime, timedelta, timezone

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))

from engineering_gate_daemon.approval_store import ApprovalStore, ApprovalStoreError, ApprovalReplayError
from engineering_gate_daemon.config import load_config, write_config, DEFAULT_POLICY
from engineering_gate_daemon.ipc import (IpcServer, ProtocolError, recv_frame, validate_request,
                                          PROTOCOL_VERSION, MAX_FRAME_BYTES, request)
from engineering_gate_daemon.paths import DaemonPaths
from engineering_gate_daemon.ipc import ROLE_PERMISSIONS


def _paths(tmp_path):
    paths = DaemonPaths(tmp_path / "data", tmp_path / "run")
    paths.data_dir.mkdir(mode=0o700)
    paths.socket_dir.mkdir(mode=0o710)
    return paths


def test_ipc_rejects_duplicate_malformed_oversized_and_bad_envelopes():
    for raw in (b'{"version":1,"version":1}', b'{broken', b'[]'):
        left, right = socket.socketpair()
        right.sendall(struct.pack("!I", len(raw)) + raw)
        with pytest.raises(ProtocolError):
            recv_frame(left)
        left.close(); right.close()
    left, right = socket.socketpair()
    right.sendall(struct.pack("!I", MAX_FRAME_BYTES + 1))
    with pytest.raises(ProtocolError):
        recv_frame(left)
    left.close(); right.close()
    base = {"version": 1, "request_id": "x", "operation": "health", "payload": {}}
    with pytest.raises(ProtocolError): validate_request({**base, "version": True})
    with pytest.raises(ProtocolError): validate_request({**base, "request_id": "bad id"})
    with pytest.raises(ProtocolError): validate_request({**base, "operation": "unknown"})
    with pytest.raises(ProtocolError): validate_request({**base, "payload": {"role": "approver"}})


def test_real_unix_socket_uses_peer_uid_and_dispatch_role(tmp_path):
    paths = _paths(tmp_path)
    seen = []
    def dispatch(peer, request_id, operation, payload):
        seen.append((peer.uid, operation, payload))
        return {"uid": peer.uid}
    server = IpcServer(paths, dispatch)
    server.start()
    thread = threading.Thread(target=lambda: server.poll(2), daemon=True)
    thread.start()
    response = request(paths.socket, operation="health", payload={}, request_id="test")
    thread.join(3)
    server.close()
    assert response["ok"] is True
    assert seen and seen[0][0] == os.getuid()
    # The identity observed by dispatch comes from kernel peer credentials.
    assert response["data"]["uid"] == os.getuid()


def test_socket_symlink_and_replacement_are_rejected(tmp_path):
    paths = _paths(tmp_path)
    paths.socket.symlink_to(tmp_path / "victim")
    server = IpcServer(paths, lambda *args: {})
    with pytest.raises(PermissionError): server.start()


def test_missing_policy_is_fail_closed_and_duplicate_or_unknown_config_fails(tmp_path):
    paths = _paths(tmp_path)
    policy = load_config(paths).policy
    assert policy == DEFAULT_POLICY
    assert all(policy.requires_human(risk) for risk in __import__("engineering_gate_core.governance_policy", fromlist=["RiskLevel"]).RiskLevel)
    paths.config.write_text('{"version":"engineering-gate-daemon-config-v1","version":"x"}')
    os.chmod(paths.config, 0o600)
    with pytest.raises(ValueError): load_config(paths)
    write_config(paths, approver_uids=[], builder_uids=[], policy_version="p1", required_for=["alien"])
    with pytest.raises(ValueError): load_config(paths)


def test_approval_store_expiry_replay_and_binding(tmp_path):
    paths = _paths(tmp_path)
    store = ApprovalStore(paths)
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    record = store.create_receipt(task_id="t", plan_revision=2, plan_digest="a" * 64,
        approval_request_id="r", approver_uid=10, approver_gid=20, policy_version="p1",
        decision="approve", ttl_seconds=10, now=now)
    with pytest.raises(ApprovalStoreError, match="binding"):
        store.consume_receipt(receipt_id=record["receipt_id"], task_id="t", plan_revision=3,
            plan_digest="a" * 64, approval_request_id="r", now=now + timedelta(seconds=1))
    with pytest.raises(ApprovalStoreError, match="expired"):
        store.consume_receipt(receipt_id=record["receipt_id"], task_id="t", plan_revision=2,
            plan_digest="a" * 64, approval_request_id="r", now=now + timedelta(seconds=10))
    fresh = store.create_receipt(task_id="u", plan_revision=1, plan_digest="b" * 64,
        approval_request_id="s", approver_uid=10, approver_gid=20, policy_version="p1",
        decision="approve", ttl_seconds=10, now=now)
    kwargs = dict(receipt_id=fresh["receipt_id"], task_id="u", plan_revision=1,
                  plan_digest="b" * 64, approval_request_id="s", now=now + timedelta(seconds=1))
    store.consume_receipt(**kwargs)
    with pytest.raises(ApprovalReplayError): store.consume_receipt(**kwargs)


def test_approval_store_detects_database_tampering(tmp_path):
    paths = _paths(tmp_path)
    store = ApprovalStore(paths)
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    rec = store.create_receipt(task_id="t", plan_revision=0, plan_digest="c" * 64,
        approval_request_id="q", approver_uid=4, approver_gid=5, policy_version="p",
        decision="approve", ttl_seconds=20, now=now)
    with sqlite3.connect(paths.approvals) as db:
        db.execute("UPDATE approval_receipts SET plan_digest=? WHERE receipt_id=?", ("d" * 64, rec["receipt_id"]))
    with pytest.raises(ApprovalStoreError, match="integrity"):
        store.consume_receipt(receipt_id=rec["receipt_id"], task_id="t", plan_revision=0,
            plan_digest="d" * 64, approval_request_id="q", now=now + timedelta(seconds=1))


def test_policy_waiver_is_separate_bound_single_use_artifact(tmp_path):
    paths = _paths(tmp_path)
    store = ApprovalStore(paths)
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    waiver = store.create_waiver(task_id="task", plan_revision=4, plan_digest="e" * 64,
        approval_request_id="req", policy_version="policy-7", risk_level="low", ttl_seconds=30, now=now)
    assert waiver["decision"] == "waived"
    assert "approver_uid" not in waiver
    with sqlite3.connect(paths.approvals) as db:
        assert db.execute("SELECT count(*) FROM policy_waivers").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM approval_receipts").fetchone()[0] == 0
    kwargs = dict(waiver_id=waiver["waiver_id"], task_id="task", plan_revision=4,
                  plan_digest="e" * 64, approval_request_id="req", policy_version="policy-7",
                  risk_level="low", now=now + timedelta(seconds=1))
    consumed = store.consume_waiver(**kwargs)
    assert consumed["consumed_at"] is not None
    with pytest.raises(ApprovalReplayError):
        store.consume_waiver(**kwargs)


def test_waiver_operations_are_builder_only_and_have_strict_schemas():
    assert "approval.waiver" in ROLE_PERMISSIONS["builder"]
    assert "approval.consume_waiver" in ROLE_PERMISSIONS["builder"]
    assert "approval.waiver" not in ROLE_PERMISSIONS["approver"]
    assert "approval.consume_waiver" not in ROLE_PERMISSIONS["approver"]
    base = {"task_id": "t", "plan_revision": 1, "plan_digest": "a" * 64,
            "approval_request_id": "r"}
    validate_request({"version": 1, "request_id": "x", "operation": "approval.waiver", "payload": base})
    with pytest.raises(ProtocolError):
        validate_request({"version": 1, "request_id": "x", "operation": "approval.waiver",
                          "payload": {**base, "policy_version": "agent-claim"}})
