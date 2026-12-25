from datetime import datetime, timezone

import pytest

from engineering_gate_daemon.approval_store import ApprovalStore
from engineering_gate_daemon.config import DaemonConfig, DEFAULT_POLICY, _parse_roles
from engineering_gate_daemon.ipc import ProtocolError, validate_payload
from engineering_gate_daemon.operations_store import OperationsStore
from engineering_gate_core.governance_policy import RiskLevel
from engineering_gate_core.operations_policy import TaskBudget


SID = "S-1-5-21-123456789-123456789-123456789-1001"


@pytest.mark.parametrize("roles", [
    {"approver": [12, SID], "builder": [13], "oversight": [SID + "-2"]},
])
def test_roles_accept_uid_sid_and_actor_lookup(roles):
    parsed = _parse_roles(roles)
    cfg = DaemonConfig(1, parsed["approver"], parsed["builder"], DEFAULT_POLICY,
                       oversight_uids=parsed["oversight"])
    assert cfg.role_for_actor(12) == "approver"
    assert cfg.role_for_actor(SID) == "approver"
    assert cfg.role_for_uid(12) == "approver"
    assert cfg.role_for_uid(SID) == "approver"
    assert cfg.role_for_actor(SID + "-2") == "oversight"


@pytest.mark.parametrize("roles", [
    {"approver": ["S-1-x"], "builder": []},
    {"approver": [-1], "builder": []},
    {"approver": [True], "builder": []},
    {"approver": [SID, SID], "builder": []},
    {"approver": [SID], "builder": [SID]},
])
def test_roles_reject_invalid_or_overlapping_identity(roles):
    with pytest.raises(ValueError):
        _parse_roles(roles)


def test_assign_owner_payload_accepts_only_uid_or_sid():
    validate_payload("task.assign_owner", {"task_id": "t", "owner_uid": SID})
    validate_payload("task.assign_owner", {"task_id": "t", "owner_uid": 0})
    for value in ("S-1-x", "S-1-5-1/2", True, -1, None):
        with pytest.raises(ProtocolError):
            validate_payload("task.assign_owner", {"task_id": "t", "owner_uid": value})


def test_sid_approval_receipt_reads_and_verifies_digest(tmp_path):
    from engineering_gate_daemon.paths import DaemonPaths
    from engineering_gate_platform import current_platform
    paths = DaemonPaths(tmp_path / "data", tmp_path / "run")
    platform = current_platform()
    platform.ensure_private_dir(paths.data_dir, identity=platform.current_identity(), mode=0o700)
    platform.ensure_private_dir(paths.socket_dir, identity=platform.current_identity(), mode=0o710)
    store = ApprovalStore(paths)
    record = store.create_receipt(task_id="t", plan_revision=1, plan_digest="a" * 64,
        approval_request_id="r", approver_uid=SID, approver_gid=0, policy_version="p",
        decision="approve", ttl_seconds=60, now=datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert store.get_receipt(record["receipt_id"]) == record


def test_operations_owner_accepts_sid_and_rejects_other_identity(tmp_path):
    store = OperationsStore(tmp_path / "operations.db")
    store.ensure_task("t", 1, "a" * 64, RiskLevel.LOW, TaskBudget(2, 60, 2, 100, 1.0, 2, 2))
    store.assign_builder_owner("t", SID, authority_uid="S-1-5-21-9")
    store.require_builder_owner("t", SID)
    with pytest.raises(PermissionError, match="another builder"):
        store.require_builder_owner("t", SID + "-2")
