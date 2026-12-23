import hashlib
import json
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))

from engineering_gate_daemon.backup import backup_state, restore_state
from engineering_gate_daemon.paths import DaemonPaths
from engineering_gate_daemon.state import open_state
from engineering_gate_daemon.approval_store import ApprovalStore, ApprovalStoreError
from engineering_gate_core.models import RequesterIdentity
from engineering_gate_core.workflow import new_task


def setup_paths(root):
    paths = DaemonPaths(root / "d")
    paths.data_dir.mkdir(mode=0o700)
    store, _ = open_state(paths)
    store.create(new_task("task", "objective", RequesterIdentity("u")))
    approvals = ApprovalStore(paths)
    receipt = approvals.create_receipt(task_id="task", plan_revision=0, plan_digest="a" * 64,
        approval_request_id="request", approver_uid=1, approver_gid=1, policy_version="p1",
        decision="approve", ttl_seconds=3600)
    waiver = approvals.create_waiver(task_id="task", plan_revision=0, plan_digest="b" * 64,
        approval_request_id="waiver-request", policy_version="p1", risk_level="high", ttl_seconds=3600)
    return paths, store, approvals, receipt, waiver


def test_backup_restores_history_but_invalidates_approval_authority(tmp_path):
    paths, store, approvals, receipt, waiver = setup_paths(tmp_path)
    backup = backup_state(paths)
    assert backup.exists()
    assert backup.with_suffix(backup.suffix + ".approvals.sqlite3").exists()
    store.transition("task", __import__("engineering_gate_core.workflow", fromlist=["Event"]).Event.CANCEL)
    result = restore_state(paths, backup)
    assert result["invalidated_approval_artifacts"] is True
    restored = open_state(paths)[0].load("task")
    assert restored.approval_consumption is None
    assert restored.approval is None and restored.approval_request is None and restored.permit is None
    approvals = ApprovalStore(paths)
    assert approvals.get_receipt(receipt["receipt_id"])["consumed_at"] is not None
    assert approvals.get_waiver(waiver["waiver_id"])["consumed_at"] is not None
    assert any(row[3] == "RESTORE_INVALIDATED" for row in approvals.audit())
    assert any(row[3] == "WAIVER_RESTORE_INVALIDATED" for row in approvals.audit())
    with pytest.raises(ApprovalStoreError):
        approvals.consume_receipt(receipt_id=receipt["receipt_id"], task_id="task", plan_revision=0,
            plan_digest="a" * 64, approval_request_id="request")
    with pytest.raises(ApprovalStoreError):
        approvals.consume_waiver(waiver_id=waiver["waiver_id"], task_id="task", plan_revision=0,
            plan_digest="b" * 64, approval_request_id="waiver-request", policy_version="p1", risk_level="high")


def test_tampered_approval_companion_rejected_before_state_change(tmp_path):
    paths, store, _, _, _ = setup_paths(tmp_path)
    backup = backup_state(paths)
    store.transition("task", __import__("engineering_gate_core.workflow", fromlist=["Event"]).Event.CANCEL)
    companion = backup.with_suffix(backup.suffix + ".approvals.sqlite3")
    with companion.open("ab") as f:
        f.write(b"tamper")
    with pytest.raises(ValueError, match="SHA-256"):
        restore_state(paths, backup)
    assert open_state(paths)[0].load("task").state.value == "cancelled"


def test_missing_approval_companion_fails_closed(tmp_path):
    paths, store, _, _, _ = setup_paths(tmp_path)
    backup = backup_state(paths)
    backup.with_suffix(backup.suffix + ".approvals.sqlite3").unlink()
    backup.with_suffix(backup.suffix + ".approvals.sqlite3.json").unlink()
    with pytest.raises(ValueError, match="companion is missing"):
        restore_state(paths, backup)


def test_approval_schema_mismatch_rejected(tmp_path):
    paths, store, _, _, _ = setup_paths(tmp_path)
    backup = backup_state(paths)
    companion = backup.with_suffix(backup.suffix + ".approvals.sqlite3")
    with sqlite3.connect(companion) as db:
        db.execute("ALTER TABLE policy_waivers ADD COLUMN unexpected TEXT")
    manifest_path = companion.with_suffix(companion.suffix + ".json")
    manifest = json.loads(manifest_path.read_text())
    manifest["sha256"] = hashlib.sha256(companion.read_bytes()).hexdigest()
    manifest_path.write_text(json.dumps(manifest) + "\n")
    with pytest.raises(ValueError, match="columns"):
        restore_state(paths, backup)
