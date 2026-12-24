import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))

from engineering_gate_daemon.approval_store import ApprovalStore
from engineering_gate_daemon.backup import backup_state, restore_state
from engineering_gate_daemon.paths import DaemonPaths
from engineering_gate_daemon.permit_ledger import PermitLedger, PermitLedgerError
from engineering_gate_daemon.state import open_state
from engineering_gate_core.models import RequesterIdentity
from engineering_gate_core.workflow import new_task


def _setup(tmp_path, approvals=False):
    paths = DaemonPaths(tmp_path / "data")
    paths.data_dir.mkdir(mode=0o700)
    store, _ = open_state(paths)
    store.create(new_task("task", "objective", RequesterIdentity("u")))
    ledger = PermitLedger(paths.permits)
    common = dict(task_id="task", workspace="/w", digest="d", expires_at="2030-01-01T00:00:00Z",
                  now="2029-01-01T00:00:00Z", plan_revision=2, plan_digest="plan", budget=5)
    ids = ["reserved", "consumed", "uncertain"]
    with sqlite3.connect(paths.permits) as db:
        for i, (pid, status) in enumerate(zip(ids, ("RESERVED", "CONSUMED", "CONSUMED_UNCERTAIN"))):
            db.execute("INSERT INTO permits(permit_id,task_id,workspace,operation,digest,status,expires_at,created_at,outcome,plan_revision,plan_digest,budget) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                       (pid, "task", "/w", f"op-{i}", "d", status, common["expires_at"], common["now"], None, 2, "plan", 5))
            db.execute("INSERT INTO permit_audit(permit_id,status,at,detail) VALUES(?,?,?,?)", (pid, status, common["now"], "fixture"))
    if approvals:
        ApprovalStore(paths).create_receipt(task_id="task", plan_revision=0, plan_digest="a" * 64,
            approval_request_id="request", approver_uid=1, approver_gid=1, policy_version="p1",
            decision="approve", ttl_seconds=3600)
    return paths, store, ledger, common, ids


def test_restore_invalidates_all_permits_and_preserves_audit(tmp_path):
    paths, store, ledger, common, ids = _setup(tmp_path)
    backup = backup_state(paths)
    assert backup.with_suffix(backup.suffix + ".permits.sqlite3").exists()
    restore_state(paths, backup)
    restored = PermitLedger(paths.permits)
    assert [restored.status(pid) for pid in ids] == ["CONSUMED_UNCERTAIN"] * 3
    with sqlite3.connect(paths.permits) as db:
        assert db.execute("SELECT COUNT(*) FROM permit_audit WHERE detail LIKE 'RESTORE_INVALIDATED%'").fetchone()[0] == 3
    with pytest.raises(PermitLedgerError):
        restored.reserve(operation="new-op", **common)


@pytest.mark.parametrize("damage", ["tampered", "missing", "malformed"])
def test_bad_permit_companion_refused_before_live_state_changes(tmp_path, damage):
    paths, store, _, _, _ = _setup(tmp_path)
    backup = backup_state(paths)
    store.transition("task", __import__("engineering_gate_core.workflow", fromlist=["Event"]).Event.CANCEL)
    companion = backup.with_suffix(backup.suffix + ".permits.sqlite3")
    if damage == "missing":
        companion.unlink()
        companion.with_suffix(companion.suffix + ".json").unlink()
    elif damage == "tampered":
        companion.write_bytes(companion.read_bytes() + b"x")
    else:
        with sqlite3.connect(companion) as db:
            db.execute("ALTER TABLE permits ADD COLUMN unexpected TEXT")
        import hashlib, json
        manifest_path = companion.with_suffix(companion.suffix + ".json")
        manifest = json.loads(manifest_path.read_text())
        manifest["sha256"] = hashlib.sha256(companion.read_bytes()).hexdigest()
        manifest_path.write_text(json.dumps(manifest) + "\n")
    with pytest.raises(ValueError):
        restore_state(paths, backup)
    assert open_state(paths)[0].load("task").state.value == "cancelled"


def test_restore_approvals_and_permits_companions_together(tmp_path):
    paths, _, _, _, _ = _setup(tmp_path, approvals=True)
    backup = backup_state(paths)
    assert backup.with_suffix(backup.suffix + ".approvals.sqlite3").exists()
    assert backup.with_suffix(backup.suffix + ".permits.sqlite3").exists()
    result = restore_state(paths, backup)
    assert result["invalidated_approval_artifacts"] and result["invalidated_permit_artifacts"]


def test_verification_journal_backup_round_trip_and_missing_guard(tmp_path):
    from engineering_gate_verification.frozen import FrozenStore
    paths, store, _, _, _ = _setup(tmp_path)
    journal=FrozenStore(paths.verification)
    journal.record('task',1,'a'*64,'snap','b'*64,1,'{}')
    backup=backup_state(paths)
    companion=backup.with_suffix(backup.suffix+'.verification.sqlite3')
    assert companion.exists()
    paths.verification.unlink(); FrozenStore(paths.verification)
    restore_state(paths,backup)
    with sqlite3.connect(paths.verification) as db: assert db.execute('SELECT COUNT(*) FROM evidence').fetchone()[0]==1
    companion.unlink(); companion.with_suffix(companion.suffix+'.json').unlink()
    with pytest.raises(ValueError): restore_state(paths,backup)


@pytest.mark.parametrize('damage',['tampered','malformed'])
def test_bad_verification_companion_refused(tmp_path,damage):
    import hashlib, json
    from engineering_gate_verification.frozen import FrozenStore
    paths,_,_,_,_=_setup(tmp_path)
    FrozenStore(paths.verification)
    backup=backup_state(paths)
    companion=backup.with_suffix(backup.suffix+'.verification.sqlite3')
    if damage=='tampered':
        companion.write_bytes(companion.read_bytes()+b'x')
    else:
        with sqlite3.connect(companion) as db: db.execute('ALTER TABLE evidence ADD COLUMN unexpected TEXT')
        manifest_path=companion.with_suffix(companion.suffix+'.json')
        manifest=json.loads(manifest_path.read_text()); manifest['sha256']=hashlib.sha256(companion.read_bytes()).hexdigest()
        manifest_path.write_text(json.dumps(manifest)+'\n')
    with pytest.raises(ValueError): restore_state(paths,backup)
    assert open_state(paths)[0].load('task').state.value=='inspect'
