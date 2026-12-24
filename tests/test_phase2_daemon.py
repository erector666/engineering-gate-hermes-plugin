import hashlib
import json
import os
from pathlib import Path
import pwd
import sqlite3
import stat
import subprocess
import sys
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))

from engineering_gate_daemon.paths import DaemonPaths
from engineering_gate_daemon.provision import provision, unit_text
from engineering_gate_daemon.service import Daemon
from engineering_gate_daemon.state import open_state, schema_version
from engineering_gate_daemon.backup import backup_state, restore_state
from engineering_gate_daemon.migration import migrate_schema, migrate_legacy
from engineering_gate_daemon.keys import ensure_daemon_key, enroll_reviewer_public_key, encode_reviewer_public_key
from engineering_gate_core.models import RequesterIdentity
from engineering_gate_core.workflow import new_task


def service_ids():
    u = pwd.getpwnam("engineering-gate")
    return u.pw_uid, u.pw_gid


def as_service():
    uid, gid = service_ids()
    def drop():
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
    return drop


def as_nobody():
    uid, gid = pwd.getpwnam("nobody").pw_uid, pwd.getpwnam("nobody").pw_gid
    def drop():
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
    return drop


def set_service_owner(paths):
    uid, gid = service_ids()
    for p in (paths.data_dir, paths.keys, paths.backups, paths.runtime):
        p.mkdir(mode=0o700, parents=True, exist_ok=True); os.chown(p, uid, gid); os.chmod(p, 0o700)
    paths.socket_dir.mkdir(mode=0o710, parents=True, exist_ok=True)
    os.chown(paths.socket_dir, uid, gid); os.chmod(paths.socket_dir, 0o710)


def test_provision_dirs_key_and_unit(tmp_path):
    paths = DaemonPaths(tmp_path / "data")
    result = provision(paths, tmp_path / "daemon.service")
    assert result["uid"] == service_ids()[0]
    assert paths.data_dir.stat().st_uid == service_ids()[0] and stat.S_IMODE(paths.data_dir.stat().st_mode) == 0o700
    assert paths.state.exists() is False
    assert stat.S_IMODE(paths.daemon_private_key.stat().st_mode) == 0o600
    text = (tmp_path / "daemon.service").read_text()
    for item in ("User=engineering-gate", "Group=engineering-gate", "UMask=0077", "NoNewPrivileges=true", "ProtectSystem=strict", "ReadWritePaths="):
        assert item in text


def test_root_run_refused(tmp_path):
    if os.geteuid() != 0: pytest.skip("root refusal requires root")
    with pytest.raises(PermissionError): Daemon(DaemonPaths(tmp_path / "d")).run()


def test_service_daemon_starts_stops_and_releases_lock(tmp_path):
    import tempfile, shutil
    service_root = Path(tempfile.mkdtemp(prefix="eg-daemon-test-"))
    os.chmod(service_root, 0o755)
    paths = DaemonPaths(service_root / "d"); set_service_owner(paths)
    key = paths.daemon_private_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption, PublicFormat
    k = Ed25519PrivateKey.generate()
    key.write_bytes(k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())); os.chmod(key, 0o600); os.chown(key, *service_ids())
    paths.daemon_public_key.write_bytes(k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)); os.chmod(paths.daemon_public_key, 0o644); os.chown(paths.daemon_public_key, *service_ids())
    public_repo = service_root / "repo"
    shutil.copytree(ROOT / "engineering-gate", public_repo / "engineering-gate")
    python = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
    env = dict(os.environ, PYTHONPATH=str(public_repo / "engineering-gate"))
    proc = subprocess.Popen([python, "-m", "engineering_gate_daemon.cli", "run", "--data-dir", str(paths.data_dir)],
        env=env, preexec_fn=as_service(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        # Disk contention (full suite / fsync backlog) can delay startup beyond
        # 15s; readiness is bounded at 60s and still fails closed on process exit.
        for _ in range(1200):
            if paths.runtime_json.exists(): break
            if proc.poll() is not None: break
            time.sleep(.05)
        assert paths.runtime_json.exists(), proc.stderr.read().decode(errors="replace") if proc.poll() is not None else "daemon did not initialize within 60s"
        assert json.loads(paths.runtime_json.read_text())["pid"] == proc.pid
        # A second daemon must fail closed while the first holds the lock.
        blocked = subprocess.run([python, "-m", "engineering_gate_daemon.cli", "run", "--data-dir", str(paths.data_dir)],
            env=env, preexec_fn=as_service(), timeout=5, capture_output=True, text=True)
        assert blocked.returncode != 0, blocked.stdout + blocked.stderr
        proc.terminate(); assert proc.wait(timeout=5) == 0
        assert not paths.runtime_json.exists()
        # After clean shutdown the single-instance lock is released and a fresh
        # daemon can start and stop under the same service UID.
        second = subprocess.Popen([python, "-m", "engineering_gate_daemon.cli", "run", "--data-dir", str(paths.data_dir)],
            env=env, preexec_fn=as_service(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            for _ in range(1200):
                if paths.runtime_json.exists(): break
                if second.poll() is not None: break
                time.sleep(.05)
            assert paths.runtime_json.exists(), second.stderr.read().decode(errors="replace") if second.poll() is not None else "replacement daemon did not initialize within 60s"
            assert json.loads(paths.runtime_json.read_text())["pid"] == second.pid
            second.terminate(); assert second.wait(timeout=5) == 0
            assert not paths.runtime_json.exists()
        finally:
            if second.poll() is None: second.kill(); second.wait()
    finally:
        if proc.poll() is None: proc.kill(); proc.wait()
        shutil.rmtree(service_root, ignore_errors=True)


def test_protected_state_permissions_symlink_and_bad_database(tmp_path):
    paths = DaemonPaths(tmp_path / "d"); paths.data_dir.mkdir(mode=0o700)
    paths.state.symlink_to(tmp_path / "other")
    with pytest.raises(Exception): open_state(paths)
    paths.state.unlink(); paths.state.write_text("not sqlite"); os.chmod(paths.state, 0o600)
    with pytest.raises(Exception): open_state(paths)
    os.chmod(paths.state, 0o644)
    with pytest.raises(PermissionError): open_state(paths)


def test_daemon_key_separate_reviewer_public_enrollment(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    paths = DaemonPaths(tmp_path / "d"); paths.data_dir.mkdir(mode=0o700); paths.keys.mkdir(mode=0o700)
    pub = ensure_daemon_key(paths)
    store, _ = open_state(paths)
    reviewer_private = Ed25519PrivateKey.generate()
    reviewer_public = reviewer_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    reviewer = tmp_path / "reviewer-key.json"
    reviewer.write_text(encode_reviewer_public_key(
        key_id="rk", reviewer_id="reviewer", reviewer_provider="test", public_key=reviewer_public))
    os.chmod(reviewer, 0o600)
    record = enroll_reviewer_public_key(store, "rk", "reviewer", "test", reviewer)
    assert record.public_key == reviewer_public and pub != record.public_key
    # Raw 32-byte .pub files are deliberately rejected; explicit encoding is required.
    raw_pub = tmp_path / "raw.pub"
    raw_pub.write_bytes(reviewer_public)
    os.chmod(raw_pub, 0o600)
    with pytest.raises(ValueError):
        enroll_reviewer_public_key(store, "raw", "reviewer", "test", raw_pub)
    # A private key is not a valid public-key envelope.
    reviewer_private_file = tmp_path / "private.key"
    reviewer_private_file.write_bytes(reviewer_private.private_bytes_raw())
    os.chmod(reviewer_private_file, 0o600)
    with pytest.raises(Exception):
        enroll_reviewer_public_key(store, "bad", "reviewer", "test", reviewer_private_file)
    assert not any(p.name == "private" for p in paths.keys.iterdir())


def test_dry_run_upgrade_backup_restore_and_schema_reject(tmp_path):
    paths = DaemonPaths(tmp_path / "d"); paths.data_dir.mkdir(mode=0o700)
    store, _ = open_state(paths); record = new_task("a", "one", RequesterIdentity("u")); store.create(record)
    dry = migrate_schema(paths, dry_run=True); assert dry["backup"] is None and dry["before"] == 5
    backup = backup_state(paths)
    assert sqlite3.connect(backup).execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    store.transition("a", __import__('engineering_gate_core.workflow', fromlist=['Event']).Event.CANCEL)
    restore_state(paths, backup)
    assert open_state(paths)[0].load("a") == record
    with sqlite3.connect(paths.state) as db: db.execute("UPDATE metadata SET value='999' WHERE key='schema_version'")
    with pytest.raises(Exception): open_state(paths)


def test_legacy_migration_strips_authority_and_dry_run_is_read_only(tmp_path):
    from dataclasses import replace
    from engineering_gate_core.models import TaskState, PlanRevision, ApprovalRequest, ApprovalReceipt, PlanDigest
    from engineering_gate_core.state_store import StateStore, _record_json
    paths = DaemonPaths(tmp_path / "d"); paths.data_dir.mkdir(mode=0o700)
    source = tmp_path / "engineering-gate-state.sqlite3"; legacy = StateStore(source)
    rec = new_task("legacy", "objective", RequesterIdentity("u"))
    rec = replace(rec, state=TaskState.IMPLEMENTING, revision=PlanRevision(2), approval_request=ApprovalRequest(rec.task_id, PlanRevision(2), PlanDigest("a"*64), "req"))
    with sqlite3.connect(source) as db:
        db.execute("INSERT INTO task_state VALUES(?,?)", ("legacy", _record_json(rec)))
    sidecar = tmp_path / "engineering-gate-approvals.sqlite3"; sidecar.write_bytes(b"do not read/import")
    before = paths.state.exists()
    report = migrate_legacy(paths, source, sidecar, dry_run=True)
    assert report["imported"] == 1 and paths.state.exists() == before
    report = migrate_legacy(paths, source, sidecar)
    imported = open_state(paths)[0].load("legacy")
    assert imported.state is TaskState.PLAN and imported.revision == 3
    assert imported.approval_request is None and imported.permit is None and imported.mutation_authorization is None
    assert report["invalidated_approvals_leases"] == 1
    assert not list(paths.backups.glob("*"))


def _service_repo(service_root):
    import shutil
    public_repo = service_root / "repo"
    shutil.copytree(ROOT / "engineering-gate", public_repo / "engineering-gate")
    python = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
    env = dict(os.environ, PYTHONPATH=str(public_repo / "engineering-gate"))
    return public_repo, python, env


def test_agent_uid_cannot_read_or_write_protected_daemon_tree(tmp_path):
    import tempfile
    service_root = Path(tempfile.mkdtemp(prefix="eg-daemon-access-"))
    os.chmod(service_root, 0o755)
    try:
        paths = DaemonPaths(service_root / "data")
        provision(paths)
        public_repo, python, env = _service_repo(service_root)
        init = subprocess.run(
            [python, "-m", "engineering_gate_daemon.cli", "initialize", "--data-dir", str(paths.data_dir)],
            env=env, preexec_fn=as_service(), capture_output=True, text=True, timeout=30,
        )
        assert init.returncode == 0, init.stdout + init.stderr
        # The daemon-owned state exists and is service-owned.
        assert paths.state.exists()
        assert paths.state.stat().st_uid == service_ids()[0]
        assert stat.S_IMODE(paths.state.stat().st_mode) == 0o600
        # Agent/worker UID cannot read state/keys/backups/runtime or list data_dir.
        denied_script = (
            "import os,pathlib,sys; p=pathlib.Path(sys.argv[1]); "
            "open(p,'rb').read(1) if p.is_file() else os.listdir(p)"
        )
        for target in (paths.state, paths.daemon_private_key, paths.backups, paths.data_dir):
            result = subprocess.run(
                [python, "-c", denied_script, str(target)], env=env, preexec_fn=as_nobody(),
                capture_output=True, text=True, timeout=10,
            )
            assert result.returncode != 0, (target, result.stdout, result.stderr)
        # Agent/worker UID cannot append to the state file or key.
        write_script = "import pathlib,sys; open(pathlib.Path(sys.argv[1]),'ab').write(b'x')"
        for target in (paths.state, paths.daemon_private_key):
            result = subprocess.run(
                [python, "-c", write_script, str(target)], env=env, preexec_fn=as_nobody(),
                capture_output=True, text=True, timeout=10,
            )
            assert result.returncode != 0, (target, result.stdout, result.stderr)
    finally:
        import shutil
        shutil.rmtree(service_root, ignore_errors=True)


def test_reopen_marks_reserved_lease_consumed_uncertain(tmp_path):
    import datetime
    paths = DaemonPaths(tmp_path / "d")
    paths.data_dir.mkdir(mode=0o700)
    store = open_state(paths)[0]
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
    connection = sqlite3.connect(paths.state)
    connection.execute("INSERT INTO reviewer_keys VALUES(?,?,?,?,?,?,?)",
                       ("rk", "reviewer", "test", b"r" * 32, 1, 0, now))
    connection.execute("INSERT INTO signed_verdicts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       ("rv", "p" * 64, "t", "rk", b"{}", b"s" * 64, "approve", "reviewer", "test",
                        "implementer", 1, "a" * 64, "b" * 64, now, now))
    connection.execute("INSERT INTO mutation_leases VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       ("auth", "rv", "t", 1, "a" * 64, "b" * 64, "reviewer", "test", "implementer",
                        "rk", now, now, "2099-01-01T00:00:00Z", "RESERVED", "reservation", "c" * 64))
    connection.commit(); connection.close()
    reopened, report = open_state(paths)
    assert report["recovered_reserved_leases"] == 1
    assert reopened.get_authorization("auth").status.value == "CONSUMED_UNCERTAIN"
    # A second reopen cannot restore the lease to ACTIVE or RESERVED.
    reopened2, report2 = open_state(paths)
    assert report2["recovered_reserved_leases"] == 0
    assert reopened2.get_authorization("auth").status.value == "CONSUMED_UNCERTAIN"


def test_actual_v4_schema_migration_backs_up_and_upgrades(tmp_path):
    paths = DaemonPaths(tmp_path / "d")
    paths.data_dir.mkdir(mode=0o700)
    store, _ = open_state(paths)
    from engineering_gate_core.models import RequesterIdentity
    from engineering_gate_core.workflow import new_task
    store.create(new_task("before", "v4", RequesterIdentity("u")))
    connection = sqlite3.connect(paths.state)
    connection.execute("DROP TABLE authorization_audit")
    connection.execute("DROP TABLE mutation_leases")
    connection.execute("DROP TABLE signed_verdicts")
    connection.execute("DROP TABLE reviewer_keys")
    connection.execute("UPDATE metadata SET value='4' WHERE key='schema_version'")
    connection.commit(); connection.close()
    dry = migrate_schema(paths, dry_run=True)
    assert dry["before"] == 4 and dry["after"] == 4 and dry["backup"] is None
    assert schema_version(paths.state) == 4
    applied = migrate_schema(paths)
    assert applied["before"] == 4 and applied["after"] == 5 and applied["backup"]
    assert schema_version(paths.state) == 5
    assert open_state(paths)[0].load("before").task.objective == "v4"


def test_restore_rejects_malformed_backup_and_bad_target(tmp_path):
    paths = DaemonPaths(tmp_path / "d")
    paths.data_dir.mkdir(mode=0o700)
    open_state(paths)
    bad = tmp_path / "bad.sqlite3"
    bad.write_bytes(b"not sqlite")
    os.chmod(bad, 0o600)
    with pytest.raises(Exception):
        restore_state(paths, bad)
    os.chmod(bad, 0o644)
    with pytest.raises(PermissionError):
        restore_state(paths, bad)
