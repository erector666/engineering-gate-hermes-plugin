import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))

from engineering_gate_daemon.backup import backup_state, restore_state
from engineering_gate_daemon.keys import encode_reviewer_public_key
from engineering_gate_daemon.paths import DaemonPaths
from engineering_gate_daemon.provision import provision
from engineering_gate_daemon.service import Daemon
from engineering_gate_daemon.state import open_state
from engineering_gate_core.models import RequesterIdentity
from engineering_gate_core.workflow import new_task


def service_ids():
    user = pwd.getpwnam("engineering-gate")
    return user.pw_uid, user.pw_gid


def as_service():
    uid, gid = service_ids()
    def drop():
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
    return drop


def as_nobody():
    user = pwd.getpwnam("nobody")
    def drop():
        os.setgroups([])
        os.setgid(user.pw_gid)
        os.setuid(user.pw_uid)
    return drop


def service_root():
    root = Path(tempfile.mkdtemp(prefix="eg-phase2-remediation-"))
    os.chmod(root, 0o755)
    return root


def service_repo(root):
    public_repo = root / "repo"
    shutil.copytree(ROOT / "engineering-gate", public_repo / "engineering-gate")
    python = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
    env = dict(os.environ, PYTHONPATH=str(public_repo / "engineering-gate"))
    return public_repo, python, env


def start_daemon(paths, env, python):
    return subprocess.Popen(
        [python, "-m", "engineering_gate_daemon.cli", "run", "--data-dir", str(paths.data_dir)],
        env=env, preexec_fn=as_service(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )


def initialize_service(paths, env, python):
    result = subprocess.run(
        [python, "-m", "engineering_gate_daemon.cli", "initialize", "--data-dir", str(paths.data_dir)],
        env=env, preexec_fn=as_service(), capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_runtime_status_is_crash_aware_and_new_daemon_replaces_stale_metadata(tmp_path):
    root = service_root()
    try:
        paths = DaemonPaths(root / "data")
        provision(paths)
        public_repo, python, env = service_repo(root)
        proc = start_daemon(paths, env, python)
        try:
            for _ in range(300):
                if paths.runtime_json.exists():
                    break
                time.sleep(.05)
            assert paths.runtime_json.exists()
            proc.kill()
            proc.wait(timeout=5)
            status = Daemon(paths).status()
            assert status["running"] is False
            assert status["stale_runtime"] is True
            assert status["runtime_error"] is None
            assert status["pid"] == proc.pid
            second = start_daemon(paths, env, python)
            try:
                for _ in range(300):
                    try:
                        pid = json.loads(paths.runtime_json.read_text())["pid"]
                    except Exception:
                        time.sleep(.05)
                        continue
                    if pid == second.pid:
                        break
                    time.sleep(.05)
                assert json.loads(paths.runtime_json.read_text())["pid"] == second.pid
                assert Daemon(paths).status()["running"] is True
                second.terminate()
                assert second.wait(timeout=5) == 0
            finally:
                if second.poll() is None:
                    second.kill()
                    second.wait()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_concurrent_daemon_startup_is_single_writer(tmp_path):
    root = service_root()
    try:
        paths = DaemonPaths(root / "data")
        provision(paths)
        public_repo, python, env = service_repo(root)
        first = start_daemon(paths, env, python)
        second = start_daemon(paths, env, python)
        try:
            # Bounded readiness matching installer/daemon lifecycle bound; a
            # single winner may still be initializing while the loser exits.
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                running = [p for p in (first, second) if p.poll() is None]
                if len(running) == 1:
                    status = Daemon(paths).status()
                    if status["running"] and status["pid"] == running[0].pid:
                        break
                time.sleep(0.05)
            running = [p for p in (first, second) if p.poll() is None]
            assert len(running) == 1, [
                (p.poll(), p.stderr.read().decode(errors="replace") if p.poll() is not None else "")
                for p in (first, second)
            ]
            winner = running[0]
            loser = second if winner is first else first
            assert loser.poll() not in (None, 0)
            status = Daemon(paths).status()
            assert status["running"] is True and status["pid"] == winner.pid
            winner.terminate()
            assert winner.wait(timeout=5) == 0
        finally:
            for p in (first, second):
                if p.poll() is None:
                    p.kill()
                    p.wait()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_daemon_requires_exact_configured_service_uid_gid(tmp_path):
    root = service_root()
    try:
        paths = DaemonPaths(root / "d")
        paths.data_dir.mkdir(mode=0o700)
        with pytest.raises(PermissionError):
            Daemon(paths).run()
        public_repo, python, env = service_repo(root)
        script = (
            "import os,sys; os.setgroups([]); os.setgid(65534); os.setuid(65534); "
            "from engineering_gate_daemon.paths import DaemonPaths; "
            "from engineering_gate_daemon.service import Daemon; "
            "Daemon(DaemonPaths(sys.argv[1])).run()"
        )
        result = subprocess.run([python, "-c", script, str(paths.data_dir)],
                                env=env, capture_output=True, text=True, timeout=10)
        assert result.returncode != 0 and "service UID/GID" in result.stderr
        uid, gid = service_ids()
        script = (
            "import os,sys; os.setgroups([]); os.setgid(0); os.setuid(int(sys.argv[2])); "
            "from engineering_gate_daemon.paths import DaemonPaths; "
            "from engineering_gate_daemon.service import Daemon; "
            "Daemon(DaemonPaths(sys.argv[1])).run()"
        )
        result = subprocess.run([python, "-c", script, str(paths.data_dir), str(uid)],
                                env=env, capture_output=True, text=True, timeout=10)
        assert result.returncode != 0 and "service UID/GID" in result.stderr
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_backup_manifest_sha_schema_and_structure_validation(tmp_path):
    paths = DaemonPaths(tmp_path / "d")
    paths.data_dir.mkdir(mode=0o700)
    store, _ = open_state(paths)
    store.create(new_task("manifest-task", "manifest", RequesterIdentity("u")))
    backup = backup_state(paths)
    manifest = backup.with_suffix(backup.suffix + ".json")
    assert manifest.exists() and stat.S_IMODE(manifest.stat().st_mode) == 0o600
    data = json.loads(manifest.read_text())
    assert set(data) == {"format", "sha256", "integrity_check", "schema_version"}
    assert data["schema_version"] == 5 and data["integrity_check"] == "ok"
    original = backup.read_bytes()
    backup.write_bytes(original + b"x")
    with pytest.raises(ValueError):
        restore_state(paths, backup)
    backup.write_bytes(original)
    manifest.unlink()
    with pytest.raises(ValueError):
        restore_state(paths, backup)
    manifest.write_text("{not-json")
    os.chmod(manifest, 0o600)
    with pytest.raises(ValueError):
        restore_state(paths, backup)
    manifest.write_text(json.dumps({
        "format": "wrong", "sha256": "0" * 64,
        "integrity_check": "ok", "schema_version": 5,
    }))
    os.chmod(manifest, 0o600)
    with pytest.raises(ValueError):
        restore_state(paths, backup)
    manifest.write_text(json.dumps({
        "format": "engineering-gate-sqlite-backup-v1",
        "sha256": hashlib.sha256(original).hexdigest(),
        "integrity_check": "ok", "schema_version": 4,
    }))
    os.chmod(manifest, 0o600)
    with pytest.raises(ValueError):
        restore_state(paths, backup)
    # Required database structure is validated even when manifest digest is updated.
    backup.write_bytes(original)
    connection = sqlite3.connect(backup)
    connection.execute("DROP TABLE execution_audit")
    connection.commit()
    connection.close()
    os.chmod(backup, 0o600)
    manifest.write_text(json.dumps({
        "format": "engineering-gate-sqlite-backup-v1",
        "sha256": hashlib.sha256(backup.read_bytes()).hexdigest(),
        "integrity_check": "ok", "schema_version": 5,
    }))
    os.chmod(manifest, 0o600)
    with pytest.raises(ValueError):
        restore_state(paths, backup)


def test_restore_invalidates_active_approvals_and_leases(tmp_path):
    from dataclasses import replace
    from engineering_gate_core.models import (
        ApprovalReceipt, ApprovalRequest, PlanDigest, PlanRevision, TaskState,
    )
    from engineering_gate_core.state_store import _record_json
    paths = DaemonPaths(tmp_path / "d")
    paths.data_dir.mkdir(mode=0o700)
    store, _ = open_state(paths)
    base = new_task("restore-auth", "restore", RequesterIdentity("u"))
    record = replace(
        base, state=TaskState.APPROVED, revision=PlanRevision(2),
        approval_request=ApprovalRequest(base.task_id, PlanRevision(2), PlanDigest("a" * 64), "req"),
        approval=ApprovalReceipt("req", base.task_id, PlanRevision(2), PlanDigest("a" * 64),
                                 base.task.requester, True),
    )
    connection = sqlite3.connect(paths.state)
    connection.execute("INSERT INTO task_state VALUES(?,?)", ("restore-auth", _record_json(record)))
    now = "2026-12-23T00:00:00Z"
    connection.execute("INSERT INTO reviewer_keys VALUES(?,?,?,?,?,?,?)",
                       ("rk-restore", "reviewer", "test", b"r" * 32, 1, 0, now))
    connection.execute("INSERT INTO signed_verdicts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       ("rv-restore", "p" * 64, "restore-auth", "rk-restore", b"{}", b"s" * 64,
                        "approve", "reviewer", "test", "implementer", 2, "a" * 64, "b" * 64, now, now))
    connection.execute("INSERT INTO mutation_leases VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       ("auth-restore", "rv-restore", "restore-auth", 2, "a" * 64, "b" * 64,
                        "reviewer", "test", "implementer", "rk-restore", now, now,
                        "2099-01-01T00:00:00Z", "ACTIVE", None, "c" * 64))
    connection.commit()
    connection.close()
    backup = backup_state(paths)
    result = restore_state(paths, backup)
    assert result["restored"] is True
    assert result["invalidated_active_leases"] >= 1
    restored = open_state(paths)[0]
    task = restored.load("restore-auth")
    assert task.state is TaskState.PLAN and task.approval is None and task.approval_request is None
    assert restored.get_authorization("auth-restore").status.value == "REVOKED"


def test_restore_does_not_resurrect_consumed_expired_or_revoked_leases(tmp_path):
    paths = DaemonPaths(tmp_path / "d")
    paths.data_dir.mkdir(mode=0o700)
    open_state(paths)
    now = "2026-12-23T00:00:00Z"
    connection = sqlite3.connect(paths.state)
    connection.execute("INSERT INTO reviewer_keys VALUES(?,?,?,?,?,?,?)",
                       ("rk-terminal", "reviewer", "test", b"r" * 32, 1, 0, now))
    for index, status_value in enumerate(("CONSUMED", "EXPIRED", "REVOKED")):
        rid, aid = f"rv-{status_value}", f"auth-{status_value}"
        digest = f"{index + 10:064x}"
        connection.execute("INSERT INTO signed_verdicts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (rid, digest, "terminal-task", "rk-terminal", b"{}", b"s" * 64,
                            "approve", "reviewer", "test", "implementer", 1, "a" * 64, "b" * 64, now, now))
        connection.execute("INSERT INTO mutation_leases VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (aid, rid, "terminal-task", 1, "a" * 64, "b" * 64, "reviewer", "test",
                            "implementer", "rk-terminal", now, now, "2099-01-01T00:00:00Z",
                            status_value, None, digest))
    connection.commit()
    connection.close()
    backup = backup_state(paths)
    restore_state(paths, backup)
    restored = open_state(paths)[0]
    for status_value in ("CONSUMED", "EXPIRED", "REVOKED"):
        assert restored.get_authorization(f"auth-{status_value}").status.value == status_value


def test_restore_and_offline_migration_refuse_while_daemon_active(tmp_path):
    root = service_root()
    try:
        paths = DaemonPaths(root / "data")
        provision(paths)
        public_repo, python, env = service_repo(root)
        proc = start_daemon(paths, env, python)
        try:
            for _ in range(300):
                if paths.runtime_json.exists():
                    break
                time.sleep(.05)
            assert paths.runtime_json.exists()
            for command in (
                ["initialize"], ["migrate"], ["backup"],
                ["restore", "--source", str(paths.data_dir / "missing.sqlite3")],
                ["migrate-legacy", "--legacy-state", str(paths.data_dir / "missing.sqlite3")],
            ):
                result = subprocess.run(
                    [python, "-m", "engineering_gate_daemon.cli", *command, "--data-dir", str(paths.data_dir)],
                    env=env, preexec_fn=as_service(), capture_output=True, text=True, timeout=10,
                )
                assert result.returncode != 0, (command, result.stdout, result.stderr)
            proc.terminate()
            assert proc.wait(timeout=5) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_unprivileged_builder_cannot_modify_code_config_state_or_keys(tmp_path):
    root = service_root()
    try:
        paths = DaemonPaths(root / "data")
        provision(paths)
        public_repo, python, env = service_repo(root)
        code_dir = root / "install" / "engineering-gate"
        shutil.copytree(ROOT / "engineering-gate", code_dir)
        config = root / "install" / "config.json"
        config.write_text('{"service":"engineering-gate"}\n')
        for current_root, dirs, files in os.walk(root / "install"):
            os.chown(current_root, 0, 0)
            os.chmod(current_root, 0o755)
            for name in files:
                p = Path(current_root) / name
                os.chown(p, 0, 0)
                os.chmod(p, 0o644)
        os.chmod(config, 0o644)
        target = code_dir / "engineering_gate_daemon" / "service.py"
        initialize_service(paths, env, python)
        write_script = "import pathlib,sys; open(pathlib.Path(sys.argv[1]),'ab').write(b'x')"
        for protected in (target, config, paths.state, paths.daemon_private_key):
            result = subprocess.run([python, "-c", write_script, str(protected)], env=env,
                                    preexec_fn=as_nobody(), capture_output=True, text=True, timeout=10)
            assert result.returncode != 0, (protected, result.stdout, result.stderr)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_daemon_lock_is_acquired_before_initialization_or_recovery(tmp_path):
    from engineering_gate_daemon.locking import DaemonLockError, daemon_lock
    paths = DaemonPaths(tmp_path / "d")
    paths.data_dir.mkdir(mode=0o700)
    with daemon_lock(paths):
        with pytest.raises(DaemonLockError):
            Daemon(paths).initialize()
    assert not paths.state.exists()
    assert not paths.daemon_private_key.exists()


def test_protected_directory_mode_and_runtime_symlink_are_rejected(tmp_path):
    from engineering_gate_daemon.service import _write_runtime
    paths = DaemonPaths(tmp_path / "d")
    paths.data_dir.mkdir(mode=0o700)
    paths.keys.mkdir(mode=0o755)
    paths.backups.mkdir(mode=0o700)
    paths.runtime.mkdir(mode=0o700)
    with pytest.raises(PermissionError):
        Daemon(paths)._ensure_protected_dirs()
    os.chmod(paths.keys, 0o700)
    target = tmp_path / "runtime-target"
    target.write_text("{}")
    paths.runtime_json.symlink_to(target)
    with pytest.raises(PermissionError):
        _write_runtime(paths.runtime_json, {"pid": 1})
