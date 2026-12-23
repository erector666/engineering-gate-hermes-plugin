"""Protected SQLite backup/restore with manifest and conservative invalidation."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
from datetime import datetime, timezone

from engineering_gate_core.state_store import StateStore, StateStoreError, _record_from_json, _record_json

from .paths import validate_no_symlink_path, validate_owned_dir, validate_owned_file
from .sanitize import sanitize_record
from .state import schema_version

BACKUP_FORMAT = "engineering-gate-sqlite-backup-v1"
BACKUP_MANIFEST_FIELDS = frozenset({"format", "sha256", "integrity_check", "schema_version"})
EXPECTED_TABLES = frozenset({
    "metadata", "task_state", "execution_audit", "reviewer_keys",
    "signed_verdicts", "mutation_leases", "authorization_audit",
})
CURRENT_SCHEMA = 5


def _manifest_path(target: Path) -> Path:
    return target.with_suffix(target.suffix + ".json")


def _ensure_backup_dir(paths):
    if paths.backups.exists() or paths.backups.is_symlink():
        validate_owned_dir(paths.backups, uid=os.geteuid(), gid=os.getegid(), mode=0o700,
                           label="backup directory")
    else:
        paths.backups.mkdir(mode=0o700)
        validate_owned_dir(paths.backups, uid=os.geteuid(), gid=os.getegid(), mode=0o700,
                           label="backup directory")


def _validate_protected_state(paths):
    validate_owned_dir(paths.data_dir, uid=os.geteuid(), gid=os.getegid(), mode=0o700,
                       label="daemon data directory")
    validate_owned_file(paths.state, uid=os.geteuid(), gid=os.getegid(), mode=0o600,
                        label="daemon state file")


def _backup_state_unlocked(paths, destination=None):
    _validate_protected_state(paths)
    _ensure_backup_dir(paths)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = Path(destination) if destination else paths.backups / f"state-{stamp}.sqlite3"
    target = validate_no_symlink_path(target)
    if target.exists():
        raise FileExistsError(target)
    fd, temporary = tempfile.mkstemp(prefix=".backup-", dir=paths.backups)
    os.fchmod(fd, 0o600)
    os.close(fd)
    try:
        source = sqlite3.connect(f"file:{paths.state}?mode=ro", uri=True)
        dest = sqlite3.connect(temporary)
        try:
            source.backup(dest)
            if dest.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("SQLite backup integrity check failed")
        finally:
            dest.close()
            source.close()
        os.replace(temporary, target)
        os.chmod(target, 0o600)
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        manifest = {
            "format": BACKUP_FORMAT,
            "sha256": digest,
            "integrity_check": "ok",
            "schema_version": schema_version(target),
        }
        manifest_path = _manifest_path(target)
        mfd = os.open(manifest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.write(mfd, (json.dumps(manifest, sort_keys=True) + "\n").encode("utf-8"))
        finally:
            os.close(mfd)
        os.chmod(manifest_path, 0o600)
        return target
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def backup_state(paths, destination=None):
    from .locking import daemon_lock
    with daemon_lock(paths):
        return _backup_state_unlocked(paths, destination)


def _validate_manifest_and_database(source: Path):
    validate_owned_file(source, uid=os.geteuid(), gid=os.getegid(), mode=0o600,
                        label="backup file")
    manifest_path = _manifest_path(source)
    if not manifest_path.exists() and not manifest_path.is_symlink():
        raise ValueError("backup manifest is missing")
    validate_owned_file(manifest_path, uid=os.geteuid(), gid=os.getegid(), mode=0o600,
                        label="backup manifest")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError("backup manifest is malformed") from exc
    if type(manifest) is not dict or set(manifest) != BACKUP_MANIFEST_FIELDS:
        raise ValueError("backup manifest schema is invalid")
    if manifest.get("format") != BACKUP_FORMAT or manifest.get("integrity_check") != "ok":
        raise ValueError("backup manifest format/integrity marker is invalid")
    if manifest.get("schema_version") != CURRENT_SCHEMA or type(manifest.get("schema_version")) is not int:
        raise ValueError("backup manifest schema version is unsupported")
    digest = manifest.get("sha256")
    if type(digest) is not str or len(digest) != 64:
        raise ValueError("backup manifest SHA-256 is invalid")
    actual = hashlib.sha256(source.read_bytes()).hexdigest()
    if actual != digest:
        raise ValueError("backup SHA-256 does not match manifest")
    db = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
    try:
        if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("backup integrity check failed")
        tables = {row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )}
        if tables != EXPECTED_TABLES:
            raise ValueError("backup database structure is incomplete or unexpected")
        row = db.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
        if row is None or row[0] != str(CURRENT_SCHEMA):
            raise ValueError("backup database schema version is unsupported")
    finally:
        db.close()


def _invalidate_restored_state(store):
    """Conservatively remove all restored approval/lease authority."""
    connection = store._connect()
    invalidated_leases = 0
    sanitized_tasks = 0
    try:
        connection.execute("BEGIN IMMEDIATE")
        rows = connection.execute(
            "SELECT authorization_id,key_id,status FROM mutation_leases WHERE status IN ('ACTIVE','RESERVED')"
        ).fetchall()
        now = datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
        for authorization_id, key_id, status in rows:
            new_status = "CONSUMED_UNCERTAIN" if status == "RESERVED" else "REVOKED"
            connection.execute(
                "UPDATE mutation_leases SET status=?,reservation_id=NULL WHERE authorization_id=?",
                (new_status, authorization_id),
            )
            store._append_authorization_event(
                connection, "RESTORE_INVALIDATED", authorization_id, key_id,
                "restored backup authority invalidated", now,
            )
            invalidated_leases += 1
        for task_id, payload in connection.execute("SELECT task_id,payload FROM task_state ORDER BY task_id").fetchall():
            record = _record_from_json(payload, allow_legacy_missing=True)
            clean = sanitize_record(record)
            if clean != record:
                sanitized_tasks += 1
            connection.execute("UPDATE task_state SET payload=? WHERE task_id=?", (_record_json(clean), task_id))
        connection.commit()
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()
    return invalidated_leases, sanitized_tasks


def _restore_state_unlocked(paths, source):
    validate_owned_dir(paths.data_dir, uid=os.geteuid(), gid=os.getegid(), mode=0o700,
                       label="daemon data directory")
    source = validate_no_symlink_path(Path(source), allow_missing=False)
    _validate_manifest_and_database(source)
    fd, temp_path = tempfile.mkstemp(prefix=".restore-", dir=paths.data_dir)
    os.fchmod(fd, 0o600)
    os.close(fd)
    try:
        src = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
        dst = sqlite3.connect(temp_path)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        # Full schema validation and crash recovery run on the disposable copy.
        store = StateStore(Path(temp_path))
        invalidated_leases, sanitized_tasks = _invalidate_restored_state(store)
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, paths.state)
        return {
            "restored": True,
            "schema_version": schema_version(paths.state),
            "invalidated_active_leases": invalidated_leases,
            "sanitized_tasks": sanitized_tasks,
        }
    finally:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass


def restore_state(paths, source):
    from .locking import daemon_lock
    with daemon_lock(paths):
        return _restore_state_unlocked(paths, source)


__all__ = ["backup_state", "restore_state"]
