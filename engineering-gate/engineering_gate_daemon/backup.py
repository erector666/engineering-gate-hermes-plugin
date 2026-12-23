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
APPROVAL_TABLE_COLUMNS = {
    "metadata": ("key", "value"),
    "approval_receipts": ("receipt_id", "task_id", "plan_revision", "plan_digest", "approval_request_id", "approver_uid", "approver_gid", "policy_version", "decision", "receipt_digest", "issued_at", "expires_at", "consumed_at"),
    "approval_audit": ("event_id", "receipt_id", "task_id", "event", "actor_uid", "occurred_at", "reason"),
    "policy_waivers": ("waiver_id", "task_id", "plan_revision", "plan_digest", "approval_request_id", "policy_version", "risk_level", "decision", "integrity_digest", "issued_at", "expires_at", "consumed_at"),
}


def _approvals_backup_path(target):
    return target.with_suffix(target.suffix + ".approvals.sqlite3")


def _copy_sqlite(source_path, target_path):
    source = sqlite3.connect(f"file:{source_path}?mode=ro", uri=True)
    dest = sqlite3.connect(target_path)
    try:
        source.backup(dest)
        if dest.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("SQLite backup integrity check failed")
    finally:
        dest.close()
        source.close()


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
        if paths.approvals.exists():
            approvals_target = _approvals_backup_path(target)
            approvals_manifest_path = _manifest_path(approvals_target)
            approvals_fd, approvals_temp = tempfile.mkstemp(prefix=".approvals-backup-", dir=paths.backups)
            os.fchmod(approvals_fd, 0o600); os.close(approvals_fd)
            try:
                _copy_sqlite(paths.approvals, approvals_temp)
                _validate_approval_database(Path(approvals_temp))
                os.replace(approvals_temp, approvals_target); os.chmod(approvals_target, 0o600)
                approvals_manifest = {"format": "engineering-gate-approvals-backup-v1",
                    "sha256": hashlib.sha256(approvals_target.read_bytes()).hexdigest(), "integrity_check": "ok", "schema_version": 1}
                afd = os.open(approvals_manifest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
                try: os.write(afd, (json.dumps(approvals_manifest, sort_keys=True) + "\n").encode("utf-8"))
                finally: os.close(afd)
            finally:
                try: os.unlink(approvals_temp)
                except FileNotFoundError: pass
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


def _validate_approval_database(source):
    db = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
    try:
        if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok": raise ValueError("approvals backup integrity check failed")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
        if tables != set(APPROVAL_TABLE_COLUMNS): raise ValueError("approvals backup tables are malformed")
        for table, expected in APPROVAL_TABLE_COLUMNS.items():
            actual = tuple(r[1] for r in db.execute(f"PRAGMA table_info({table})"))
            if actual != expected: raise ValueError("approvals backup columns are malformed")
        row = db.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
        if row is None or row[0] != "1": raise ValueError("approvals backup schema version is unsupported")
    finally: db.close()


def _validate_approval_manifest(source):
    manifest_path = _manifest_path(source)
    validate_owned_file(source, uid=os.geteuid(), gid=os.getegid(), mode=0o600, label="approvals backup file")
    validate_owned_file(manifest_path, uid=os.geteuid(), gid=os.getegid(), mode=0o600, label="approvals backup manifest")
    try: manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc: raise ValueError("approvals backup manifest is malformed") from exc
    if type(manifest) is not dict or set(manifest) != BACKUP_MANIFEST_FIELDS or manifest.get("format") != "engineering-gate-approvals-backup-v1" or manifest.get("integrity_check") != "ok" or type(manifest.get("schema_version")) is not int or manifest["schema_version"] != 1:
        raise ValueError("approvals backup manifest schema is invalid")
    if manifest.get("sha256") != hashlib.sha256(source.read_bytes()).hexdigest(): raise ValueError("approvals backup SHA-256 does not match manifest")
    _validate_approval_database(source)


def _invalidate_approval_database(path):
    db = sqlite3.connect(path, isolation_level=None)
    try:
        db.execute("BEGIN IMMEDIATE")
        now = datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
        for table, id_col, event in (("approval_receipts", "receipt_id", "RESTORE_INVALIDATED"), ("policy_waivers", "waiver_id", "WAIVER_RESTORE_INVALIDATED")):
            rows = db.execute(f"SELECT {id_col},task_id FROM {table} WHERE consumed_at IS NULL").fetchall()
            for ident, task_id in rows:
                db.execute(f"UPDATE {table} SET consumed_at=? WHERE {id_col}=? AND consumed_at IS NULL", (now, ident))
                db.execute("INSERT INTO approval_audit VALUES(?,?,?,?,?,?,?)", (__import__('secrets').token_hex(16), ident if table == "approval_receipts" else None, task_id, event, None, now, f"restored {table[:-1]} invalidated: {ident}"))
        db.commit()
    except BaseException: db.rollback(); raise
    finally: db.close()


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
    approval_source = _approvals_backup_path(source)
    has_approval_source = approval_source.exists() or approval_source.is_symlink()
    if has_approval_source:
        approval_source = validate_no_symlink_path(approval_source, allow_missing=False)
        _validate_approval_manifest(approval_source)
    elif paths.approvals.exists():
        raise ValueError("approvals backup companion is missing; refusing restore while live approval authority exists")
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
        if has_approval_source:
            approval_temp = paths.data_dir / (".restore-approvals-" + next(tempfile._get_candidate_names()))
            try:
                _copy_sqlite(approval_source, approval_temp)
                _validate_approval_database(approval_temp)
                _invalidate_approval_database(approval_temp)
                os.chmod(approval_temp, 0o600)
                os.replace(approval_temp, paths.approvals)
            finally:
                try: os.unlink(approval_temp)
                except FileNotFoundError: pass
        return {
            "restored": True,
            "schema_version": schema_version(paths.state),
            "invalidated_active_leases": invalidated_leases,
            "sanitized_tasks": sanitized_tasks,
            "invalidated_approval_artifacts": bool(has_approval_source),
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
