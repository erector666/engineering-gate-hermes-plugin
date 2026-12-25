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

try:
    from engineering_gate_core.state_store import StateStore, StateStoreError, _record_from_json, _record_json
except ImportError:
    from ..engineering_gate_core.state_store import StateStore, StateStoreError, _record_from_json, _record_json

from .paths import current_uid, current_gid, validate_no_symlink_path, validate_owned_dir, validate_owned_file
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
PERMIT_TABLE_COLUMNS = {
    "metadata": ("key", "value"),
    "permits": ("permit_id", "task_id", "workspace", "operation", "digest", "status", "expires_at", "created_at", "outcome", "plan_revision", "plan_digest", "budget"),
    "permit_audit": ("id", "permit_id", "status", "at", "detail"),
}


def _approvals_backup_path(target):
    return target.with_suffix(target.suffix + ".approvals.sqlite3")


def _permits_backup_path(target):
    return target.with_suffix(target.suffix + ".permits.sqlite3")

def _verification_backup_path(target):
    return target.with_suffix(target.suffix + ".verification.sqlite3")

def _reviews_backup_path(target): return target.with_suffix(target.suffix + ".reviews.sqlite3")
def _operations_backup_path(target): return target.with_suffix(target.suffix + '.operations.sqlite3')

OPERATIONS_COLUMNS={'metadata':('key','value'),'tasks':('task_id','revision','digest','risk','budget','started','status','reason','corrections','no_progress','review_failures','model_calls','tokens','cost','cancelled','escalation_required','escalation_verified','in_flight','escalation_target_provider','escalation_target_model','escalation_capability'),'attempts':('id','task_id','kind','fingerprint','created'),'telemetry':('id','task_id','event','payload','created'),'attestations':('id','task_id','payload','verified','created'),'escalation_requirements':('task_id','reason','required_at'),'cancellations':('task_id','actor','reason','created'),'usage':('id','task_id','provider_id','model_id','request_id','tokens','cost','token_measurement','cost_measurement','created'),'reservations':('request_id','task_id','revision','digest','provider_id','model_id','reserved_calls','reserved_tokens','reserved_cost','status','created')}
def _validate_operations_database(path):
    db=sqlite3.connect(path)
    try:
        if db.execute('PRAGMA integrity_check').fetchone()[0]!='ok': raise ValueError('operations backup integrity check failed')
        if {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}!=set(OPERATIONS_COLUMNS): raise ValueError('operations backup tables malformed')
        for table,cols in OPERATIONS_COLUMNS.items():
            if tuple(r[1] for r in db.execute('PRAGMA table_info('+table+')'))!=cols: raise ValueError('operations backup columns malformed')
        m=db.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
        if m!=('2',): raise ValueError('operations backup schema version unsupported')
        ts={r[0]:(r[1] or '').upper() for r in db.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger'")}
        for name,needle in (('telemetry_no_update','BEFORE UPDATE'),('telemetry_no_delete','BEFORE DELETE')):
            if name not in ts or needle not in ts[name] or 'RAISE(ABORT' not in ts[name]: raise ValueError('operations append-only telemetry trigger missing/malformed')
    finally: db.close()
def _validate_operations_manifest(path):
    validate_owned_file(path,uid=current_uid(),gid=current_gid(),mode=0o600,label='operations backup')
    mp=_manifest_path(path); validate_owned_file(mp,uid=current_uid(),gid=current_gid(),mode=0o600,label='operations backup manifest')
    try: m=json.loads(mp.read_text())
    except Exception as e: raise ValueError('operations backup manifest malformed') from e
    if type(m)is not dict or set(m)!=BACKUP_MANIFEST_FIELDS or m.get('format')!='engineering-gate-operations-backup-v1' or m.get('schema_version')!=2 or m.get('integrity_check')!='ok' or m.get('sha256')!=hashlib.sha256(path.read_bytes()).hexdigest(): raise ValueError('operations backup manifest invalid')
    _validate_operations_database(path)

def _validate_review_database(path):
    db = sqlite3.connect(path)
    try:
        if db.execute('PRAGMA integrity_check').fetchone()[0] != 'ok': raise ValueError('review backup integrity check failed')
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
        if tables!={'metadata','semantic_cache','review_evidence'}: raise ValueError('review backup tables are malformed')
        triggers={r[0]:(r[1] or '').upper() for r in db.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger'")}
        for name,needle in (('review_evidence_no_update','BEFORE UPDATE'),('review_evidence_no_delete','BEFORE DELETE')):
            if name not in triggers or needle not in triggers[name] or 'RAISE(ABORT' not in triggers[name]: raise ValueError('review backup append-only trigger is missing or malformed')
        row=db.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
        if row is None or row[0]!='1': raise ValueError('review backup schema version is unsupported')
    finally:
        db.close()

def _validate_review_manifest(source):
    validate_owned_file(source,uid=current_uid(),gid=current_gid(),mode=0o600,label='review backup file')
    mp=_manifest_path(source); validate_owned_file(mp,uid=current_uid(),gid=current_gid(),mode=0o600,label='review backup manifest')
    m=json.loads(mp.read_text())
    if type(m)is not dict or set(m)!=BACKUP_MANIFEST_FIELDS or m.get('format')!='engineering-gate-reviews-backup-v1' or m.get('integrity_check')!='ok' or m.get('schema_version')!=1 or m.get('sha256')!=hashlib.sha256(source.read_bytes()).hexdigest(): raise ValueError('review backup manifest is invalid')
    _validate_review_database(source)

def _validate_verification_database(path):
    db = sqlite3.connect(path)
    try:
        if db.execute('PRAGMA integrity_check').fetchone()[0] != 'ok': raise ValueError('verification backup integrity check failed')
        expected={'frozen':('task_id','revision','plan_digest','payload','snapshot','manifest'),'evidence':('id','task_id','revision','plan_digest','snapshot','manifest','accepted','payload','created')}
        if {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")} != set(expected)|{'sqlite_sequence'}: raise ValueError('verification backup tables are malformed')
        for table,columns in expected.items():
            if tuple(r[1] for r in db.execute('PRAGMA table_info('+table+')')) != columns: raise ValueError('verification backup columns are malformed')
        triggers={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        if not {'frozen_no_update','frozen_no_delete','evidence_no_update','evidence_no_delete'} <= triggers: raise ValueError('verification backup append-only triggers are missing')
        sql={r[0]: (r[1] or '').upper() for r in db.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger'")}
        required_sql={'frozen_no_update':('BEFORE UPDATE','RAISE(ABORT'),
                      'frozen_no_delete':('BEFORE DELETE','RAISE(ABORT'),
                      'evidence_no_update':('BEFORE UPDATE','RAISE(ABORT'),
                      'evidence_no_delete':('BEFORE DELETE','RAISE(ABORT')}
        if any(any(token not in sql[name] for token in tokens) for name,tokens in required_sql.items()):
            raise ValueError('verification backup append-only triggers are malformed')
    finally:
        db.close()

def _validate_verification_manifest(source):
    validate_owned_file(source,uid=current_uid(),gid=current_gid(),mode=0o600,label='verification backup file')
    mp=_manifest_path(source); validate_owned_file(mp,uid=current_uid(),gid=current_gid(),mode=0o600,label='verification backup manifest')
    m=json.loads(mp.read_text())
    if type(m)is not dict or set(m)!={'format','sha256','integrity_check','schema_version'} or m['format']!='engineering-gate-verification-backup-v1' or m['integrity_check']!='ok' or m['schema_version']!=1 or m['sha256']!=hashlib.sha256(source.read_bytes()).hexdigest(): raise ValueError('verification backup manifest is invalid')
    _validate_verification_database(source)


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
        validate_owned_dir(paths.backups, uid=current_uid(), gid=current_gid(), mode=0o700,
                           label="backup directory")
    else:
        paths.backups.mkdir(mode=0o700)
        validate_owned_dir(paths.backups, uid=current_uid(), gid=current_gid(), mode=0o700,
                           label="backup directory")


def _validate_protected_state(paths):
    validate_owned_dir(paths.data_dir, uid=current_uid(), gid=current_gid(), mode=0o700,
                       label="daemon data directory")
    validate_owned_file(paths.state, uid=current_uid(), gid=current_gid(), mode=0o600,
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
        if paths.permits.exists():
            permits_target = _permits_backup_path(target)
            permits_manifest_path = _manifest_path(permits_target)
            permits_fd, permits_temp = tempfile.mkstemp(prefix=".permits-backup-", dir=paths.backups)
            os.fchmod(permits_fd, 0o600); os.close(permits_fd)
            try:
                _copy_sqlite(paths.permits, permits_temp)
                _validate_permit_database(Path(permits_temp))
                os.replace(permits_temp, permits_target); os.chmod(permits_target, 0o600)
                permits_manifest = {"format": "engineering-gate-permits-backup-v1",
                    "sha256": hashlib.sha256(permits_target.read_bytes()).hexdigest(), "integrity_check": "ok", "schema_version": 1}
                pfd = os.open(permits_manifest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
                try: os.write(pfd, (json.dumps(permits_manifest, sort_keys=True) + "\n").encode("utf-8"))
                finally: os.close(pfd)
            finally:
                try: os.unlink(permits_temp)
                except FileNotFoundError: pass
        if paths.verification.exists():
            verification_target=_verification_backup_path(target); vfd,verification_temp=tempfile.mkstemp(prefix='.verification-backup-',dir=paths.backups); os.fchmod(vfd,0o600); os.close(vfd)
            try:
                _copy_sqlite(paths.verification,verification_temp); _validate_verification_database(Path(verification_temp))
                os.replace(verification_temp,verification_target); os.chmod(verification_target,0o600)
                vm={'format':'engineering-gate-verification-backup-v1','sha256':hashlib.sha256(verification_target.read_bytes()).hexdigest(),'integrity_check':'ok','schema_version':1}
                vp=_manifest_path(verification_target); vfd=os.open(vp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
                try: os.write(vfd,(json.dumps(vm,sort_keys=True)+'\n').encode())
                finally: os.close(vfd)
            finally:
                try: os.unlink(verification_temp)
                except FileNotFoundError: pass
        if paths.reviews.exists():
            review_target=_reviews_backup_path(target); rfd,review_temp=tempfile.mkstemp(prefix='.reviews-backup-',dir=paths.backups); os.fchmod(rfd,0o600); os.close(rfd)
            try:
                _copy_sqlite(paths.reviews,review_temp); _validate_review_database(Path(review_temp)); os.replace(review_temp,review_target); os.chmod(review_target,0o600)
                rm={'format':'engineering-gate-reviews-backup-v1','sha256':hashlib.sha256(review_target.read_bytes()).hexdigest(),'integrity_check':'ok','schema_version':1}
                rp=_manifest_path(review_target); rfd=os.open(rp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
                try: os.write(rfd,(json.dumps(rm,sort_keys=True)+'\n').encode())
                finally: os.close(rfd)
            finally:
                try: os.unlink(review_temp)
                except FileNotFoundError: pass
        if paths.operations.exists():
            operations_target=_operations_backup_path(target); ofd,otmp=tempfile.mkstemp(prefix='.operations-backup-',dir=paths.backups); os.fchmod(ofd,0o600); os.close(ofd)
            try:
                _copy_sqlite(paths.operations,otmp); _validate_operations_database(Path(otmp)); os.replace(otmp,operations_target); os.chmod(operations_target,0o600)
                om={'format':'engineering-gate-operations-backup-v1','sha256':hashlib.sha256(operations_target.read_bytes()).hexdigest(),'integrity_check':'ok','schema_version':2}
                op=_manifest_path(operations_target); fd=os.open(op,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
                try: os.write(fd,(json.dumps(om,sort_keys=True)+'\n').encode())
                finally: os.close(fd)
            finally:
                try: os.unlink(otmp)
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
    validate_owned_file(source, uid=current_uid(), gid=current_gid(), mode=0o600,
                        label="backup file")
    manifest_path = _manifest_path(source)
    if not manifest_path.exists() and not manifest_path.is_symlink():
        raise ValueError("backup manifest is missing")
    validate_owned_file(manifest_path, uid=current_uid(), gid=current_gid(), mode=0o600,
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
    validate_owned_file(source, uid=current_uid(), gid=current_gid(), mode=0o600, label="approvals backup file")
    validate_owned_file(manifest_path, uid=current_uid(), gid=current_gid(), mode=0o600, label="approvals backup manifest")
    try: manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc: raise ValueError("approvals backup manifest is malformed") from exc
    if type(manifest) is not dict or set(manifest) != BACKUP_MANIFEST_FIELDS or manifest.get("format") != "engineering-gate-approvals-backup-v1" or manifest.get("integrity_check") != "ok" or type(manifest.get("schema_version")) is not int or manifest["schema_version"] != 1:
        raise ValueError("approvals backup manifest schema is invalid")
    if manifest.get("sha256") != hashlib.sha256(source.read_bytes()).hexdigest(): raise ValueError("approvals backup SHA-256 does not match manifest")
    _validate_approval_database(source)


def _validate_permit_database(source):
    db = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
    try:
        if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok": raise ValueError("permits backup integrity check failed")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
        if tables != set(PERMIT_TABLE_COLUMNS): raise ValueError("permits backup tables are malformed")
        for table, expected in PERMIT_TABLE_COLUMNS.items():
            actual = tuple(r[1] for r in db.execute(f"PRAGMA table_info({table})"))
            if actual != expected: raise ValueError("permits backup columns are malformed")
        row = db.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
        if row is None or row[0] != "1": raise ValueError("permits backup schema version is unsupported")
        indexes = {r[0]: r[1] for r in db.execute("SELECT name,sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL")}
        if set(indexes) != {"one_operation", "one_inflight_task_workspace"}:
            raise ValueError("permits backup constraints are malformed")
        expected_sql = (
            "CREATE UNIQUE INDEX one_operation ON permits(task_id,plan_revision,plan_digest,workspace,operation)",
            "CREATE UNIQUE INDEX one_inflight_task_workspace ON permits(task_id,plan_revision,plan_digest,workspace) WHERE status='RESERVED'",
        )
        normalized = {" ".join(sql.upper().replace('"', '').split()) for sql in indexes.values()}
        if normalized != {" ".join(sql.upper().split()) for sql in expected_sql}:
            raise ValueError("permits backup constraints are malformed")
    finally: db.close()


def _validate_permit_manifest(source):
    manifest_path = _manifest_path(source)
    validate_owned_file(source, uid=current_uid(), gid=current_gid(), mode=0o600, label="permits backup file")
    validate_owned_file(manifest_path, uid=current_uid(), gid=current_gid(), mode=0o600, label="permits backup manifest")
    try: manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc: raise ValueError("permits backup manifest is malformed") from exc
    if type(manifest) is not dict or set(manifest) != BACKUP_MANIFEST_FIELDS or manifest.get("format") != "engineering-gate-permits-backup-v1" or manifest.get("integrity_check") != "ok" or type(manifest.get("schema_version")) is not int or manifest["schema_version"] != 1:
        raise ValueError("permits backup manifest schema is invalid")
    if manifest.get("sha256") != hashlib.sha256(source.read_bytes()).hexdigest(): raise ValueError("permits backup SHA-256 does not match manifest")
    _validate_permit_database(source)


def _invalidate_permit_database(path):
    db = sqlite3.connect(path, isolation_level=None)
    try:
        db.execute("BEGIN IMMEDIATE")
        now = datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows = db.execute("SELECT permit_id,status FROM permits").fetchall()
        for permit_id, old_status in rows:
            if old_status != "CONSUMED_UNCERTAIN":
                db.execute("UPDATE permits SET status='CONSUMED_UNCERTAIN',outcome='invalidated by restore' WHERE permit_id=?", (permit_id,))
            db.execute("INSERT INTO permit_audit(permit_id,status,at,detail) VALUES(?,'CONSUMED_UNCERTAIN',?,'RESTORE_INVALIDATED from ' || ?)", (permit_id, now, old_status))
        db.commit()
    except BaseException: db.rollback(); raise
    finally: db.close()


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
    validate_owned_dir(paths.data_dir, uid=current_uid(), gid=current_gid(), mode=0o700,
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
    permit_source = _permits_backup_path(source)
    has_permit_source = permit_source.exists() or permit_source.is_symlink()
    if has_permit_source:
        permit_source = validate_no_symlink_path(permit_source, allow_missing=False)
        _validate_permit_manifest(permit_source)
    elif paths.permits.exists():
        raise ValueError("permits backup companion is missing; refusing restore while live permit authority exists")
    verification_source=_verification_backup_path(source)
    has_verification_source=verification_source.exists() or verification_source.is_symlink()
    if has_verification_source:
        verification_source=validate_no_symlink_path(verification_source,allow_missing=False); _validate_verification_manifest(verification_source)
    elif paths.verification.exists():
        raise ValueError('verification backup companion is missing; refusing restore while live verification journal exists')
    review_source=_reviews_backup_path(source); has_review_source=review_source.exists() or review_source.is_symlink()
    if has_review_source:
        review_source=validate_no_symlink_path(review_source,allow_missing=False); _validate_review_manifest(review_source)
    elif paths.reviews.exists(): raise ValueError('review backup companion is missing; refusing restore while live review store exists')
    operations_source=_operations_backup_path(source); has_operations_source=operations_source.exists() or operations_source.is_symlink()
    if has_operations_source:
        operations_source=validate_no_symlink_path(operations_source,allow_missing=False); _validate_operations_manifest(operations_source)
    elif paths.operations.exists(): raise ValueError('operations backup companion is missing; refusing restore while live operations authority exists')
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
        if has_permit_source:
            permit_temp = paths.data_dir / (".restore-permits-" + next(tempfile._get_candidate_names()))
            try:
                _copy_sqlite(permit_source, permit_temp)
                _validate_permit_database(permit_temp)
                _invalidate_permit_database(permit_temp)
                os.chmod(permit_temp, 0o600)
                os.replace(permit_temp, paths.permits)
            finally:
                try: os.unlink(permit_temp)
                except FileNotFoundError: pass
        if has_verification_source:
            verification_temp=paths.data_dir/('.restore-verification-'+next(tempfile._get_candidate_names()))
            try:
                _copy_sqlite(verification_source,verification_temp); _validate_verification_database(verification_temp); os.chmod(verification_temp,0o600); os.replace(verification_temp,paths.verification)
            finally:
                try: os.unlink(verification_temp)
                except FileNotFoundError: pass
        if has_review_source:
            review_temp=paths.data_dir/('.restore-reviews-'+next(tempfile._get_candidate_names()))
            try:
                _copy_sqlite(review_source,review_temp); _validate_review_database(review_temp); os.chmod(review_temp,0o600); os.replace(review_temp,paths.reviews)
            finally:
                try: os.unlink(review_temp)
                except FileNotFoundError: pass
        if has_operations_source:
            from .operations_store import OperationsStore
            operations_temp=paths.data_dir/('.restore-operations-'+next(tempfile._get_candidate_names()))
            try:
                _copy_sqlite(operations_source,operations_temp); _validate_operations_database(operations_temp)
                db=sqlite3.connect(operations_temp)
                try:
                    now=datetime.now(timezone.utc).timestamp()
                    db.execute("UPDATE tasks SET status='suspended',reason='restored backup operational authority invalidated',in_flight='',escalation_verified=0 WHERE status!='completed'")
                    db.execute("INSERT INTO telemetry(task_id,event,payload,created) SELECT task_id,'restore_invalidated','{}',? FROM tasks",(now,)); db.commit()
                finally: db.close()
                for suffix in ('-wal','-shm'):
                    try: Path(str(operations_temp)+suffix).unlink()
                    except FileNotFoundError: pass
                os.chmod(operations_temp,0o600)
                for suffix in ('-wal','-shm'):
                    try: Path(str(paths.operations)+suffix).unlink()
                    except FileNotFoundError: pass
                os.replace(operations_temp,paths.operations)
            finally:
                try: os.unlink(operations_temp)
                except FileNotFoundError: pass
        return {
            "restored": True,
            "schema_version": schema_version(paths.state),
            "invalidated_active_leases": invalidated_leases,
            "sanitized_tasks": sanitized_tasks,
            "invalidated_approval_artifacts": bool(has_approval_source),
            "invalidated_permit_artifacts": bool(has_permit_source),
            "restored_verification_journal": bool(has_verification_source),
            "restored_review_store": bool(has_review_source),
            "restored_operations_store": bool(has_operations_source),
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
