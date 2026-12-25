"""Durable, single-use, revision/digest-bound human approval receipts."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat

from .paths import current_uid, current_gid, validate_owned_dir, validate_owned_file
from .actor_identity import is_actor_id


class ApprovalStoreError(RuntimeError):
    """Approval receipt storage or validation failed."""


class ApprovalReplayError(ApprovalStoreError):
    """An already-consumed or duplicate approval receipt was presented."""


def _utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _stamp(value: datetime) -> str:
    if type(value) is not datetime or value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise ApprovalStoreError("timestamp must be UTC-aware")
    return value.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_stamp(value):
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError) as exc:
        raise ApprovalStoreError("stored approval timestamp is malformed") from exc


def _digest(value):
    return type(value) is str and len(value) == 64 and all(ch in "0123456789abcdef" for ch in value)


def _receipt_digest(record):
    payload = {key: record[key] for key in (
        "receipt_id", "task_id", "plan_revision", "plan_digest", "approval_request_id",
        "approver_uid", "approver_gid", "policy_version", "decision", "issued_at", "expires_at",
    )}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


class ApprovalStore:
    _TABLES = {"metadata", "approval_receipts", "approval_audit", "policy_waivers"}

    def __init__(self, paths):
        self.paths = paths
        self._validate_file(allow_missing=True)
        if not self.paths.approvals.exists() and not self.paths.approvals.is_symlink():
            fd = os.open(self.paths.approvals, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            os.close(fd)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            tables = {row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )}
            if not tables:
                connection.execute("CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                connection.execute("INSERT INTO metadata(key,value) VALUES('schema_version','1')")
                connection.execute("""CREATE TABLE approval_receipts (
                    receipt_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    plan_revision INTEGER NOT NULL,
                    plan_digest TEXT NOT NULL,
                    approval_request_id TEXT NOT NULL,
                    approver_uid INTEGER NOT NULL,
                    approver_gid INTEGER NOT NULL,
                    policy_version TEXT NOT NULL,
                    decision TEXT NOT NULL CHECK(decision IN ('approve','deny')),
                    receipt_digest TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    consumed_at TEXT,
                    UNIQUE(task_id,plan_revision,plan_digest,approval_request_id)
                )""")
                connection.execute("""CREATE TABLE approval_audit (
                    event_id TEXT PRIMARY KEY,
                    receipt_id TEXT,
                    task_id TEXT,
                    event TEXT NOT NULL,
                    actor_uid INTEGER,
                    occurred_at TEXT NOT NULL,
                    reason TEXT NOT NULL
                )""")
                connection.execute("""CREATE TABLE policy_waivers (
                    waiver_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, plan_revision INTEGER NOT NULL,
                    plan_digest TEXT NOT NULL, approval_request_id TEXT NOT NULL,
                    policy_version TEXT NOT NULL, risk_level TEXT NOT NULL,
                    decision TEXT NOT NULL CHECK(decision='waived'), integrity_digest TEXT NOT NULL,
                    issued_at TEXT NOT NULL, expires_at TEXT NOT NULL, consumed_at TEXT,
                    UNIQUE(task_id,plan_revision,plan_digest,approval_request_id)
                )""")
            else:
                if tables == {"metadata", "approval_receipts", "approval_audit"}:
                    connection.execute("""CREATE TABLE policy_waivers (
                        waiver_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, plan_revision INTEGER NOT NULL,
                        plan_digest TEXT NOT NULL, approval_request_id TEXT NOT NULL,
                        policy_version TEXT NOT NULL, risk_level TEXT NOT NULL,
                        decision TEXT NOT NULL CHECK(decision='waived'), integrity_digest TEXT NOT NULL,
                        issued_at TEXT NOT NULL, expires_at TEXT NOT NULL, consumed_at TEXT,
                        UNIQUE(task_id,plan_revision,plan_digest,approval_request_id)
                    )""")
                    tables.add("policy_waivers")
                if tables != self._TABLES:
                    raise ApprovalStoreError("approval receipt schema contains missing or unexpected tables")
                row = connection.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
                if row is None or row[0] != "1":
                    raise ApprovalStoreError("approval receipt schema version is unsupported")
                columns = {r[1] for r in connection.execute("PRAGMA table_info(approval_receipts)")}
                expected = {
                    "receipt_id", "task_id", "plan_revision", "plan_digest", "approval_request_id",
                    "approver_uid", "approver_gid", "policy_version", "decision", "receipt_digest",
                    "issued_at", "expires_at", "consumed_at",
                }
                if columns != expected:
                    raise ApprovalStoreError("approval receipt table schema is malformed")
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()
        self._validate_file(allow_missing=False)

    def _validate_file(self, *, allow_missing):
        validate_owned_dir(self.paths.data_dir, uid=current_uid(), gid=current_gid(), mode=0o700,
                           label="daemon data directory")
        if self.paths.approvals.exists() or self.paths.approvals.is_symlink():
            validate_owned_file(self.paths.approvals, uid=current_uid(), gid=current_gid(), mode=0o600,
                                label="approval receipt database")
            return True
        if allow_missing:
            return False
        raise FileNotFoundError("approval receipt database does not exist")

    def _connect(self):
        connection = sqlite3.connect(str(self.paths.approvals), timeout=5.0, isolation_level=None)
        connection.execute("PRAGMA busy_timeout = 5000")
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            self._validate_file(allow_missing=False)
        except BaseException:
            connection.close()
            raise
        return connection

    @staticmethod
    def _row_to_dict(row):
        keys = (
            "receipt_id", "task_id", "plan_revision", "plan_digest", "approval_request_id",
            "approver_uid", "approver_gid", "policy_version", "decision", "receipt_digest",
            "issued_at", "expires_at", "consumed_at",
        )
        return dict(zip(keys, row))

    def _audit(self, connection, *, receipt_id, task_id, event, actor_uid, reason):
        connection.execute(
            "INSERT INTO approval_audit VALUES(?,?,?,?,?,?,?)",
            (secrets.token_hex(16), receipt_id, task_id, event, actor_uid,
             _stamp(_utcnow()), reason),
        )

    def create_receipt(self, *, task_id, plan_revision, plan_digest, approval_request_id,
                       approver_uid, approver_gid, policy_version, decision, ttl_seconds,
                       now=None):
        if type(task_id) is not str or not task_id or len(task_id) > 256:
            raise ApprovalStoreError("task_id is invalid")
        if type(plan_revision) is not int or plan_revision < 0 or type(plan_revision) is bool:
            raise ApprovalStoreError("plan_revision is invalid")
        if not _digest(plan_digest) or type(approval_request_id) is not str or not approval_request_id:
            raise ApprovalStoreError("plan digest or approval request is invalid")
        if not is_actor_id(approver_uid) or type(approver_gid) is not int or approver_gid < 0:
            raise ApprovalStoreError("approver identity is invalid")
        if type(policy_version) is not str or not policy_version.strip() or len(policy_version) > 256:
            raise ApprovalStoreError("policy version is invalid")
        if decision not in ("approve", "deny"):
            raise ApprovalStoreError("decision is invalid")
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 3600:
            raise ApprovalStoreError("approval TTL is invalid")
        now = _utcnow() if now is None else now
        if type(now) is not datetime or now.tzinfo is None or now.utcoffset() != timedelta(0):
            raise ApprovalStoreError("clock must be UTC-aware")
        issued = _stamp(now)
        expires = _stamp(now + timedelta(seconds=ttl_seconds))
        receipt_id = secrets.token_hex(16)
        record = {
            "receipt_id": receipt_id,
            "task_id": task_id,
            "plan_revision": plan_revision,
            "plan_digest": plan_digest,
            "approval_request_id": approval_request_id,
            "approver_uid": approver_uid,
            "approver_gid": approver_gid,
            "policy_version": policy_version,
            "decision": decision,
            "issued_at": issued,
            "expires_at": expires,
            "consumed_at": None,
        }
        record["receipt_digest"] = _receipt_digest(record)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "INSERT INTO approval_receipts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (record["receipt_id"], record["task_id"], record["plan_revision"], record["plan_digest"],
                 record["approval_request_id"], record["approver_uid"], record["approver_gid"],
                 record["policy_version"], record["decision"], record["receipt_digest"],
                 record["issued_at"], record["expires_at"], record["consumed_at"]),
            )
            self._audit(connection, receipt_id=receipt_id, task_id=task_id, event="ISSUED",
                        actor_uid=approver_uid, reason=f"{decision} policy {policy_version}")
            connection.commit()
            return record
        except sqlite3.IntegrityError as exc:
            connection.rollback()
            raise ApprovalStoreError("duplicate approval receipt binding rejected") from exc
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def get_receipt(self, receipt_id):
        if type(receipt_id) is not str or not receipt_id or len(receipt_id) > 128:
            raise ApprovalStoreError("receipt_id is invalid")
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT receipt_id,task_id,plan_revision,plan_digest,approval_request_id,approver_uid,"
                "approver_gid,policy_version,decision,receipt_digest,issued_at,expires_at,consumed_at "
                "FROM approval_receipts WHERE receipt_id=?", (receipt_id,)
            ).fetchone()
        finally:
            connection.close()
        if row is None:
            raise ApprovalStoreError("approval receipt not found")
        return self._row_to_dict(row)

    def list_receipts(self, task_id=None):
        connection = self._connect()
        try:
            if task_id is None:
                rows = connection.execute("SELECT * FROM approval_receipts ORDER BY issued_at, receipt_id").fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM approval_receipts WHERE task_id=? ORDER BY issued_at, receipt_id", (str(task_id),)
                ).fetchall()
        finally:
            connection.close()
        return [self._row_to_dict(row) for row in rows]

    def list_waivers(self, task_id=None):
        connection = self._connect()
        try:
            if task_id is None:
                rows = connection.execute("SELECT * FROM policy_waivers ORDER BY issued_at, waiver_id").fetchall()
            else:
                rows = connection.execute("SELECT * FROM policy_waivers WHERE task_id=? ORDER BY issued_at, waiver_id", (str(task_id),)).fetchall()
        finally:
            connection.close()
        return [self._waiver_row(row) for row in rows]

    def receipt_consumption_audited(self, receipt_id, task_id):
        connection = self._connect()
        try:
            return connection.execute("SELECT 1 FROM approval_audit WHERE receipt_id=? AND task_id=? AND event='CONSUMED' LIMIT 1",
                                      (receipt_id, task_id)).fetchone() is not None
        finally:
            connection.close()

    def waiver_consumption_audited(self, waiver_id, task_id):
        connection = self._connect()
        try:
            rows = connection.execute("SELECT reason FROM approval_audit WHERE task_id=? AND event='WAIVER_CONSUMED'",
                                      (task_id,)).fetchall()
            return any(f"waiver {waiver_id}" in row[0] for row in rows)
        finally:
            connection.close()

    def consume_receipt(self, *, receipt_id, task_id, plan_revision, plan_digest,
                        approval_request_id, actor_uid=None, now=None):
        if type(receipt_id) is not str or not receipt_id or type(task_id) is not str or not task_id:
            raise ApprovalStoreError("receipt binding is invalid")
        if type(plan_revision) is not int or plan_revision < 0 or type(plan_revision) is bool:
            raise ApprovalStoreError("receipt revision is invalid")
        if not _digest(plan_digest) or type(approval_request_id) is not str or not approval_request_id:
            raise ApprovalStoreError("receipt digest/request is invalid")
        now = _utcnow() if now is None else now
        if type(now) is not datetime or now.tzinfo is None or now.utcoffset() != timedelta(0):
            raise ApprovalStoreError("clock must be UTC-aware")
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT receipt_id,task_id,plan_revision,plan_digest,approval_request_id,approver_uid,"
                "approver_gid,policy_version,decision,receipt_digest,issued_at,expires_at,consumed_at "
                "FROM approval_receipts WHERE receipt_id=?", (receipt_id,)
            ).fetchone()
            if row is None:
                raise ApprovalStoreError("approval receipt not found")
            record = self._row_to_dict(row)
            if record["receipt_digest"] != _receipt_digest(record):
                raise ApprovalStoreError("approval receipt integrity check failed")
            if (record["task_id"], record["plan_revision"], record["plan_digest"], record["approval_request_id"]) != (
                    task_id, plan_revision, plan_digest, approval_request_id):
                raise ApprovalStoreError("approval receipt binding does not match request")
            if record["decision"] != "approve":
                raise ApprovalStoreError("approval receipt is not an approval")
            if record["consumed_at"] is not None:
                raise ApprovalReplayError("approval receipt has already been consumed")
            if _parse_stamp(record["expires_at"]) <= now:
                self._audit(connection, receipt_id=receipt_id, task_id=task_id, event="EXPIRED_ATTEMPT",
                            actor_uid=actor_uid, reason="receipt expired before consumption")
                connection.commit()
                raise ApprovalStoreError("approval receipt has expired")
            consumed_at = _stamp(now)
            connection.execute(
                "UPDATE approval_receipts SET consumed_at=? WHERE receipt_id=? AND consumed_at IS NULL",
                (consumed_at, receipt_id),
            )
            self._audit(connection, receipt_id=receipt_id, task_id=task_id, event="CONSUMED",
                        actor_uid=actor_uid, reason="receipt consumed once")
            connection.commit()
            record["consumed_at"] = consumed_at
            return record
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def audit(self, *, task_id=None):
        connection = self._connect()
        try:
            if task_id is None:
                rows = connection.execute("SELECT * FROM approval_audit ORDER BY occurred_at, rowid").fetchall()
            else:
                rows = connection.execute("SELECT * FROM approval_audit WHERE task_id=? ORDER BY occurred_at, rowid",
                                          (str(task_id),)).fetchall()
        finally:
            connection.close()
        return rows

    @staticmethod
    def _waiver_digest(record):
        keys = ("waiver_id", "task_id", "plan_revision", "plan_digest", "approval_request_id",
                "policy_version", "risk_level", "decision", "issued_at", "expires_at")
        return hashlib.sha256(json.dumps({k: record[k] for k in keys}, sort_keys=True,
                                         separators=(",", ":")).encode()).hexdigest()

    def _waiver_row(self, row):
        keys = ("waiver_id", "task_id", "plan_revision", "plan_digest", "approval_request_id",
                "policy_version", "risk_level", "decision", "integrity_digest", "issued_at",
                "expires_at", "consumed_at")
        return dict(zip(keys, row))

    def create_waiver(self, *, task_id, plan_revision, plan_digest, approval_request_id,
                      policy_version, risk_level, ttl_seconds, now=None):
        now = _utcnow() if now is None else now
        if type(task_id) is not str or not task_id or type(plan_revision) is not int or plan_revision < 0 \
                or not _digest(plan_digest) or type(approval_request_id) is not str or not approval_request_id:
            raise ApprovalStoreError("waiver binding is invalid")
        if type(policy_version) is not str or not policy_version.strip() or type(risk_level) is not str:
            raise ApprovalStoreError("waiver policy is invalid")
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 3600:
            raise ApprovalStoreError("waiver TTL is invalid")
        record = {"waiver_id": secrets.token_hex(16), "task_id": task_id,
                  "plan_revision": plan_revision, "plan_digest": plan_digest,
                  "approval_request_id": approval_request_id, "policy_version": policy_version,
                  "risk_level": risk_level, "decision": "waived", "issued_at": _stamp(now),
                  "expires_at": _stamp(now + timedelta(seconds=ttl_seconds)), "consumed_at": None}
        record["integrity_digest"] = self._waiver_digest(record)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute("SELECT * FROM policy_waivers WHERE task_id=? AND plan_revision=? AND plan_digest=? AND approval_request_id=?",
                                          (task_id, plan_revision, plan_digest, approval_request_id)).fetchone()
            if existing:
                old = self._waiver_row(existing)
                if old["consumed_at"] is None and old["integrity_digest"] == self._waiver_digest(old) \
                        and _parse_stamp(old["expires_at"]) > now \
                        and (old["policy_version"], old["risk_level"]) == (policy_version, risk_level):
                    connection.rollback()
                    return old
                raise ApprovalStoreError("duplicate or unusable waiver binding")
            connection.execute("INSERT INTO policy_waivers VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                               tuple(record[k] for k in ("waiver_id", "task_id", "plan_revision", "plan_digest",
                                   "approval_request_id", "policy_version", "risk_level", "decision",
                                   "integrity_digest", "issued_at", "expires_at", "consumed_at")))
            self._audit(connection, receipt_id=None, task_id=task_id, event="WAIVER_ISSUED", actor_uid=None,
                        reason=f"policy {policy_version} waived risk {risk_level}")
            connection.commit()
            return record
        except BaseException:
            connection.rollback(); raise
        finally:
            connection.close()

    def get_waiver(self, waiver_id):
        connection = self._connect()
        try:
            row = connection.execute("SELECT * FROM policy_waivers WHERE waiver_id=?", (waiver_id,)).fetchone()
        finally: connection.close()
        if row is None: raise ApprovalStoreError("policy waiver not found")
        return self._waiver_row(row)

    def consume_waiver(self, *, waiver_id, task_id, plan_revision, plan_digest, approval_request_id,
                       policy_version, risk_level, actor_uid=None, now=None):
        now = _utcnow() if now is None else now
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT * FROM policy_waivers WHERE waiver_id=?", (waiver_id,)).fetchone()
            if row is None: raise ApprovalStoreError("policy waiver not found")
            record = self._waiver_row(row)
            if record["integrity_digest"] != self._waiver_digest(record):
                raise ApprovalStoreError("policy waiver integrity check failed")
            binding = (record["task_id"], record["plan_revision"], record["plan_digest"], record["approval_request_id"])
            if binding != (task_id, plan_revision, plan_digest, approval_request_id):
                raise ApprovalStoreError("policy waiver binding does not match request")
            if (record["decision"], record["policy_version"], record["risk_level"]) != ("waived", policy_version, risk_level):
                raise ApprovalStoreError("policy waiver no longer matches current policy")
            if record["consumed_at"] is not None: raise ApprovalReplayError("policy waiver has already been consumed")
            if _parse_stamp(record["expires_at"]) <= now: raise ApprovalStoreError("policy waiver has expired")
            consumed = _stamp(now)
            connection.execute("UPDATE policy_waivers SET consumed_at=? WHERE waiver_id=? AND consumed_at IS NULL", (consumed, waiver_id))
            self._audit(connection, receipt_id=None, task_id=task_id, event="WAIVER_CONSUMED", actor_uid=actor_uid,
                        reason=f"policy waiver {waiver_id} consumed once")
            connection.commit(); record["consumed_at"] = consumed; return record
        except BaseException:
            connection.rollback(); raise
        finally: connection.close()


__all__ = ["ApprovalStore", "ApprovalStoreError", "ApprovalReplayError"]
