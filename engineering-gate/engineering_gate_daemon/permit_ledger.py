"""Durable atomic reservation ledger for one-shot execution permits."""
from __future__ import annotations
import os, sqlite3, stat
from pathlib import Path
from uuid import uuid4


class PermitLedgerError(ValueError): pass


class PermitLedger:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
            os.close(fd)
        except FileExistsError:
            info = self.path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_gid != os.getegid()
                    or stat.S_IMODE(info.st_mode) != 0o600):
                raise PermissionError("permit ledger must be a daemon-owned mode 0600 regular file")
        with self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            db.execute("INSERT OR IGNORE INTO metadata(key,value) VALUES('schema_version','1')")
            db.execute("CREATE TABLE IF NOT EXISTS permits(permit_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, workspace TEXT NOT NULL, operation TEXT NOT NULL, digest TEXT NOT NULL, status TEXT NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL, outcome TEXT, plan_revision INTEGER NOT NULL DEFAULT 0, plan_digest TEXT NOT NULL DEFAULT '', budget INTEGER NOT NULL DEFAULT 1)")
            cols={r[1] for r in db.execute("PRAGMA table_info(permits)")}
            for name,typ,default in (("plan_revision","INTEGER","0"),("plan_digest","TEXT","''"),("budget","INTEGER","1")):
                if name not in cols: db.execute(f"ALTER TABLE permits ADD COLUMN {name} {typ} NOT NULL DEFAULT {default}")
            db.execute("DROP INDEX IF EXISTS one_operation")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_operation ON permits(task_id,plan_revision,plan_digest,workspace,operation)")
            db.execute("DROP INDEX IF EXISTS one_inflight_task_workspace")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_inflight_task_workspace ON permits(task_id,plan_revision,plan_digest,workspace) WHERE status='RESERVED'")
            db.execute("CREATE TABLE IF NOT EXISTS permit_audit(id INTEGER PRIMARY KEY, permit_id TEXT NOT NULL, status TEXT NOT NULL, at TEXT NOT NULL, detail TEXT NOT NULL)")
            rows = db.execute("SELECT permit_id FROM permits WHERE status='RESERVED'").fetchall()
            db.execute("UPDATE permits SET status='CONSUMED_UNCERTAIN',outcome='recovered after restart' WHERE status='RESERVED'")
            for (pid,) in rows: db.execute("INSERT INTO permit_audit(permit_id,status,at,detail) VALUES(?,'CONSUMED_UNCERTAIN',datetime('now'), 'recovered after restart')", (pid,))

    def _db(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def reserve(self, *, task_id, workspace, operation, digest, expires_at, now, plan_revision=0, plan_digest="", budget=1):
        if type(budget) is not int or budget < 1: raise PermitLedgerError("invalid mutation budget")
        pid = uuid4().hex
        db = self._db()
        try:
            db.execute("BEGIN IMMEDIATE")
            expired = db.execute("SELECT permit_id FROM permits WHERE status='RESERVED' AND expires_at<=?", (now,)).fetchall()
            db.execute("UPDATE permits SET status='CONSUMED_UNCERTAIN',outcome='permit expired while reserved' WHERE status='RESERVED' AND expires_at<=?", (now,))
            for (old_id,) in expired:
                db.execute("INSERT INTO permit_audit(permit_id,status,at,detail) VALUES(?,'CONSUMED_UNCERTAIN',?,'permit expired while reserved')", (old_id, now))
            uncertain=db.execute("SELECT 1 FROM permits WHERE task_id=? AND plan_revision=? AND plan_digest=? AND status='CONSUMED_UNCERTAIN' LIMIT 1",(task_id,plan_revision,plan_digest)).fetchone()
            used=db.execute("SELECT COUNT(*) FROM permits WHERE task_id=? AND plan_revision=? AND plan_digest=? AND workspace=?",(task_id,plan_revision,plan_digest,workspace)).fetchone()[0]
            if uncertain:
                db.commit(); raise PermitLedgerError("uncertain permit blocks this task plan")
            if used>=budget:
                db.commit(); raise PermitLedgerError("planned mutation budget exhausted")
            db.execute("INSERT INTO permits(permit_id,task_id,workspace,operation,digest,status,expires_at,created_at,outcome,plan_revision,plan_digest,budget) VALUES(?,?,?,?,?,'RESERVED',?,?,NULL,?,?,?)", (pid, task_id, workspace, operation, digest, expires_at, now, plan_revision, plan_digest,budget))
            db.execute("INSERT INTO permit_audit(permit_id,status,at,detail) VALUES(?,'RESERVED',?,'dispatch reservation')", (pid, now))
            db.commit(); return pid
        except sqlite3.IntegrityError as exc:
            # Keep expiry transitions durable even when the new reservation is
            # rejected by the one-shot uniqueness constraint.
            db.commit(); raise PermitLedgerError("operation already reserved or consumed") from exc
        finally: db.close()

    def finish(self, permit_id, status, *, at, detail=""):
        if status not in ("CONSUMED", "CONSUMED_UNCERTAIN"): raise PermitLedgerError("invalid terminal status")
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            cur = db.execute("UPDATE permits SET status=?,outcome=? WHERE permit_id=? AND status='RESERVED'", (status, detail, permit_id))
            if cur.rowcount != 1: db.rollback(); raise PermitLedgerError("permit is not reserved")
            db.execute("INSERT INTO permit_audit(permit_id,status,at,detail) VALUES(?,?,?,?)", (permit_id,status,at,detail)); db.commit()

    def status(self, permit_id):
        with self._db() as db:
            row=db.execute("SELECT status FROM permits WHERE permit_id=?",(permit_id,)).fetchone()
        return None if row is None else row[0]

    def consumed_count(self, *, task_id, plan_revision, plan_digest, workspace):
        """Count successful one-shot writes for one exact plan/workspace binding."""
        with self._db() as db:
            return db.execute(
                "SELECT COUNT(*) FROM permits WHERE task_id=? AND plan_revision=? AND plan_digest=? AND workspace=? AND status='CONSUMED'",
                (task_id, plan_revision, plan_digest, workspace),
            ).fetchone()[0]
