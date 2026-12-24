"""Crash conservative one-shot Windows replay ledger."""
import sqlite3
from contextlib import closing
from pathlib import Path

class ReplayError(ValueError): pass

class ReplayLedger:
    def __init__(self, path):
        self.path = Path(path); self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self.db()) as d:
            d.execute("CREATE TABLE IF NOT EXISTS permits (permit_id TEXT PRIMARY KEY, status TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '')")
            d.execute("UPDATE permits SET status='CONSUMED_UNCERTAIN', detail='reconciled after restart' WHERE status='IN_PROGRESS'")
            d.execute("CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, permit_id TEXT NOT NULL, status TEXT NOT NULL, detail TEXT NOT NULL)")
    def db(self):
        d=sqlite3.connect(str(self.path), timeout=5, isolation_level=None); d.execute("PRAGMA busy_timeout=5000"); return d
    def begin(self, permit_id):
        if type(permit_id) is not str or not permit_id: raise ReplayError("invalid permit id")
        d=self.db()
        try:
            d.execute("BEGIN IMMEDIATE")
            d.execute("INSERT INTO permits(permit_id,status) VALUES(?,'IN_PROGRESS')",(permit_id,))
            d.execute("INSERT INTO audit(permit_id,status,detail) VALUES(?,'IN_PROGRESS','reserved')",(permit_id,)); d.commit()
        except sqlite3.IntegrityError as e: d.rollback(); raise ReplayError("permit already used") from e
        finally: d.close()
    def finish(self, permit_id, status, detail=''):
        if status not in ('CONSUMED','CONSUMED_UNCERTAIN'): raise ReplayError("invalid terminal status")
        d=self.db()
        try:
            d.execute("BEGIN IMMEDIATE"); c=d.execute("UPDATE permits SET status=?,detail=? WHERE permit_id=? AND status='IN_PROGRESS'",(status,detail,permit_id))
            if c.rowcount != 1: d.rollback(); raise ReplayError("permit is not in progress")
            d.execute("INSERT INTO audit(permit_id,status,detail) VALUES(?,?,?)",(permit_id,status,detail)); d.commit()
        finally: d.close()
    def status(self, permit_id):
        with closing(self.db()) as d:
            row=d.execute("SELECT status FROM permits WHERE permit_id=?",(permit_id,)).fetchone()
        return None if row is None else row[0]
