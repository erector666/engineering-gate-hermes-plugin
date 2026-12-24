import pytest
from engineering_gate_windows.replay_ledger import ReplayLedger, ReplayError

def test_begin_is_one_shot_and_finish_only_from_progress(tmp_path):
    l=ReplayLedger(tmp_path/'ledger.db'); l.begin('p1'); assert l.status('p1')=='IN_PROGRESS'
    with pytest.raises(ReplayError): l.begin('p1')
    l.finish('p1','CONSUMED'); assert l.status('p1')=='CONSUMED'
    with pytest.raises(ReplayError): l.finish('p1','CONSUMED')

def test_restart_reconciles_in_progress_to_uncertain_and_denies_reuse(tmp_path):
    path=tmp_path/'ledger.db'; l=ReplayLedger(path); l.begin('p1')
    recovered=ReplayLedger(path); assert recovered.status('p1')=='CONSUMED_UNCERTAIN'
    with pytest.raises(ReplayError): recovered.begin('p1')

def test_operations_close_sqlite_connections(tmp_path, monkeypatch):
    import sqlite3
    opened = []
    real_connect = sqlite3.connect
    class Tracked:
        def __init__(self, conn): self.conn=conn; self.closed=False
        def close(self): self.closed=True; return self.conn.close()
        def __getattr__(self, name): return getattr(self.conn, name)
    def connect(*args, **kwargs):
        conn=Tracked(real_connect(*args, **kwargs)); opened.append(conn); return conn
    monkeypatch.setattr(sqlite3, 'connect', connect)
    ledger=ReplayLedger(tmp_path/'connections.db')
    ledger.begin('x'); ledger.status('x'); ledger.finish('x','CONSUMED')
    assert opened and all(conn.closed for conn in opened)
