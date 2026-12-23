"""Durable daemon-owned operational limits, audit trail and conservative recovery."""
import json, os, sqlite3
from pathlib import Path
from datetime import datetime, timezone
from .paths import validate_owned_file
from engineering_gate_core.operations_policy import TaskBudget

class OperationsStore:
    VERSION='1'
    def __init__(self,path):
        self.path=Path(path); self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        if self.path.exists(): validate_owned_file(self.path,mode=0o600,label='operations database')
        self.db=sqlite3.connect(self.path,timeout=5,isolation_level=None)
        os.chmod(self.path,0o600); self.db.execute('PRAGMA journal_mode=WAL'); self.db.execute('PRAGMA synchronous=FULL')
        self.db.executescript('''CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS tasks(task_id TEXT PRIMARY KEY,revision INTEGER NOT NULL,digest TEXT NOT NULL,risk TEXT NOT NULL,budget TEXT NOT NULL,started REAL NOT NULL,status TEXT NOT NULL,reason TEXT NOT NULL DEFAULT '',corrections INTEGER NOT NULL DEFAULT 0,no_progress INTEGER NOT NULL DEFAULT 0,review_failures INTEGER NOT NULL DEFAULT 0,model_calls INTEGER NOT NULL DEFAULT 0,tokens INTEGER NOT NULL DEFAULT 0,cost REAL NOT NULL DEFAULT 0,cancelled INTEGER NOT NULL DEFAULT 0,escalation_required INTEGER NOT NULL DEFAULT 0,escalation_verified INTEGER NOT NULL DEFAULT 0,in_flight TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS attempts(id INTEGER PRIMARY KEY,task_id TEXT NOT NULL,kind TEXT NOT NULL,fingerprint TEXT NOT NULL,created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS telemetry(id INTEGER PRIMARY KEY,task_id TEXT NOT NULL,event TEXT NOT NULL,payload TEXT NOT NULL,created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS attestations(id INTEGER PRIMARY KEY,task_id TEXT NOT NULL,payload TEXT NOT NULL,verified INTEGER NOT NULL,created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS escalation_requirements(task_id TEXT PRIMARY KEY,reason TEXT NOT NULL,required_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS cancellations(task_id TEXT PRIMARY KEY,actor TEXT NOT NULL,reason TEXT NOT NULL,created REAL NOT NULL);
        CREATE TRIGGER IF NOT EXISTS telemetry_no_update BEFORE UPDATE ON telemetry BEGIN SELECT RAISE(ABORT,'append-only telemetry'); END;
        CREATE TRIGGER IF NOT EXISTS telemetry_no_delete BEFORE DELETE ON telemetry BEGIN SELECT RAISE(ABORT,'append-only telemetry'); END;
        INSERT OR IGNORE INTO metadata VALUES('schema_version','1');''')
        if self.db.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone() != ('1',): raise ValueError('operations schema unsupported')
    def _now(self,now=None): return now.timestamp() if isinstance(now,datetime) else (float(now) if now is not None else datetime.now(timezone.utc).timestamp())
    def ensure_task(self,task_id,revision,digest,risk,budget,now=None):
        if type(budget)is not TaskBudget: raise ValueError('valid operational budget required')
        row=self.db.execute('SELECT revision,digest FROM tasks WHERE task_id=?',(task_id,)).fetchone()
        if row and row!=(revision,digest):
            self.db.execute('UPDATE tasks SET revision=?,digest=?,risk=?,budget=? WHERE task_id=?',(revision,digest,risk.value,json.dumps(budget.__dict__,sort_keys=True),task_id))
        if not row: self.db.execute('INSERT INTO tasks(task_id,revision,digest,risk,budget,started,status) VALUES(?,?,?,?,?,?,?)',(task_id,revision,digest,risk.value,json.dumps(budget.__dict__,sort_keys=True),self._now(now),'active'))
        return self.state(task_id)
    def state(self,task_id):
        r=self.db.execute('SELECT task_id,revision,digest,risk,budget,started,status,reason,corrections,no_progress,review_failures,model_calls,tokens,cost,cancelled,escalation_required,escalation_verified,in_flight FROM tasks WHERE task_id=?',(task_id,)).fetchone()
        if not r: raise KeyError(task_id)
        names=('task_id','revision','digest','risk','budget','started','status','reason','corrections','no_progress','review_failures','model_calls','tokens','cost','cancelled','escalation_required','escalation_verified','in_flight'); d=dict(zip(names,r));d['budget']=json.loads(d['budget']);d['attempts']=self.db.execute('SELECT COUNT(*) FROM attempts WHERE task_id=?',(task_id,)).fetchone()[0];d['telemetry_count']=self.db.execute('SELECT COUNT(*) FROM telemetry WHERE task_id=?',(task_id,)).fetchone()[0];return d
    def telemetry(self,task_id): return [{'event':e,'payload':json.loads(p),'created':t} for e,p,t in self.db.execute('SELECT event,payload,created FROM telemetry WHERE task_id=? ORDER BY id',(task_id,))]
    def record_telemetry(self,task_id,event,payload=None,now=None): self.db.execute('INSERT INTO telemetry(task_id,event,payload,created) VALUES(?,?,?,?)',(task_id,event,json.dumps(payload or {},sort_keys=True,separators=(',',':')),self._now(now)))
    def suspend(self,task_id,reason): self.db.execute("UPDATE tasks SET status='suspended',reason=? WHERE task_id=?",(reason,task_id));self.record_telemetry(task_id,'suspend',{'reason':reason})
    def check_or_deny(self,task_id,operation,binding=None,now=None):
        s=self.state(task_id); t=self._now(now); b=s['budget']
        if binding and tuple(binding)!=(s['revision'],s['digest']): raise PermissionError('operational binding mismatch')
        reason=('task cancelled' if s['cancelled'] else s['reason'] if s['status']!='active' else 'operation outcome uncertain' if s['in_flight'] else 'wall-clock budget exhausted' if t-s['started']>=b['max_wall_seconds'] else 'correction budget exhausted' if s['corrections']>=b['max_correction_attempts'] else 'review failure budget exhausted' if s['review_failures']>=b['max_review_failures'] else 'model-call budget exhausted' if s['model_calls']>=b['max_model_calls'] else 'token budget exhausted' if s['tokens']>=b['max_tokens'] else 'cost budget exhausted' if s['cost']>=b['max_cost_usd'] else 'model escalation required' if s['escalation_required'] and not s['escalation_verified'] else '')
        if reason:
            if reason=='wall-clock budget exhausted': self.suspend(task_id,reason)
            raise PermissionError(reason)
        return s
    def record_operation(self,task_id,operation,binding=None,now=None): self.check_or_deny(task_id,operation,binding,now);self.record_telemetry(task_id,operation,{'binding':binding})
    def record_usage(self,task_id,*,model_calls=0,tokens=0,cost_usd=0):
        if any(type(v) not in (int,float) or v<0 for v in (model_calls,tokens,cost_usd)):raise ValueError('usage must be nonnegative')
        self.db.execute('UPDATE tasks SET model_calls=model_calls+?,tokens=tokens+?,cost=cost+? WHERE task_id=?',(model_calls,tokens,cost_usd,task_id))
    def record_correction(self,task_id,fingerprint,kind='correction'):
        old=self.db.execute('SELECT fingerprint FROM attempts WHERE task_id=? ORDER BY id DESC LIMIT 1',(task_id,)).fetchone(); identical=bool(old and old[0]==fingerprint)
        s=self.state(task_id); no=s['no_progress']+1 if identical else 0
        self.db.execute('INSERT INTO attempts(task_id,kind,fingerprint,created) VALUES(?,?,?,?)',(task_id,kind,fingerprint,self._now()))
        self.db.execute('UPDATE tasks SET corrections=corrections+?,review_failures=review_failures+?,no_progress=? WHERE task_id=?',(kind=='correction',kind=='review_failure',no,task_id))
        self.record_telemetry(task_id,kind,{'fingerprint':fingerprint,'identical':identical,'no_progress':no})
        b=self.state(task_id)['budget']
        if no>=b['max_no_progress'] or self.state(task_id)['corrections']>=b['max_correction_attempts'] or self.state(task_id)['review_failures']>=b['max_review_failures']: self.suspend(task_id,'operational retry limit reached');return False
        return True
    def request_cancel(self,task_id,actor,reason):
        s=self.state(task_id)
        if not s['cancelled']:
            self.db.execute("UPDATE tasks SET cancelled=1,status='suspended',reason='cancelled' WHERE task_id=?",(task_id,));self.db.execute('INSERT INTO cancellations VALUES(?,?,?,?)',(task_id,actor,reason,self._now()));self.record_telemetry(task_id,'cancel',{'actor':actor,'reason':reason})
        return self.state(task_id)
    def mark_in_flight(self,task_id,operation): self.db.execute('UPDATE tasks SET in_flight=? WHERE task_id=?',(operation,task_id));self.record_telemetry(task_id,'in_flight',{'operation':operation})
    def finish(self,task_id,outcome): self.db.execute("UPDATE tasks SET in_flight='',status=CASE WHEN ?='uncertain' THEN 'suspended' ELSE status END,reason=CASE WHEN ?='uncertain' THEN 'operation outcome uncertain' ELSE reason END WHERE task_id=?",(outcome,outcome,task_id));self.record_telemetry(task_id,'finish',{'outcome':outcome})
    def reconcile_restart(self):
        rows=self.db.execute("SELECT task_id,in_flight FROM tasks WHERE in_flight!=''").fetchall()
        for task,op in rows:self.finish(task,'uncertain')
    def require_escalation(self,task_id,reason):
        self.db.execute('UPDATE tasks SET escalation_required=1 WHERE task_id=?',(task_id,));self.db.execute('INSERT OR REPLACE INTO escalation_requirements VALUES(?,?,?)',(task_id,reason,self._now()));self.record_telemetry(task_id,'escalation_required',{'reason':reason})
    def accept_verified_escalation(self,task_id,payload):
        if not self.state(task_id)['escalation_required']: raise PermissionError('task does not require model escalation')
        self.db.execute('UPDATE tasks SET escalation_verified=1,status=\'active\',reason=\'\' WHERE task_id=?',(task_id,));self.db.execute('INSERT INTO attestations(task_id,payload,verified,created) VALUES(?,?,1,?)',(task_id,json.dumps(payload,sort_keys=True),self._now()));self.record_telemetry(task_id,'escalation_verified',{})
    def mark_completed(self,task_id):self.db.execute("UPDATE tasks SET status='completed' WHERE task_id=?",(task_id,));self.record_telemetry(task_id,'completed',{})
