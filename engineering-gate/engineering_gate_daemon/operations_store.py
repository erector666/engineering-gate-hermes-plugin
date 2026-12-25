"""Durable daemon-owned operational limits, audit trail and conservative recovery."""
import json, os, sqlite3
from pathlib import Path
from datetime import datetime, timezone
from .paths import ensure_private_file
from .actor_identity import is_actor_id
try:
    from engineering_gate_core.operations_policy import TaskBudget
except ImportError:
    from ..engineering_gate_core.operations_policy import TaskBudget

class OperationsStore:
    VERSION='2'
    def __init__(self,path):
        self.path=Path(path); self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        ensure_private_file(self.path, mode=0o600)
        self.db=sqlite3.connect(self.path,timeout=5,isolation_level=None)
        os.chmod(self.path,0o600); self.db.execute('PRAGMA journal_mode=WAL'); self.db.execute('PRAGMA synchronous=FULL')
        self.db.executescript('''CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS tasks(task_id TEXT PRIMARY KEY,revision INTEGER NOT NULL,digest TEXT NOT NULL,risk TEXT NOT NULL,budget TEXT NOT NULL,started REAL NOT NULL,status TEXT NOT NULL,reason TEXT NOT NULL DEFAULT '',corrections INTEGER NOT NULL DEFAULT 0,no_progress INTEGER NOT NULL DEFAULT 0,review_failures INTEGER NOT NULL DEFAULT 0,model_calls INTEGER NOT NULL DEFAULT 0,tokens INTEGER NOT NULL DEFAULT 0,cost REAL NOT NULL DEFAULT 0,cancelled INTEGER NOT NULL DEFAULT 0,escalation_required INTEGER NOT NULL DEFAULT 0,escalation_verified INTEGER NOT NULL DEFAULT 0,in_flight TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS attempts(id INTEGER PRIMARY KEY,task_id TEXT NOT NULL,kind TEXT NOT NULL,fingerprint TEXT NOT NULL,created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS telemetry(id INTEGER PRIMARY KEY,task_id TEXT NOT NULL,event TEXT NOT NULL,payload TEXT NOT NULL,created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS attestations(id INTEGER PRIMARY KEY,task_id TEXT NOT NULL,payload TEXT NOT NULL,verified INTEGER NOT NULL,created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS escalation_requirements(task_id TEXT PRIMARY KEY,reason TEXT NOT NULL,required_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS cancellations(task_id TEXT PRIMARY KEY,actor TEXT NOT NULL,reason TEXT NOT NULL,created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS usage(id INTEGER PRIMARY KEY,task_id TEXT NOT NULL,provider_id TEXT,model_id TEXT,request_id TEXT NOT NULL,tokens INTEGER,cost REAL,token_measurement TEXT NOT NULL,cost_measurement TEXT NOT NULL,created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS reservations(request_id TEXT PRIMARY KEY,task_id TEXT NOT NULL,revision INTEGER NOT NULL,digest TEXT NOT NULL,provider_id TEXT,model_id TEXT,reserved_calls INTEGER NOT NULL,reserved_tokens INTEGER NOT NULL,reserved_cost REAL NOT NULL,status TEXT NOT NULL,created REAL NOT NULL);
        CREATE TRIGGER IF NOT EXISTS telemetry_no_update BEFORE UPDATE ON telemetry BEGIN SELECT RAISE(ABORT,'append-only telemetry'); END;
        CREATE TRIGGER IF NOT EXISTS telemetry_no_delete BEFORE DELETE ON telemetry BEGIN SELECT RAISE(ABORT,'append-only telemetry'); END;
        INSERT OR IGNORE INTO metadata VALUES('schema_version','1');''')
        version=self.db.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
        columns={r[1] for r in self.db.execute('PRAGMA table_info(tasks)')}
        for name in ('escalation_target_provider','escalation_target_model','escalation_capability'):
            if name not in columns: self.db.execute(f"ALTER TABLE tasks ADD COLUMN {name} TEXT NOT NULL DEFAULT ''")
        if version==('1',): self.db.execute("UPDATE metadata SET value='2' WHERE key='schema_version'")
        elif version != ('2',): raise ValueError('operations schema unsupported')
    def _now(self,now=None): return now.timestamp() if isinstance(now,datetime) else (float(now) if now is not None else datetime.now(timezone.utc).timestamp())
    def ensure_task(self,task_id,revision,digest,risk,budget,now=None):
        if type(budget)is not TaskBudget: raise ValueError('valid operational budget required')
        row=self.db.execute('SELECT revision,digest FROM tasks WHERE task_id=?',(task_id,)).fetchone()
        if row and row!=(revision,digest):
            self.db.execute('UPDATE tasks SET revision=?,digest=?,risk=?,budget=? WHERE task_id=?',(revision,digest,risk.value,json.dumps(budget.__dict__,sort_keys=True),task_id))
        if not row: self.db.execute('INSERT INTO tasks(task_id,revision,digest,risk,budget,started,status) VALUES(?,?,?,?,?,?,?)',(task_id,revision,digest,risk.value,json.dumps(budget.__dict__,sort_keys=True),self._now(now),'active'))
        return self.state(task_id)
    def state(self,task_id):
        r=self.db.execute('SELECT task_id,revision,digest,risk,budget,started,status,reason,corrections,no_progress,review_failures,model_calls,tokens,cost,cancelled,escalation_required,escalation_verified,in_flight,escalation_target_provider,escalation_target_model,escalation_capability FROM tasks WHERE task_id=?',(task_id,)).fetchone()
        if not r: raise KeyError(task_id)
        names=('task_id','revision','digest','risk','budget','started','status','reason','corrections','no_progress','review_failures','model_calls','tokens','cost','cancelled','escalation_required','escalation_verified','in_flight','escalation_target_provider','escalation_target_model','escalation_capability'); d=dict(zip(names,r));d['budget']=json.loads(d['budget']);d['attempts']=self.db.execute('SELECT COUNT(*) FROM attempts WHERE task_id=?',(task_id,)).fetchone()[0];d['telemetry_count']=self.db.execute('SELECT COUNT(*) FROM telemetry WHERE task_id=?',(task_id,)).fetchone()[0];d['usage_breakdown']={x:self.db.execute('SELECT COUNT(*) FROM usage WHERE task_id=? AND token_measurement=?',(task_id,x)).fetchone()[0] for x in ('measured','estimated','unavailable')};return d
    def telemetry(self,task_id): return [{'event':e,'payload':json.loads(p),'created':t} for e,p,t in self.db.execute('SELECT event,payload,created FROM telemetry WHERE task_id=? ORDER BY id',(task_id,))]
    def assign_builder_owner(self,task_id,owner_uid,*,authority_uid,now=None):
        """Durably assign a task to a configured builder by a trusted approver authority."""
        if not is_actor_id(owner_uid) or not is_actor_id(authority_uid):
            raise PermissionError('invalid task ownership assignment')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            rows=self.db.execute("SELECT payload FROM telemetry WHERE task_id=? AND event='owner_assigned' ORDER BY id",(task_id,)).fetchall()
            owner=None
            for (raw,) in rows:
                owner=json.loads(raw)['owner_uid']
            if owner is None:
                self.record_telemetry(task_id,'owner_assigned',{'owner_uid':owner_uid,'authority_uid':authority_uid},now=now)
            elif owner != owner_uid:
                raise PermissionError('task ownership is already assigned to another builder UID')
            self.db.execute('COMMIT')
        except Exception:
            if self.db.in_transaction: self.db.execute('ROLLBACK')
            raise
    def require_builder_owner(self,task_id,uid):
        """Require a trusted owner assignment; never claim ownership from first use."""
        if not is_actor_id(uid): raise PermissionError('invalid builder peer UID')
        row=self.db.execute("SELECT payload FROM telemetry WHERE task_id=? AND event='owner_assigned' ORDER BY id DESC LIMIT 1",(task_id,)).fetchone()
        if row is None:
            raise PermissionError('task has no trusted owner assignment')
        owner=json.loads(row[0])['owner_uid']
        if owner != uid:
            self.record_telemetry(task_id,'owner_mismatch',{'owner_uid':owner,'actor_uid':uid})
            raise PermissionError('task is owned by another builder UID')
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
    def reserve_model_call(self,task_id,*,binding,request_id,provider_id=None,model_id=None,reserved_tokens=None,reserved_cost=None,model_calls=1):
        if type(model_calls)is not int or model_calls < 0: raise ValueError('model_calls must be nonnegative')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            s=self.check_or_deny(task_id,'model_call',binding); b=s['budget']
            pend=self.db.execute("SELECT COALESCE(SUM(reserved_calls),0),COALESCE(SUM(reserved_tokens),0),COALESCE(SUM(reserved_cost),0) FROM reservations WHERE task_id=? AND status='reserved'",(task_id,)).fetchone()
            rt=(max(0,b['max_tokens']-s['tokens']-pend[1]) if model_calls else 0) if reserved_tokens is None else int(reserved_tokens)
            rc=(max(0,b['max_cost_usd']-s['cost']-pend[2]) if model_calls else 0.0) if reserved_cost is None else float(reserved_cost)
            if rt<0 or rc<0: raise ValueError('reservation amounts must be nonnegative')
            if s['model_calls']+pend[0]+model_calls>b['max_model_calls'] or s['tokens']+pend[1]+rt>b['max_tokens'] or s['cost']+pend[2]+rc>b['max_cost_usd']: raise PermissionError('operational budget reservation denied')
            self.db.execute("INSERT INTO reservations VALUES(?,?,?,?,?,?,?,?,?,'reserved',?)",(request_id,task_id,s['revision'],s['digest'],provider_id,model_id,model_calls,rt,rc,self._now()))
            self.record_telemetry(task_id,'usage_reserved',{'request_id':request_id,'reserved_calls':model_calls,'reserved_tokens':rt,'reserved_cost':rc})
            self.db.execute('COMMIT'); return request_id
        except Exception:
            self.db.execute('ROLLBACK'); raise
    def reconcile_model_call(self,request_id,*,tokens=None,cost_usd=None,token_measurement='unavailable',cost_measurement='unavailable',provider_id=None,model_id=None,model_calls=None,request_count=None):
        if token_measurement not in ('measured','estimated','unavailable') or cost_measurement not in ('measured','estimated','unavailable'): raise ValueError('invalid usage measurement')
        if tokens is not None and (type(tokens)is not int or tokens<0): raise ValueError('invalid token usage')
        if cost_usd is not None and (type(cost_usd) not in (int,float) or cost_usd<0 or not __import__('math').isfinite(cost_usd)): raise ValueError('invalid cost usage')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            r=self.db.execute("SELECT task_id,reserved_tokens,reserved_cost,status,reserved_calls FROM reservations WHERE request_id=?",(request_id,)).fetchone()
            if not r or r[3]!='reserved': raise ValueError('unknown or reconciled reservation')
            task,rt,rc,_,reserved_calls=r; calls=(reserved_calls if model_calls is None else model_calls) if request_count is None else request_count
            if type(calls)is not int or calls < 0: raise ValueError('invalid model call count')
            actual_tokens=int(tokens or 0) if token_measurement!='unavailable' else rt; actual_cost=float(cost_usd or 0) if cost_measurement!='unavailable' else rc
            overrun={'request_id':request_id,'reserved_tokens':rt,'reported_tokens':actual_tokens,'token_measurement':token_measurement,'reserved_cost_usd':rc,'reported_cost_usd':actual_cost,'cost_measurement':cost_measurement}
            if ((token_measurement!='unavailable' and actual_tokens>rt) or (cost_measurement!='unavailable' and actual_cost>rc)):
                self.record_telemetry(task,'billing_overrun',overrun)
            self.db.execute('UPDATE tasks SET model_calls=model_calls+?,tokens=tokens+?,cost=cost+? WHERE task_id=?',(calls,actual_tokens,actual_cost,task))
            self.db.execute("UPDATE reservations SET status='reconciled' WHERE request_id=?",(request_id,))
            self.db.execute('INSERT INTO usage(task_id,provider_id,model_id,request_id,tokens,cost,token_measurement,cost_measurement,created) VALUES(?,?,?,?,?,?,?,?,?)',(task,provider_id,model_id,request_id,tokens,cost_usd,token_measurement,cost_measurement,self._now()))
            self.record_telemetry(task,'usage_reconciled',{'request_id':request_id,'model_calls':calls,'token_measurement':token_measurement,'cost_measurement':cost_measurement,'tokens':actual_tokens,'cost_usd':actual_cost})
            self.db.execute('COMMIT')
        except Exception: self.db.execute('ROLLBACK'); raise
    def billing_reconciliation(self,task_id):
        """Summarize daemon reservations against reconciled provider usage reports."""
        reserved=self.db.execute('SELECT COUNT(*),COALESCE(SUM(reserved_calls),0),COALESCE(SUM(reserved_tokens),0),COALESCE(SUM(reserved_cost),0) FROM reservations WHERE task_id=?',(task_id,)).fetchone()
        usage=self.db.execute('''SELECT COUNT(*),
            COALESCE(SUM(CASE WHEN u.token_measurement='unavailable' THEN r.reserved_tokens ELSE u.tokens END),0),
            COALESCE(SUM(CASE WHEN u.cost_measurement='unavailable' THEN r.reserved_cost ELSE u.cost END),0)
            FROM usage u JOIN reservations r ON r.request_id=u.request_id WHERE u.task_id=?''',(task_id,)).fetchone()
        reconciled_reservations=self.db.execute('''SELECT COUNT(*),COALESCE(SUM(r.reserved_calls),0),COALESCE(SUM(r.reserved_tokens),0),COALESCE(SUM(r.reserved_cost),0)
            FROM reservations r JOIN usage u ON u.request_id=r.request_id WHERE r.task_id=?''',(task_id,)).fetchone()
        token_counts={m:self.db.execute('SELECT COUNT(*) FROM usage WHERE task_id=? AND token_measurement=?',(task_id,m)).fetchone()[0] for m in ('measured','estimated','unavailable')}
        cost_counts={m:self.db.execute('SELECT COUNT(*) FROM usage WHERE task_id=? AND cost_measurement=?',(task_id,m)).fetchone()[0] for m in ('measured','estimated','unavailable')}
        overrun=self.db.execute("SELECT COUNT(*) FROM telemetry WHERE task_id=? AND event='billing_overrun'",(task_id,)).fetchone()[0]
        return {'reservation':{'count':reserved[0],'calls':reserved[1],'tokens':reserved[2],'cost_usd':reserved[3]},'reconciled_reservation':{'count':reconciled_reservations[0],'calls':reconciled_reservations[1],'tokens':reconciled_reservations[2],'cost_usd':reconciled_reservations[3]},'reconciled_usage':{'count':usage[0],'tokens':usage[1],'cost_usd':usage[2],'token_measurement_counts':token_counts,'cost_measurement_counts':cost_counts},'deltas':{'tokens':usage[1]-reconciled_reservations[2],'cost_usd':usage[2]-reconciled_reservations[3]},'overrun_event_count':overrun}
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
        self.db.execute("UPDATE tasks SET escalation_verified=1,escalation_target_provider=?,escalation_target_model=?,escalation_capability=?,status='active',reason='' WHERE task_id=?",(payload['provider_id'],payload['model_id'],payload['capability'],task_id));self.db.execute('INSERT INTO attestations(task_id,payload,verified,created) VALUES(?,?,1,?)',(task_id,json.dumps(payload,sort_keys=True),self._now()));self.record_telemetry(task_id,'escalation_verified',{'provider_id':payload['provider_id'],'model_id':payload['model_id'],'capability':payload['capability']})
    def mark_completed(self,task_id):self.db.execute("UPDATE tasks SET status='completed' WHERE task_id=?",(task_id,));self.record_telemetry(task_id,'completed',{})
