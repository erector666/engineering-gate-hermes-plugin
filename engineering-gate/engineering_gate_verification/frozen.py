"""Daemon-owned frozen acceptance specifications and append-only evidence."""
import hashlib, json, os, sqlite3
from pathlib import Path
from .manifest import RequiredTest, validate_required_tests

def canonical(value): return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def digest_file(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for b in iter(lambda:f.read(131072),b''): h.update(b)
    return h.hexdigest()

class FrozenStore:
    def __init__(self,path):
        self.path=Path(path); self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        if not self.path.exists():
            fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600); os.close(fd)
        os.chmod(self.path,0o600)
        c=self.connect(); c.executescript('CREATE TABLE IF NOT EXISTS frozen(task_id TEXT,revision INTEGER,plan_digest TEXT,payload TEXT,snapshot TEXT,manifest TEXT,PRIMARY KEY(task_id,revision,plan_digest)); CREATE TRIGGER IF NOT EXISTS frozen_no_update BEFORE UPDATE ON frozen WHEN OLD.snapshot IS NOT NULL OR NEW.payload!=OLD.payload OR NEW.task_id!=OLD.task_id OR NEW.revision!=OLD.revision OR NEW.plan_digest!=OLD.plan_digest BEGIN SELECT RAISE(ABORT,"append only"); END; CREATE TRIGGER IF NOT EXISTS frozen_no_delete BEFORE DELETE ON frozen BEGIN SELECT RAISE(ABORT,"append only"); END; CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY AUTOINCREMENT,task_id TEXT,revision INTEGER,plan_digest TEXT,snapshot TEXT,manifest TEXT,accepted INTEGER,payload TEXT,created TEXT DEFAULT CURRENT_TIMESTAMP); CREATE TRIGGER IF NOT EXISTS evidence_no_update BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT,"append only"); END; CREATE TRIGGER IF NOT EXISTS evidence_no_delete BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT,"append only"); END;'); c.commit(); c.close()
    def connect(self):
        c=sqlite3.connect(self.path); c.execute('PRAGMA journal_mode=WAL'); c.execute('PRAGMA synchronous=FULL'); return c
    def freeze(self,state):
        if state.plan is None: raise ValueError('plan required')
        criteria=tuple((x.criterion_id,x.description) for x in state.plan.acceptance_criteria)
        known={x[0] for x in criteria}; cmds=state.plan.verification_commands
        if not criteria or not cmds: raise ValueError('acceptance criteria and required tests required')
        from .bundle import resolve_bundle
        tests=[]; covered=set(); bundle=[]
        for i,c in enumerate(cmds):
            files,bundle_digest,selectors=resolve_bundle(state.plan.workspace_root,c.argv,[o.target for o in state.plan.operations])
            tests.append({'test_id':'test-'+str(i+1),'criterion_ids':list(c.criterion_ids),'argv':list(c.argv),'timeout_seconds':c.timeout_seconds,'output_cap_bytes':c.output_cap_bytes,'test_file_digests':files,'adapter':'python-unittest','required_test_ids':list(selectors)}); bundle.extend(files); covered.update(c.criterion_ids)
        validate_required_tests(tests)
        if len({x['test_id'] for x in tests})!=len(tests) or covered!=known: raise ValueError('required tests malformed or incomplete')
        bundle=sorted(set(tuple(x) for x in bundle)); payload={'task_id':str(state.task_id),'plan_revision':int(state.revision),'plan_digest':str(state.plan_digest),'acceptance_criteria':[list(x) for x in criteria],'required_tests':tests,'bundle_files':[list(x) for x in bundle],'bundle_digest':hashlib.sha256(canonical([list(x) for x in bundle]).encode()).hexdigest()}
        c=self.connect()
        try:
            row=c.execute('SELECT payload FROM frozen WHERE task_id=? AND revision=? AND plan_digest=?',(payload['task_id'],payload['plan_revision'],payload['plan_digest'])).fetchone()
            if row and row[0]!=canonical(payload): raise ValueError('frozen specification changed')
            if not row: c.execute('INSERT INTO frozen(task_id,revision,plan_digest,payload) VALUES(?,?,?,?)',(payload['task_id'],payload['plan_revision'],payload['plan_digest'],canonical(payload))); c.commit()
        finally:c.close()
        return payload
    def get(self,task_id,revision,digest):
        c=self.connect(); row=c.execute('SELECT payload,snapshot,manifest FROM frozen WHERE task_id=? AND revision=? AND plan_digest=?',(task_id,revision,digest)).fetchone(); c.close()
        if not row: raise ValueError('frozen specification missing')
        return json.loads(row[0]), (json.loads(row[1]) if row[1] else None), (json.loads(row[2]) if row[2] else None)
    def bind_snapshot(self,task_id,revision,digest,snapshot,manifest):
        c=self.connect()
        try:
            c.execute('BEGIN IMMEDIATE')
            row=c.execute('SELECT snapshot FROM frozen WHERE task_id=? AND revision=? AND plan_digest=?',(task_id,revision,digest)).fetchone()
            if not row or row[0] is not None: raise ValueError('frozen binding missing or already snapshotted')
            c.execute('UPDATE frozen SET snapshot=?,manifest=? WHERE task_id=? AND revision=? AND plan_digest=? AND snapshot IS NULL',(canonical(snapshot),canonical(manifest),task_id,revision,digest)); c.commit()
        except BaseException:
            c.rollback(); raise
        finally: c.close()
    def record(self,*args):
        c=self.connect(); c.execute('INSERT INTO evidence(task_id,revision,plan_digest,snapshot,manifest,accepted,payload) VALUES(?,?,?,?,?,?,?)',args); c.commit(); c.close()
