"""Daemon-owned append-only semantic review evidence and non-authoritative cache."""
import hashlib, json, os, sqlite3
from dataclasses import fields, is_dataclass
from enum import Enum
from pathlib import Path
try:
    from engineering_gate_core.review_evidence import SignedMilestoneReview
except ImportError:
    from ..engineering_gate_core.review_evidence import SignedMilestoneReview
from .paths import ensure_private_file

class ReviewStore:
    def __init__(self, path):
        self.path=Path(path); self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        try: ensure_private_file(self.path, mode=0o600)
        except PermissionError as exc: raise PermissionError('review store must be daemon-owned mode 0600') from exc
        with self._db() as db:
            db.executescript('''CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            INSERT OR IGNORE INTO metadata VALUES('schema_version','1');
            CREATE TABLE IF NOT EXISTS semantic_cache(cache_key TEXT PRIMARY KEY,canonical_payload BLOB NOT NULL,signature BLOB NOT NULL,payload_digest TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS review_evidence(id INTEGER PRIMARY KEY AUTOINCREMENT,cache_key TEXT NOT NULL,canonical_payload BLOB NOT NULL,signature BLOB NOT NULL,payload_digest TEXT NOT NULL,record_json TEXT NOT NULL,created_at TEXT NOT NULL);
            CREATE TRIGGER IF NOT EXISTS review_evidence_no_update BEFORE UPDATE ON review_evidence BEGIN SELECT RAISE(ABORT,'append only'); END;
            CREATE TRIGGER IF NOT EXISTS review_evidence_no_delete BEFORE DELETE ON review_evidence BEGIN SELECT RAISE(ABORT,'append only'); END;''')
    def _db(self):
        db=sqlite3.connect(self.path,timeout=10); db.execute('PRAGMA journal_mode=WAL'); db.execute('PRAGMA synchronous=FULL'); db.execute('PRAGMA busy_timeout=10000'); return db
    @staticmethod
    def _key(key):
        if type(key) is not str or len(key)!=64 or any(c not in '0123456789abcdef' for c in key): raise ValueError('invalid review cache key')
        return key
    def get(self,key):
        key=self._key(key)
        with self._db() as db: row=db.execute('SELECT canonical_payload,signature,payload_digest FROM semantic_cache WHERE cache_key=?',(key,)).fetchone()
        if not row or hashlib.sha256(bytes(row[0])).hexdigest()!=row[2]: return None
        return SignedMilestoneReview(bytes(row[0]),bytes(row[1]))
    def put(self,key,value):
        key=self._key(key)
        if type(value) is not SignedMilestoneReview: raise ValueError('only signed evidence may be cached')
        payload=bytes(value.canonical_payload); sig=bytes(value.signature); digest=hashlib.sha256(payload).hexdigest()
        with self._db() as db:
            db.execute('INSERT OR REPLACE INTO semantic_cache VALUES(?,?,?,?)',(key,payload,sig,digest))
    def record(self,key,signed,verified,*,deterministic=False):
        key=self._key(key)
        if signed is not None and type(signed) is not SignedMilestoneReview: raise ValueError('signed evidence required')
        payload=bytes(signed.canonical_payload) if signed is not None else repr(verified).encode()
        signature=bytes(signed.signature) if signed is not None else b''
        digest=hashlib.sha256(payload).hexdigest()
        def clean(value):
            if isinstance(value,Enum): return value.value
            if is_dataclass(value) and not isinstance(value,type): return {f.name:clean(getattr(value,f.name)) for f in fields(value)}
            if isinstance(value,(tuple,list)): return [clean(x) for x in value]
            if isinstance(value,dict): return {str(k):clean(v) for k,v in value.items()}
            if value is None or type(value) in (str,int,bool,float): return value
            return str(value)
        record=json.dumps({'deterministic':bool(deterministic),'verified':clean(verified)},sort_keys=True,separators=(',',':'))
        from datetime import datetime,timezone
        with self._db() as db:
            db.execute('INSERT INTO review_evidence(cache_key,canonical_payload,signature,payload_digest,record_json,created_at) VALUES(?,?,?,?,?,?)',(key,payload,signature,digest,record,datetime.now(timezone.utc).isoformat()))
    def has_binding(self,task_id,revision,plan_digest,milestone,*,key_lookup=None,policy_version=None,now=None,return_snapshot=False):
        with self._db() as db: rows=db.execute('SELECT canonical_payload FROM review_evidence').fetchall()
        import json
        for (raw,) in rows:
            try:
                p=json.loads(bytes(raw))
                # Deterministic rows and rows without an independently verified
                # semantic result are evidence history only, never authorization.
                with self._db() as db:
                    row=db.execute('SELECT signature,record_json,payload_digest FROM review_evidence WHERE canonical_payload=? ORDER BY id DESC LIMIT 1',(bytes(raw),)).fetchone()
                if row is None or hashlib.sha256(bytes(raw)).hexdigest()!=row[2]: continue
                meta=json.loads(row[1])
                if meta.get('deterministic') is not False or not isinstance(meta.get('verified'),dict): continue
                if (p.get('task_id'),p.get('plan_revision'),p.get('plan_digest'),p.get('milestone'))!=(task_id,revision,plan_digest,milestone): continue
                if policy_version is not None and p.get('policy_version')!=policy_version: continue
                if key_lookup is None: continue
                try:
                    from engineering_gate_core.review_evidence import SignedMilestoneReview,verify_signed_milestone_review
                except ImportError:
                    from ..engineering_gate_core.review_evidence import SignedMilestoneReview,verify_signed_milestone_review
                key=key_lookup(p.get('key_id'))
                verified=verify_signed_milestone_review(SignedMilestoneReview(bytes(raw),bytes(row[0])),key,now=now)
                if (verified.task_id==task_id and verified.plan_revision==revision and verified.plan_digest==plan_digest
                        and verified.milestone==milestone and verified.verdict=='approve'
                        and verified.policy_version==policy_version and meta['verified'].get('verdict')=='approve'
                        and meta['verified'].get('payload_digest')==verified.payload_digest):
                    return verified.snapshot_tree_digest if return_snapshot else True
            except Exception: continue
        return False
    def _signature_for(self,payload):
        digest=hashlib.sha256(bytes(payload)).hexdigest()
        with self._db() as db:
            row=db.execute('SELECT signature FROM review_evidence WHERE payload_digest=? AND canonical_payload=? ORDER BY id DESC LIMIT 1',(digest,bytes(payload))).fetchone()
        return b'' if row is None else bytes(row[0])
    def evidence_rows(self):
        with self._db() as db: return db.execute('SELECT cache_key,payload_digest,record_json,created_at FROM review_evidence ORDER BY id').fetchall()
