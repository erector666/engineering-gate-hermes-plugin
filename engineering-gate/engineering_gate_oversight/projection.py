"""Read-only sanitized projections over authoritative SQLite stores."""
from __future__ import annotations
import hashlib, json, re, sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from urllib.parse import quote
from .contract import CONTRACT_VERSION, DEFAULT_LIMIT, MAX_LIMIT, MAX_OFFSET, MAX_SOURCE_ROWS, VIEW_FIELDS, validate_filter, validate_view

class ProjectionError(ValueError): pass

class OversightProjection:
    def __init__(self, paths): self.paths = paths

    @staticmethod
    def _connect(path):
        path = Path(path)
        if not path.is_file(): raise ProjectionError("authority store unavailable")
        db = sqlite3.connect("file:" + quote(str(path)) + "?mode=ro", uri=True, timeout=0.2)
        db.execute("PRAGMA query_only=ON")
        return db

    @contextmanager
    def _connection(self,path):
        db=self._connect(path)
        try:
            yield db
        finally:
            db.close()

    @staticmethod
    def _json(raw):
        if isinstance(raw, bytes): raw=raw.decode("utf-8")
        value=json.loads(raw)
        if type(value) is not dict: raise ProjectionError("malformed authority record")
        return value

    @staticmethod
    def _text(x, n=512): return x[:n] if type(x) is str else None

    @staticmethod
    def _safe_digest(x): return x if type(x) is str and re.fullmatch(r"[0-9a-fA-F]{64}",x) else None

    @staticmethod
    def _rows(db, sql, args=()):
        rows=db.execute(sql,args).fetchall()
        if len(rows)>MAX_SOURCE_ROWS: raise ProjectionError("source scan limit exceeded")
        return rows

    def read(self, view, *, task_id=None, limit=DEFAULT_LIMIT, offset=0, filter=None):
        try: validate_view(view); filters=validate_filter(view,filter)
        except ValueError as exc: raise ProjectionError(str(exc)) from exc
        if task_id is not None and (type(task_id) is not str or not task_id or len(task_id)>256): raise ProjectionError("invalid task_id")
        if type(limit) is not int or not 1<=limit<=MAX_LIMIT: raise ProjectionError("invalid limit")
        if type(offset) is not int or not 0<=offset<=MAX_OFFSET: raise ProjectionError("invalid offset")
        as_of=datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00","Z")
        try:
            method=getattr(self,"_"+view)
            items=method(task_id,as_of)
            if len(items)>MAX_SOURCE_ROWS: raise ProjectionError("source scan limit exceeded")
            for k,v in filters.items():
                field={"state":"state","decision":"decision","verdict":"verdict","outcome":"outcome","event":"event_type","actor_id":"actor_id"}.get(k,k)
                if k in ("since","until"):
                    items=[x for x in items if x.get("at") is not None and ((x["at"]>=v) if k=="since" else (x["at"]<=v))]
                elif field in VIEW_FIELDS[view]: items=[x for x in items if str(x.get(field,""))==v]
            items.sort(key=lambda x:tuple(str(x.get(k,"")) for k in ("task_id","at","event_id","request_id","entry_kind")))
            available=True; reason=None
        except Exception as exc:
            items=[]; available=False; reason=(str(exc) if isinstance(exc,ProjectionError) else "authority data unavailable")[:128]
        total=len(items); page=items[offset:offset+limit]
        result={"contract_version":CONTRACT_VERSION,"view":view,"as_of":as_of,"source_consistency":"stores are read independently; not a globally atomic snapshot","availability":{"status":"available" if available else "unavailable","reason":reason},"items":page,"page":{"limit":limit,"offset":offset,"total":total if available else None,"returned":len(page),"has_more":offset+len(page)<total if available else None}}
        if view=="blocked_operations": result["coverage"]="persisted audit and telemetry entries only; rejected requests that were never persisted are not observable"
        return result

    def _lifecycle(self, task_id, as_of):
        try:
            from engineering_gate_core.state_store import _record_from_json
        except ImportError:
            from ..engineering_gate_core.state_store import _record_from_json
        with self._connection(self.paths.state) as db: rows=self._rows(db,"SELECT task_id,payload FROM task_state ORDER BY task_id LIMIT ?",(MAX_SOURCE_ROWS+1,))
        out=[]
        for ident,raw in rows:
            if task_id and ident!=task_id: continue
            rec=_record_from_json(raw)
            hand=rec.handoff
            out.append({"task_id":str(rec.task_id),"objective":self._text(rec.task.objective),"requester_subject":self._text(rec.task.requester.subject,256),"state":rec.state.value,"revision":int(rec.revision),"plan_digest":str(rec.plan_digest) if rec.plan_digest else None,"history":[x.value for x in rec.history],"handoff":None if hand is None else {"summary":self._text(hand.summary),"evidence_ids":[self._text(e.evidence_id,128) for e in hand.evidence]}})
        return out

    def _approvals(self, task_id, as_of):
        with self._connection(self.paths.approvals) as db:
            where=" WHERE task_id=?" if task_id else ""
            args=(task_id,) if task_id else (MAX_SOURCE_ROWS+1,)
            recs=self._rows(db,"SELECT receipt_id,task_id,plan_revision,plan_digest,approval_request_id,approver_uid,approver_gid,policy_version,decision,receipt_digest,issued_at,expires_at,consumed_at FROM approval_receipts"+where+" ORDER BY receipt_id"+("" if task_id else " LIMIT ?"),args)
            waivers=self._rows(db,"SELECT waiver_id,task_id,plan_revision,plan_digest,approval_request_id,policy_version,risk_level,decision,integrity_digest,issued_at,expires_at,consumed_at FROM policy_waivers"+where+" ORDER BY waiver_id"+("" if task_id else " LIMIT ?"),args)
        out=[]
        for r in recs:
            if task_id and r[1]!=task_id: continue
            status="consumed" if r[12] else "expired" if r[11]<=as_of else ("approved" if r[8]=="approve" else "denied")
            out.append(dict(kind="receipt",task_id=r[1],request_id=r[4],revision=r[2],plan_digest=r[3],policy_version=r[7],decision=r[8],issued_at=r[10],expires_at=r[11],consumed_at=r[12],approver_id=f"uid:{r[5]};gid:{r[6]}",artifact_digest=r[9],status=status))
        for r in waivers:
            if task_id and r[1]!=task_id: continue
            status="consumed" if r[11] else "expired" if r[10]<=as_of else "waived"
            out.append(dict(kind="waiver",task_id=r[1],request_id=r[4],revision=r[2],plan_digest=r[3],policy_version=r[5],decision=r[7],issued_at=r[9],expires_at=r[10],consumed_at=r[11],artifact_digest=r[8],status=status,risk_level=r[6]))
        return out

    def _reviewer_decisions(self, task_id, as_of):
        with self._connection(self.paths.reviews) as db: rows=self._rows(db,"SELECT id,cache_key,canonical_payload,signature,payload_digest,record_json,created_at FROM review_evidence ORDER BY id LIMIT ?",(MAX_SOURCE_ROWS+1,))
        out=[]
        for ident,key,canonical,sig,digest,record,created in rows:
            p=self._json(canonical); meta=self._json(record)
            tid=p.get("task_id")
            if task_id and tid!=task_id: continue
            findings=p.get("findings",[])
            if type(findings) is not list: raise ProjectionError("malformed reviewer findings")
            safe=[]
            for f in findings:
                if type(f) is not dict: raise ProjectionError("malformed reviewer finding")
                safe.append({k:self._text(f.get(k),256) for k in ("severity","code","message")})
            item={k:p[k] for k in ("review_id","key_id","reviewer_id","reviewer_provider","milestone","task_id","plan_revision","plan_digest","evidence_digest","snapshot_tree_digest","risk_level","policy_version","verdict") if k in p}
            item.update(findings=safe,reviewed_at=p.get("reviewed_at",created),payload_digest=digest,classification=("verified" if sig and type(meta.get("verified")) is dict else "deterministic" if meta.get("deterministic") else "unverified"),signed_evidence_status=("verified" if sig and type(meta.get("verified")) is dict else "deterministic" if meta.get("deterministic") else "unverified"))
            out.append(item)
        return out

    def _execution_evidence(self, task_id, as_of):
        out=[]
        with self._connection(self.paths.state) as db:
            rows=self._rows(db,"SELECT audit_id,task_id,revision,plan_digest,proposal_digest,authorization_id,permit_hash,operation_kind,target,argument_digest,workspace_identity,started_at,completed_at,outcome,resulting_artifact_digest,path_detached,error_class FROM execution_audit ORDER BY audit_id LIMIT ?",(MAX_SOURCE_ROWS+1,))
        for r in rows:
            if task_id and r[1]!=task_id: continue
            target=r[8]
            if type(target) is str and (target.startswith("/") or ".." in PurePosixPath(target).parts): target=None
            out.append(dict(entry_kind="execution_audit",task_id=r[1],plan_revision=r[2],plan_digest=r[3],target=target,permit_id=None,permit_hash=r[6],outcome=r[13],audit_outcome=r[13],artifact_digest=r[14],error_class=r[16],started_at=r[11],completed_at=r[12],event_id=r[0],authorization_id=r[5]))
        with self._connection(self.paths.permits) as db: rows=self._rows(db,"SELECT permit_id,task_id,workspace,operation,digest,status,expires_at,created_at,outcome,plan_revision,plan_digest,budget FROM permits ORDER BY permit_id LIMIT ?",(MAX_SOURCE_ROWS+1,))
        for r in rows:
            if task_id and r[1]!=task_id: continue
            out.append(dict(entry_kind="permit",task_id=r[1],plan_revision=r[9],plan_digest=r[10],target=self._text(r[3],128),permit_id=r[0],permit_hash=r[4],permit_status=r[5],outcome=r[8],created_at=r[7],expires_at=r[6]))
        return out

    def _verification_results(self, task_id, as_of):
        with self._connection(self.paths.verification) as db:
            frozen=self._rows(db,"SELECT task_id,revision,plan_digest,payload,snapshot,manifest FROM frozen ORDER BY task_id,revision LIMIT ?",(MAX_SOURCE_ROWS+1,))
            rows=self._rows(db,"SELECT id,task_id,revision,plan_digest,snapshot,manifest,accepted,payload,created FROM evidence ORDER BY id LIMIT ?",(MAX_SOURCE_ROWS+1,))
        commands={}
        for r in frozen:
            p=self._json(r[3]); required=p.get("required_tests",[])
            if type(required) is not list: raise ProjectionError("malformed frozen tests")
            commands[(r[0],r[1],r[2])]=required
        out=[]
        for ident,tid,rev,digest,snapshot,manifest,accepted,raw,created in rows:
            p=self._json(raw)
            if task_id and tid!=task_id: continue
            snap_id=snapshot if type(snapshot) is str else snapshot.decode("utf-8",errors="replace") if isinstance(snapshot,bytes) else None
            snap_digest=self._safe_digest(snap_id)
            obs=p.get("observations",[]); crit=p.get("criteria",[])
            if type(obs) is not list or type(crit) not in (list,dict): raise ProjectionError("malformed verification evidence")
            if not obs: obs=[{}]
            for o in obs:
                if type(o) is not dict: raise ProjectionError("malformed verification observation")
                test=o.get("test_id"); command=next((c for c in commands.get((tid,rev,digest),[]) if type(c) is dict and c.get("test_id")==test),{})
                ids=command.get("criterion_ids",[]) if type(command) is dict else []
                argv=command.get("argv",[]) if type(command) is dict else []
                safe_argv=[a for a in argv[:32] if type(a) is str and re.fullmatch(r"[A-Za-z0-9_./:=+-]{1,256}",a) and not re.search(r"(?i)(token|password|secret|credential|api[_-]?key)=",a)] if type(argv) is list else []
                cap=o.get("output_over_cap",o.get("output_cap"))
                ids=ids if type(ids) is list else []
                out.append(dict(task_id=tid,plan_revision=rev,plan_digest=digest,manifest_digest=manifest,snapshot_id=self._text(snap_id,256),snapshot_digest=snap_digest,evidence_digest=hashlib.sha256(raw.encode() if isinstance(raw,str) else raw).hexdigest(),accepted=bool(accepted),reason=self._text(p.get("reason")),test_id=self._text(test,128),criterion_ids=[self._text(x,128) for x in ids[:32]],criterion_id=self._text(ids[0],128) if ids else None,argv=safe_argv,exit_code=o.get("exit_code") if type(o.get("exit_code")) is int else None,timed_out=bool(o.get("timed_out")),skipped=bool(o.get("skipped")),output_cap=bool(cap) if type(cap) in (bool,int) else None,output_summary=self._text(o.get("output_summary")),stdout_digest=self._safe_digest(o.get("stdout_digest")),stderr_digest=self._safe_digest(o.get("stderr_digest")),adapter_passed=bool(o.get("passed")) if type(o.get("passed")) is bool else None))
        return out

    def _budgets(self, task_id, as_of):
        with self._connection(self.paths.operations) as db:
            sql="SELECT task_id,revision,digest,risk,budget,status,reason,corrections,no_progress,review_failures,model_calls,tokens,cost FROM tasks"+(" WHERE task_id=?" if task_id else " ORDER BY task_id LIMIT ?")
            rows=self._rows(db,sql,(task_id,) if task_id else (MAX_SOURCE_ROWS+1,))
            out=[]
            for r in rows:
                tid=r[0]; rs=db.execute("SELECT status,COUNT(*),SUM(reserved_calls),SUM(reserved_tokens),SUM(reserved_cost) FROM reservations WHERE task_id=? GROUP BY status",(tid,)).fetchall()
                counts={x:0 for x in ("reserved","reconciled","released")}; sums={x:{"count":0,"calls":0,"tokens":0,"cost":0} for x in counts}
                for st,n,c,t,cost in rs:
                    if st in sums: sums[st]={"count":n,"calls":c or 0,"tokens":t or 0,"cost":cost or 0}
                token=db.execute("SELECT token_measurement,COUNT(*) FROM usage WHERE task_id=? GROUP BY token_measurement",(tid,)).fetchall(); cost=db.execute("SELECT cost_measurement,COUNT(*) FROM usage WHERE task_id=? GROUP BY cost_measurement",(tid,)).fetchall()
                over=db.execute("SELECT COUNT(*) FROM telemetry WHERE task_id=? AND event='billing_overrun'",(tid,)).fetchone()[0]
                out.append(dict(task_id=tid,plan_revision=r[1],plan_digest=r[2],risk=r[3],budget=self._json(r[4]),usage={"corrections":r[7],"no_progress":r[8],"review_failures":r[9],"model_calls":r[10],"tokens":r[11],"cost":r[12]},reservations=sums,measurement_counts={"token":dict(token),"cost":dict(cost)},overruns=over,status=r[5],suspended_reason=self._text(r[6]),as_of=as_of))
        return out

    def _audit_events(self, task_id=None):
        events=[]
        try:
            with self._connection(self.paths.approvals) as db:
                for r in self._rows(db,"SELECT event_id,receipt_id,task_id,event,actor_uid,occurred_at,reason FROM approval_audit ORDER BY occurred_at,event_id LIMIT ?",(MAX_SOURCE_ROWS+1,)):
                    events.append(dict(event_id=r[0],event_type=r[3],reason_code=self._text(r[6],128),actor_id=str(r[4]) if r[4] is not None else None,task_id=r[2],at=r[5],opaque_id=r[1],outcome=r[3]))
        except Exception: raise
        with self._connection(self.paths.state) as db:
            for r in self._rows(db,"SELECT event_id,authorization_id,key_id,event,reason,occurred_at FROM authorization_audit ORDER BY occurred_at,event_id LIMIT ?",(MAX_SOURCE_ROWS+1,)):
                lease=db.execute("SELECT task_id FROM mutation_leases WHERE authorization_id=? LIMIT 1",(r[1],)).fetchone()
                events.append(dict(event_id=r[0],event_type=r[3],reason_code=self._text(r[4],128),actor_id=r[2],task_id=lease[0] if lease else None,at=r[5],opaque_id=r[1],outcome=r[3]))
        with self._connection(self.paths.permits) as db:
            for r in self._rows(db,"SELECT id,permit_id,status,at,detail FROM permit_audit ORDER BY at,id LIMIT ?",(MAX_SOURCE_ROWS+1,)):
                task=db.execute("SELECT task_id FROM permits WHERE permit_id=? LIMIT 1",(r[1],)).fetchone()
                events.append(dict(event_id=str(r[0]),event_type=r[2],reason_code=self._text(r[4],128),actor_id=None,task_id=task[0] if task else None,at=r[3],opaque_id=r[1],outcome=r[2]))
        with self._connection(self.paths.operations) as db:
            for r in self._rows(db,"SELECT id,task_id,event,payload,created FROM telemetry ORDER BY created,id LIMIT ?",(MAX_SOURCE_ROWS+1,)):
                p=self._json(r[3]); events.append(dict(event_id=str(r[0]),event_type=r[2],reason_code=self._text(p.get("reason"),128),actor_id=str(p.get("actor_uid",p.get("owner_uid"))) if p.get("actor_uid",p.get("owner_uid")) is not None else None,task_id=r[1],at=str(r[4]),opaque_id=self._text(p.get("operation"),128),outcome=r[2]))
        with self._connection(self.paths.state) as db:
            for r in self._rows(db,"SELECT audit_id,task_id,revision,plan_digest,authorization_id,permit_hash,operation_kind,target,started_at,completed_at,outcome,resulting_artifact_digest,error_class FROM execution_audit ORDER BY started_at,audit_id LIMIT ?",(MAX_SOURCE_ROWS+1,)):
                events.append(dict(event_id=r[0],event_type="execution_"+str(r[10]),reason_code=self._text(r[12],128),actor_id=None,task_id=r[1],at=r[9] or r[8],opaque_id=r[4] or r[5],outcome=r[10],digest=r[11]))
        return [x for x in events if task_id is None or x.get("task_id")==task_id]

    def _blocked_operations(self, task_id, as_of):
        items=self._audit_events(task_id)
        items=[x for x in items if x.get("event_type") in ("EXPIRED_ATTEMPT","DENIED","REJECTED","EXPIRED","REVOKED","KEY_REVOKED","CONSUMED_UNCERTAIN","owner_mismatch","suspend","billing_overrun","execution_outcome_unknown") or "uncertain" in str(x.get("reason_code") or "").lower()]
        for x in items: x["coverage"]="derived from persisted audits; cannot include denied requests the authority never persisted"
        return items

    def _audit_search(self, task_id, as_of): return self._audit_events(task_id)
