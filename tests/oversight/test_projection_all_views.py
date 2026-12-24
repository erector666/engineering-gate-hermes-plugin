import json
import sqlite3
from types import SimpleNamespace

from engineering_gate_oversight.projection import OversightProjection


def db(path, schema, inserts=()):
    c = sqlite3.connect(path)
    c.executescript(schema)
    for sql, args in inserts:
        c.execute(sql, args)
    c.commit(); c.close()
    return path.read_bytes()


def test_verification_snapshot_id_cap_and_sanitization(tmp_path):
    p=tmp_path/'verification.db'
    snapshot='snapshot-id-123'
    frozen={'required_tests':[{'test_id':'t-1','criterion_ids':['c-1'],'argv':['pytest','tests/a.py','--password=hunter2',';rm','safe_arg']}]}
    evidence={'reason':'checks','criteria':['c-1'],'observations':[{'test_id':'t-1','exit_code':0,'timed_out':False,'skipped':False,'output_over_cap':True,'output_summary':'passed','stdout_digest':'a'*64,'stderr_digest':'b'*64,'stdout':'PLANTED_SECRET'}]}
    before=db(p,'''CREATE TABLE frozen(task_id,revision,plan_digest,payload,snapshot,manifest); CREATE TABLE evidence(id,task_id,revision,plan_digest,snapshot,manifest,accepted,payload,created);''',[
        ('INSERT INTO frozen VALUES(?,?,?,?,?,?)',('task',1,'c'*64,json.dumps(frozen),snapshot,'manifest')),
        ('INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?,?)',(1,'task',1,'c'*64,snapshot,'manifest',1,json.dumps(evidence),'2026-01-01T00:00:00Z'))])
    result=OversightProjection(SimpleNamespace(verification=p)).read('verification_results')
    x=result['items'][0]
    assert x['snapshot_id']==snapshot and x['snapshot_digest'] is None
    assert x['output_cap'] is True and x['accepted'] is True
    assert x['criterion_ids']==['c-1'] and x['stdout_digest']=='a'*64
    assert x['argv']==['pytest','tests/a.py','safe_arg']
    assert 'PLANTED_SECRET' not in repr(result) and 'hunter2' not in repr(result)
    assert p.read_bytes()==before


def test_blocked_filters_success_but_audit_search_keeps_safe_union(tmp_path):
    approvals=tmp_path/'approvals.db'; state=tmp_path/'state.db'; permits=tmp_path/'permits.db'; ops=tmp_path/'ops.db'
    b1=db(approvals,'''CREATE TABLE approval_audit(event_id,receipt_id,task_id,event,actor_uid,occurred_at,reason);''',[
        ('INSERT INTO approval_audit VALUES(?,?,?,?,?,?,?)',('a1','r1','task','EXPIRED_ATTEMPT',4,'2026-01-01T00:00:00Z','stale')),
        ('INSERT INTO approval_audit VALUES(?,?,?,?,?,?,?)',('a2','r2','task','APPROVED',4,'2026-01-01T00:01:00Z','ok'))])
    b2=db(state,'''CREATE TABLE authorization_audit(event_id,authorization_id,key_id,event,reason,occurred_at); CREATE TABLE execution_audit(audit_id,task_id,revision,plan_digest,authorization_id,permit_hash,operation_kind,target,started_at,completed_at,outcome,resulting_artifact_digest,error_class); CREATE TABLE mutation_leases(authorization_id,task_id);''',[
        ('INSERT INTO authorization_audit VALUES(?,?,?,?,?,?)',('z1','auth','key','REJECTED','no','2026-01-01T00:02:00Z')),
        ('INSERT INTO authorization_audit VALUES(?,?,?,?,?,?)',('z2','auth2','key','KEY_REVOKED','revoked','2026-01-01T00:03:00Z')),
        ('INSERT INTO mutation_leases VALUES(?,?)',('auth','task')),
        ('INSERT INTO mutation_leases VALUES(?,?)',('auth2','task')),
        ('INSERT INTO execution_audit VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',('e1','task',1,'d','auth','p','write','safe','a','b','success','x',None)),
        ('INSERT INTO execution_audit VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',('e2','task',1,'d','auth','p','write','safe','a','b','outcome_unknown','x','unknown'))])
    b3=db(permits,'''CREATE TABLE permit_audit(id,permit_id,status,at,detail); CREATE TABLE permits(permit_id,task_id);''',[
        ('INSERT INTO permits VALUES(?,?)',('p1','task')),
        ('INSERT INTO permit_audit VALUES(?,?,?,?,?)',(1,'p1','CONSUMED_UNCERTAIN','2026-01-01T00:04:00Z','uncertain'))])
    b4=db(ops,'''CREATE TABLE telemetry(id,task_id,event,payload,created);''',[
        ('INSERT INTO telemetry VALUES(?,?,?,?,?)',(1,'task','owner_mismatch','{"actor_uid":9}',1.0)),
        ('INSERT INTO telemetry VALUES(?,?,?,?,?)',(2,'task','billing_overrun','{"reason":"over"}',2.0))])
    paths=SimpleNamespace(approvals=approvals,state=state,permits=permits,operations=ops)
    proj=OversightProjection(paths)
    blocked=proj.read('blocked_operations',task_id='task')['items']
    assert {'EXPIRED_ATTEMPT','REJECTED','KEY_REVOKED','CONSUMED_UNCERTAIN','owner_mismatch','billing_overrun','execution_outcome_unknown'} <= {x['event_type'] for x in blocked}
    assert not any(x['event_type']=='execution_success' or x['event_type']=='APPROVED' for x in blocked)
    audit=proj.read('audit_search',task_id='task')['items']
    assert any(x['event_type']=='APPROVED' for x in audit) and any(x['event_type']=='execution_success' for x in audit)
    assert all(p.read_bytes()==before for p,before in ((approvals,b1),(state,b2),(permits,b3),(ops,b4)))


def test_malformed_json_and_missing_table_are_unavailable(tmp_path):
    p=tmp_path/'ops.db'
    db(p,'CREATE TABLE tasks(task_id,revision,digest,risk,budget,status,reason,corrections,no_progress,review_failures,model_calls,tokens,cost);',[
       ('INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',('t',1,'d','low','{bad','active','',0,0,0,0,0,0))])
    assert OversightProjection(SimpleNamespace(operations=p)).read('budgets')['availability']['status']=='unavailable'
    assert OversightProjection(SimpleNamespace(approvals=p)).read('approvals')['availability']['status']=='unavailable'


def test_approvals_review_execution_and_budget_views(tmp_path):
    from datetime import datetime, timezone
    from engineering_gate_daemon.approval_store import ApprovalStore
    from engineering_gate_daemon.permit_ledger import PermitLedger
    from engineering_gate_daemon.review_store import ReviewStore
    from engineering_gate_daemon.operations_store import OperationsStore
    from engineering_gate_core.governance_policy import RiskLevel
    from engineering_gate_core.operations_policy import TaskBudget

    approvals=tmp_path/'approvals.db'; state=tmp_path/'state.db'; reviews=tmp_path/'reviews.db'; permits=tmp_path/'permits.db'; ops=tmp_path/'ops.db'
    ApprovalStore(SimpleNamespace(approvals=approvals,data_dir=tmp_path))
    a=sqlite3.connect(approvals)
    a.execute('INSERT INTO approval_receipts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',('r1','task',1,'a'*64,'req',7,8,'pol','approve','b'*64,'2026-01-01T00:00:00Z','2099-01-01T00:00:00Z',None))
    a.execute('INSERT INTO policy_waivers VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',('w1','task',1,'a'*64,'req2','pol','medium','waived','c'*64,'2026-01-01T00:00:00Z','2099-01-01T00:00:00Z',None)); a.commit(); a.close()
    ReviewStore(reviews)
    rv={'review_id':'review-1','task_id':'task','plan_revision':1,'plan_digest':'a'*64,'evidence_digest':'b'*64,'snapshot_tree_digest':'c'*64,'milestone':'plan','reviewer_id':'reviewer','reviewer_provider':'provider','key_id':'key','verdict':'approve','findings':[{'severity':'low','code':'ok','message':'safe','secret':'PLANTED_SECRET'}],'risk_level':'low','policy_version':'pol','reviewed_at':'2026-01-01T00:00:00Z'}
    c=sqlite3.connect(reviews); canon=json.dumps(rv,sort_keys=True,separators=(',',':')); c.execute('INSERT INTO review_evidence(cache_key,canonical_payload,signature,payload_digest,record_json,created_at) VALUES(?,?,?,?,?,?)',('d'*64,canon.encode(),b'SIGNATURE', 'e'*64,json.dumps({'deterministic':True}), '2026-01-01T00:00:00Z')); c.commit(); c.close()
    PermitLedger(permits)
    pl=PermitLedger(permits); pid=pl.reserve(task_id='task',workspace='/secret/workspace',operation='write',digest='f'*64,expires_at='2099-01-01T00:00:00Z',now='2026-01-01T00:00:00Z'); pl.finish(pid,'CONSUMED',at='2026-01-01T00:01:00Z',detail='done')
    with sqlite3.connect(state) as c:
        c.execute('CREATE TABLE execution_audit(audit_id,task_id,revision,plan_digest,proposal_digest,authorization_id,permit_hash,operation_kind,target,argument_digest,workspace_identity,started_at,completed_at,outcome,resulting_artifact_digest,path_detached,error_class)')
        c.execute('INSERT INTO execution_audit VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',('e1','task',1,'a'*64,'b'*64,'auth','c'*64,'write','src/file','d'*64,'WORKSPACE_SECRET','a','b','success','e'*64,1,None))
    OperationsStore(ops)
    with sqlite3.connect(ops) as c:
        c.execute("INSERT INTO tasks(task_id,revision,digest,risk,budget,started,status,reason,corrections,no_progress,review_failures,model_calls,tokens,cost) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",('task',1,'a'*64,'low',json.dumps({'max_model_calls':3}),1,'active','',1,2,3,4,5,6.0))
        c.execute("INSERT INTO reservations(request_id,task_id,revision,digest,reserved_calls,reserved_tokens,reserved_cost,status,created) VALUES(?,?,?,?,?,?,?,?,?)",('q','task',1,'a'*64,1,10,0.2,'reserved',1))
        c.execute("INSERT INTO usage(task_id,request_id,tokens,cost,token_measurement,cost_measurement,created) VALUES(?,?,?,?,?,?,?)",('task','q',5,.1,'measured','estimated',1))
        c.execute("INSERT INTO telemetry(task_id,event,payload,created) VALUES(?,?,?,?)",('task','billing_overrun','{}',1))
    paths=SimpleNamespace(approvals=approvals,state=state,reviews=reviews,permits=permits,operations=ops)
    proj=OversightProjection(paths)
    ar=proj.read('approvals',task_id='task'); assert {x['kind'] for x in ar['items']}=={'receipt','waiver'} and 'receipt_id' not in repr(ar)
    rr=proj.read('reviewer_decisions',task_id='task'); assert rr['items'][0]['classification']=='deterministic' and rr['items'][0]['findings'][0]['code']=='ok'
    assert 'PLANTED_SECRET' not in repr(rr) and 'SIGNATURE' not in repr(rr)
    er=proj.read('execution_evidence',task_id='task'); assert any(x.get('entry_kind')=='execution_audit' for x in er['items']) and all('WORKSPACE_SECRET' not in repr(x) for x in er['items'])
    br=proj.read('budgets',task_id='task'); assert br['items'][0]['reservations']['reserved']['count']==1 and br['items'][0]['overruns']==1
