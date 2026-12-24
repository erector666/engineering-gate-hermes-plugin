import os
import sys
from pathlib import Path
from types import SimpleNamespace
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'engineering-gate'))
from engineering_gate_verification.frozen import FrozenStore
from engineering_gate_daemon.ipc import validate_request, ProtocolError, ROLE_PERMISSIONS

def test_freeze_is_stable_and_persists_test_digests(tmp_path):
    workspace=tmp_path/'ws'; workspace.mkdir(); (workspace/'tests').mkdir(); (workspace/'tests/__init__.py').write_text(''); (workspace/'tests/helper.py').write_text('VALUE=True\n'); (workspace/'tests/test_sample.py').write_text('import unittest\nfrom tests.helper import VALUE\nclass Sample(unittest.TestCase):\n def test_ok(self): self.assertTrue(VALUE)\n'); (workspace/'tests/fixture.json').write_text('{}')
    command=SimpleNamespace(argv=('/usr/bin/python3','-m','unittest','-v','tests.test_sample.Sample.test_ok'),criterion_ids=('c1',),timeout_seconds=10,output_cap_bytes=1000)
    plan=SimpleNamespace(acceptance_criteria=(SimpleNamespace(criterion_id='c1',description='pass'),),verification_commands=(command,),workspace_root=str(workspace),operations=())
    task=SimpleNamespace(task_id='t',revision=2,plan_digest='a'*64,plan=plan)
    store=FrozenStore(tmp_path/'verification.sqlite3'); frozen=store.freeze(task)
    paths={x[0] for x in frozen['bundle_files']}
    assert {'tests/test_sample.py','tests/__init__.py','tests/helper.py','tests/fixture.json'}<=paths
    assert frozen['bundle_digest']
    (workspace/'tests/fixture.json').write_text('{"changed":true}')
    frozen2,_,_=store.get('t',2,'a'*64)
    assert frozen2==frozen
    assert os.stat(tmp_path/'verification.sqlite3').st_mode&0o777==0o600

def test_verification_ipc_is_bounded_and_builder_only():
    payload={'task_id':'t','plan_revision':2,'plan_digest':'a'*64}
    assert validate_request({'version':1,'request_id':'r','operation':'verification.run','payload':payload})[0]=='verification.run'
    assert 'verification.run' in ROLE_PERMISSIONS['builder'] and 'verification.run' not in ROLE_PERMISSIONS['approver']
    for bad in ({**payload,'argv':['sh']},{**payload,'snapshot_path':'/tmp/x'},{}):
        with pytest.raises(ProtocolError): validate_request({'version':1,'request_id':'r','operation':'verification.run','payload':bad})

def test_freeze_rejects_marker_only_or_implicit_unittest_command(tmp_path):
    workspace=tmp_path/'reject'; workspace.mkdir(); (workspace/'check.py').write_text("print('EG_TEST:test-1:PASS')\n")
    command=SimpleNamespace(argv=('/usr/bin/python3','check.py'),criterion_ids=('c1',),timeout_seconds=5,output_cap_bytes=1024)
    plan=SimpleNamespace(acceptance_criteria=(SimpleNamespace(criterion_id='c1',description='ok'),),verification_commands=(command,),workspace_root=str(workspace),operations=())
    task=SimpleNamespace(task_id='t',revision=1,plan_digest='b'*64,plan=plan)
    with pytest.raises(ValueError): FrozenStore(tmp_path/'reject.sqlite3').freeze(task)

def test_manifest_rejects_changed_bundle_fixture_and_support_import(tmp_path):
    from engineering_gate_verification.manifest import build_manifest
    from engineering_gate_verification.snapshot import create_snapshot
    from engineering_gate_core.models import AcceptanceCriterion, Plan, RequesterIdentity, Task, TaskState, PlanRevision
    from engineering_gate_core.workflow import canonical_plan_digest
    workspace=tmp_path/'bundle'; (workspace/'tests').mkdir(parents=True)
    (workspace/'tests/__init__.py').write_text(''); (workspace/'tests/helper.py').write_text('VALUE=True\n')
    (workspace/'tests/fixture.json').write_text('{}')
    (workspace/'tests/test_sample.py').write_text('import unittest\nfrom tests.helper import VALUE\nclass Sample(unittest.TestCase):\n def test_ok(self): self.assertTrue(VALUE)\n')
    command=__import__('engineering_gate_core.models',fromlist=['VerificationCommand']).VerificationCommand(('/usr/bin/python3','-m','unittest','-v','tests.test_sample.Sample.test_ok'),('c1',),5,2048)
    plan=Plan('objective',(),(AcceptanceCriterion('c1','works','verify'),),('verify',),workspace_root=str(workspace),verification_commands=(command,))
    task=__import__('engineering_gate_core.models',fromlist=['TaskStateRecord']).TaskStateRecord(Task(__import__('engineering_gate_core.models',fromlist=['TaskID']).TaskID('bundle-task'),'objective',RequesterIdentity('u')),TaskState.APPROVED,PlanRevision(1),(TaskState.INTAKE,TaskState.APPROVED),plan=plan,plan_digest=canonical_plan_digest(plan))
    snap=create_snapshot(workspace,tmp_path/'snaps'); manifest=build_manifest(task,snap)
    assert {'tests/fixture.json','tests/helper.py'} <= {p for p,_ in manifest.bundle_files}
    (workspace/'tests/fixture.json').write_text('{"changed":true}')
    with pytest.raises(ValueError): build_manifest(task,snap)
    (workspace/'tests/fixture.json').write_text('{}')
    snap=create_snapshot(workspace,tmp_path/'snaps-helper')
    (workspace/'tests/helper.py').write_text('VALUE=False\n')
    with pytest.raises(ValueError): build_manifest(task,snap)

def test_reconcile_refuses_verifying_task_without_accepted_journal(tmp_path):
    from engineering_gate_daemon.service import Daemon
    from engineering_gate_daemon.paths import DaemonPaths
    from engineering_gate_core.state_store import StateStore, _record_json
    from engineering_gate_core.models import Task, TaskID, RequesterIdentity, TaskState, TaskStateRecord, PlanRevision
    paths=DaemonPaths(tmp_path/'daemon'); paths.data_dir.mkdir()
    store=StateStore(paths.state)
    record=TaskStateRecord(Task(TaskID('orphan'),'objective',RequesterIdentity('u')),TaskState.VERIFYING,PlanRevision(1),(TaskState.INTAKE,TaskState.VERIFYING))
    with store._connect() as connection: connection.execute('INSERT INTO task_state(task_id,payload) VALUES(?,?)',('orphan',_record_json(record)))
    daemon=Daemon(paths); daemon.store=store; daemon.verification=FrozenStore(paths.verification)
    with pytest.raises(RuntimeError,match='no accepted verification journal evidence'):
        daemon._reconcile_verification_artifacts()

def test_reconcile_completes_accepted_journal_crash_window_once(tmp_path):
    import hashlib, json
    from engineering_gate_daemon.service import Daemon
    from engineering_gate_daemon.paths import DaemonPaths
    from engineering_gate_core.state_store import StateStore, _record_json
    from engineering_gate_core.models import (AcceptanceCriterion, Plan, RequesterIdentity, Task, TaskID,
        TaskState, TaskStateRecord, PlanRevision, VerificationCommand)
    from engineering_gate_core.workflow import canonical_plan_digest, capture_workspace_identity
    from engineering_gate_verification.snapshot import create_snapshot
    paths=DaemonPaths(tmp_path/'crash-daemon'); paths.data_dir.mkdir()
    workspace=tmp_path/'crash-workspace'; workspace.mkdir()
    (workspace/'test_accept.py').write_text('import unittest\nclass Check(unittest.TestCase):\n def test_ok(self): self.assertTrue(True)\n')
    command=VerificationCommand(('/usr/bin/python3','-m','unittest','-v','test_accept.Check.test_ok'),('c1',),5,2048)
    plan=Plan('objective',(),(AcceptanceCriterion('c1','works','verify'),),('verify',),workspace_root=str(workspace),workspace_identity=capture_workspace_identity(str(workspace)),verification_commands=(command,))
    record=TaskStateRecord(Task(TaskID('crash-task'),'objective',RequesterIdentity('u')),TaskState.IMPLEMENTING,PlanRevision(1),(TaskState.INTAKE,TaskState.IMPLEMENTING),plan=plan,plan_digest=canonical_plan_digest(plan))
    store=StateStore(paths.state)
    with store._connect() as connection: connection.execute('INSERT INTO task_state(task_id,payload) VALUES(?,?)',('crash-task',_record_json(record)))
    journal=FrozenStore(paths.verification); frozen=journal.freeze(record)
    snapshot=create_snapshot(workspace,tmp_path/'crash-snaps')
    from engineering_gate_verification.manifest import build_manifest
    manifest=build_manifest(record,snapshot)
    journal.bind_snapshot('crash-task',1,record.plan_digest,snapshot,manifest.payload()|{'digest':manifest.digest})
    result={'test_id':'test-1','exit_code':0,'timed_out':False,'output_over_cap':False,'skipped':False,
        'stdout_digest':hashlib.sha256(b'').hexdigest(),'stderr_digest':hashlib.sha256(b'').hexdigest(),
        'summary':'test_ok (test_accept.Check) ... ok\nRan 1 test in 0.001s\nOK\n',
        'started_at':'2026-01-01T00:00:00+00:00','completed_at':'2026-01-01T00:00:01+00:00',
        'adapter_evidence':{'passed':True,'adapter':'python-unittest','observed_test_ids':['test_ok (test_accept.Check)']}}
    journal.record('crash-task',1,record.plan_digest,snapshot['snapshot_id'],manifest.digest,1,json.dumps({'reason':'accepted','criteria':{'c1':True},'observations':[result]}))
    daemon=Daemon(paths); daemon.store=store; daemon.verification=journal
    daemon._reconcile_verification_artifacts()
    first=store.load('crash-task'); assert first.state is TaskState.VERIFYING and len(first.verification)==1
    daemon._reconcile_verification_artifacts()
    second=store.load('crash-task'); assert second.state is TaskState.VERIFYING and len(second.verification)==1

def test_snapshot_binding_is_one_shot_and_evidence_is_append_only(tmp_path):
    store=FrozenStore(tmp_path/'verification.sqlite3')
    workspace=tmp_path/'ws'; workspace.mkdir(); (workspace/'test_check.py').write_text('import unittest\nclass Check(unittest.TestCase):\n def test_ok(self): self.assertTrue(True)\n')
    command=SimpleNamespace(argv=('/usr/bin/python3','-m','unittest','-v','test_check.Check.test_ok'),criterion_ids=('c1',),timeout_seconds=5,output_cap_bytes=1024)
    plan=SimpleNamespace(acceptance_criteria=(SimpleNamespace(criterion_id='c1',description='ok'),),verification_commands=(command,),workspace_root=str(workspace),operations=())
    task=SimpleNamespace(task_id='t',revision=1,plan_digest='b'*64,plan=plan)
    store.freeze(task)
    snap={'snapshot_id':'snapshot-one','path':'/private/snapshot-one','tree_digest':'c'*64}
    manifest={'digest':'d'*64,'task_id':'t','plan_revision':1,'plan_digest':'b'*64}
    store.bind_snapshot('t',1,'b'*64,snap,manifest)
    with pytest.raises(ValueError): store.bind_snapshot('t',1,'b'*64,snap,manifest)
    store.record('t',1,'b'*64,'snapshot-one','d'*64,0,'failed')
    with pytest.raises(Exception):
        c=store.connect(); c.execute('DELETE FROM evidence'); c.commit(); c.close()
