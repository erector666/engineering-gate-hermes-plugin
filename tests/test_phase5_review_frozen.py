import os
import sys
from pathlib import Path
from types import SimpleNamespace
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'engineering-gate'))
from engineering_gate_verification.frozen import FrozenStore
from engineering_gate_daemon.ipc import validate_request, ProtocolError, ROLE_PERMISSIONS

def test_freeze_is_stable_and_persists_test_digests(tmp_path):
    workspace=tmp_path/'ws'; workspace.mkdir(); (workspace/'test.py').write_text('print(1)')
    command=SimpleNamespace(argv=('python','test.py'),criterion_ids=('c1',),timeout_seconds=10,output_cap_bytes=1000)
    plan=SimpleNamespace(acceptance_criteria=(SimpleNamespace(criterion_id='c1',description='pass'),),verification_commands=(command,),workspace_root=str(workspace))
    task=SimpleNamespace(task_id='t',revision=2,plan_digest='a'*64,plan=plan)
    store=FrozenStore(tmp_path/'verification.sqlite3'); frozen=store.freeze(task)
    assert frozen['required_tests'][0]['test_file_digests'][0][0]=='test.py'
    (workspace/'test.py').write_text('print(0)')
    frozen2,_,_=store.get('t',2,'a'*64)
    assert frozen2==frozen
    assert os.stat(tmp_path/'verification.sqlite3').st_mode&0o777==0o600

def test_verification_ipc_is_bounded_and_builder_only():
    payload={'task_id':'t','plan_revision':2,'plan_digest':'a'*64}
    assert validate_request({'version':1,'request_id':'r','operation':'verification.run','payload':payload})[0]=='verification.run'
    assert 'verification.run' in ROLE_PERMISSIONS['builder'] and 'verification.run' not in ROLE_PERMISSIONS['approver']
    for bad in ({**payload,'argv':['sh']},{**payload,'snapshot_path':'/tmp/x'},{}):
        with pytest.raises(ProtocolError): validate_request({'version':1,'request_id':'r','operation':'verification.run','payload':bad})

def test_snapshot_binding_is_one_shot_and_evidence_is_append_only(tmp_path):
    store=FrozenStore(tmp_path/'verification.sqlite3')
    workspace=tmp_path/'ws'; workspace.mkdir(); (workspace/'check.py').write_text('pass')
    command=SimpleNamespace(argv=('python','check.py'),criterion_ids=('c1',),timeout_seconds=5,output_cap_bytes=1024)
    plan=SimpleNamespace(acceptance_criteria=(SimpleNamespace(criterion_id='c1',description='ok'),),verification_commands=(command,),workspace_root=str(workspace))
    task=SimpleNamespace(task_id='t',revision=1,plan_digest='b'*64,plan=plan)
    store.freeze(task)
    snap={'snapshot_id':'snapshot-one','path':'/private/snapshot-one','tree_digest':'c'*64}
    manifest={'digest':'d'*64,'task_id':'t','plan_revision':1,'plan_digest':'b'*64}
    store.bind_snapshot('t',1,'b'*64,snap,manifest)
    with pytest.raises(ValueError): store.bind_snapshot('t',1,'b'*64,snap,manifest)
    store.record('t',1,'b'*64,'snapshot-one','d'*64,0,'failed')
    with pytest.raises(Exception):
        c=store.connect(); c.execute('DELETE FROM evidence'); c.commit(); c.close()
