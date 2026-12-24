import hashlib, os, sys
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'engineering-gate'))
from engineering_gate_verification.snapshot import create_snapshot,verify_snapshot,SnapshotError
from engineering_gate_verification.manifest import RequiredTest,build_manifest
from engineering_gate_verification.supervisor import validate_observations
from engineering_gate_core.models import *
from engineering_gate_core.workflow import canonical_plan_digest

def state_for(root):
    c=AcceptanceCriterion('c1','works','run check')
    cmd=VerificationCommand(('/usr/bin/python3','-m','unittest','-v','test_check.Check.test_ok'),('c1',),3,4096)
    p=Plan('objective',(),(c,),('check',),workspace_root=str(root),verification_commands=(cmd,))
    t=Task(TaskID('task1'),'objective',RequesterIdentity('u'))
    return TaskStateRecord(t,TaskState.APPROVED,PlanRevision(1),(TaskState.INTAKE,TaskState.APPROVED),plan=p,plan_digest=canonical_plan_digest(p))

def test_snapshot_rejects_symlink_hardlink_special_and_detects_modification(tmp_path):
    src=tmp_path/'src'; src.mkdir(); (src/'x').write_text('ok'); snap=create_snapshot(src,tmp_path/'snaps')
    assert verify_snapshot(snap)==snap['tree_digest']
    # Root is the creating service and can chmod; the non-owner worker cannot.
    assert (Path(snap['path'])/'x').stat().st_mode & 0o222 == 0
    os.chmod(Path(snap['path'])/'x',0o644); (Path(snap['path'])/'x').write_text('bad')
    with pytest.raises(SnapshotError): verify_snapshot(snap)
    (src/'link').symlink_to(src/'x')
    with pytest.raises(SnapshotError): create_snapshot(src,tmp_path/'bad')
    import stat
    os.mkfifo(src/'pipe')
    with pytest.raises(SnapshotError): create_snapshot(src,tmp_path/'bad')
    (src/'pipe').unlink()
    (src/'link').unlink(); os.link(src/'x',src/'hard')
    with pytest.raises(SnapshotError): create_snapshot(src,tmp_path/'bad')

def test_manifest_coverage_and_tamper_rejected(tmp_path):
    src=tmp_path/'src'; src.mkdir(); (src/'test_check.py').write_text('import unittest\nclass Check(unittest.TestCase):\n def test_ok(self): self.assertTrue(True)\n')
    snap=create_snapshot(src,tmp_path/'snaps'); state=state_for(src); m=build_manifest(state,snap)
    assert m.required_tests[0].test_file_digests
    bad=RequiredTest('t',('unknown',),('check.py',),2,100)
    with pytest.raises(ValueError): build_manifest(state,snap,(bad,))
    obs={'task_id':'task1','manifest_digest':m.digest,'snapshot_tree_digest':m.snapshot_tree_digest,'results':[{'test_id':'test-1','exit_code':0,'timed_out':False,'stdout_digest':hashlib.sha256(b'').hexdigest(),'stderr_digest':hashlib.sha256(b'').hexdigest(),'summary':'','skipped':False,'output_over_cap':False,'adapter_evidence':{'adapter':'python-unittest','observed_test_ids':['test-1'],'failures':0,'skips':0,'errors':0,'passed':True}}]}
    assert not validate_observations(m,snap['path'],obs).accepted
    obs['results'][0]['exit_code']=1
    assert not validate_observations(m,snap['path'],obs).accepted
    obs['results'][0]['exit_code']=0; obs['results'][0]['skipped']=True
    assert not validate_observations(m,snap['path'],obs).accepted
    obs['results'].append(obs['results'][0])
    assert not validate_observations(m,snap['path'],obs).accepted


def test_supervisor_rejects_fabricated_pass_missing_unknown_and_modified_snapshot(tmp_path):
    src=tmp_path/'src'; src.mkdir(); (src/'test_check.py').write_text('import unittest\nclass Check(unittest.TestCase):\n def test_ok(self): self.assertTrue(True)\n')
    snap=create_snapshot(src,tmp_path/'snaps'); state=state_for(src); m=build_manifest(state,snap)
    base={'task_id':'task1','manifest_digest':m.digest,'snapshot_tree_digest':m.snapshot_tree_digest}
    good={'test_id':'test-1','exit_code':0,'timed_out':False,'stdout_digest':'0'*64,'stderr_digest':'0'*64,'summary':'','skipped':False,'output_over_cap':False,'adapter_evidence':{'adapter':'python-unittest','observed_test_ids':['test-1'],'failures':0,'skips':0,'errors':0,'passed':True}}
    # A reported passed flag cannot override contradictory observations.
    assert not validate_observations(m,snap['path'],{**base,'results':[dict(good,exit_code=1,passed=True)]}).accepted
    # Missing required test / duplicate / unknown test.
    assert not validate_observations(m,snap['path'],{**base,'results':[]}).accepted
    assert not validate_observations(m,snap['path'],{**base,'results':[good,good]}).accepted
    assert not validate_observations(m,snap['path'],{**base,'results':[good,dict(good,test_id='unknown')]}).accepted
    # A replaced/modified snapshot file is rejected even with a claimed PASS.
    os.chmod(Path(snap['path'])/'test_check.py',0o644); (Path(snap['path'])/'test_check.py').write_text('print(2)')
    assert not validate_observations(m,snap['path'],{**base,'results':[good]}).accepted
