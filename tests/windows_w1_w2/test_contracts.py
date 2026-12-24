import pytest
from engineering_gate_windows.contracts import valid_target, validate_issue_payload, validate_apply_payload

def ws(): return {'canonical_path':r'C:\work\repo','device':1,'inode':2}
def issue(): return {'task_id':'t','plan_revision':0,'plan_digest':'a'*64,'workspace_identity':ws(),'target':'src/file.py','content':'hello','approval_consumption_kind':'receipt','approval_consumption_artifact_id':'r','policy_version':'1','ttl_seconds':30}

@pytest.mark.parametrize('target',['../x','a/../b','a\\b','C:/x','a:stream','CON','NUL.txt','/root','a//b','x.'])
def test_rejects_unsafe_targets(target): assert not valid_target(target)

def test_accepts_canonical_target(): assert valid_target('src/module.py')
def test_issue_schema_exact_and_bounded():
    validate_issue_payload(issue())
    p=issue(); p['role']='approver'
    with pytest.raises(ValueError): validate_issue_payload(p)
    p=issue(); p['ttl_seconds']=301
    with pytest.raises(ValueError): validate_issue_payload(p)
def test_apply_schema_exact():
    validate_apply_payload({'permit':'aa','signature':'0'*128,'target':'a.txt','content':'ok'})
    with pytest.raises(ValueError): validate_apply_payload({'permit':'aa','signature':'0'*128,'target':'a.txt','content':'ok','identity':'builder'})
