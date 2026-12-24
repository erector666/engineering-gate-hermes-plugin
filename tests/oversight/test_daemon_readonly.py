from types import SimpleNamespace
import pytest

from engineering_gate_daemon.config import DaemonConfig, DEFAULT_POLICY, _parse_roles
from engineering_gate_daemon.ipc import ProtocolError, ROLE_PERMISSIONS, validate_request
from engineering_gate_daemon.service import Daemon


def test_role_config_and_permissions():
    roles=_parse_roles({'approver':[1],'builder':[2]})
    assert roles['oversight']==frozenset()
    roles=_parse_roles({'approver':[1],'builder':[2],'oversight':[3]})
    cfg=DaemonConfig(1,roles['approver'],roles['builder'],DEFAULT_POLICY,oversight_uids=roles['oversight'])
    assert cfg.role_for_uid(3)=='oversight' and cfg.role_for_uid(9) is None
    assert ROLE_PERMISSIONS['oversight']==frozenset({'health','oversight.read'})
    with pytest.raises(ValueError): _parse_roles({'approver':[1],'builder':[2],'oversight':[1]})
    assert 'approval.decide' in ROLE_PERMISSIONS['approver'] and 'execution.apply' in ROLE_PERMISSIONS['builder']


def test_oversight_payload_validation():
    def req(payload): return validate_request({'version':1,'request_id':'r','operation':'oversight.read','payload':payload})
    assert req({'view':'lifecycle','limit':100,'offset':100000})[0]=='oversight.read'
    for p in ({}, {'view':'wat'}, {'view':'lifecycle','offset':100001}, {'view':'lifecycle','limit':101}, {'view':'lifecycle','filter':{'nope':'x'}}, {'view':'lifecycle','task_id':'x'*257}, {'view':'lifecycle','extra':1}):
        with pytest.raises(ProtocolError): req(p)


def test_dispatch_oversight_returns_before_governance_writes(monkeypatch):
    d=Daemon.__new__(Daemon)
    d.config=DaemonConfig(1,frozenset({10}),frozenset({20}),DEFAULT_POLICY,oversight_uids=frozenset({30}))
    d.paths=SimpleNamespace(state='/missing/state',approvals='/missing/approvals',reviews='/missing/reviews',permits='/missing/permits',verification='/missing/verification',operations='/missing/operations')
    def fail(*a,**k): raise AssertionError('oversight read called a governance writer')
    class Operations:
        ensure_task=record_telemetry=fail
    d.operations=Operations()
    result=d._dispatch_request(SimpleNamespace(uid=30),'r','oversight.read',{'view':'lifecycle'})
    assert result['availability']['status']=='unavailable'
    for op,payload in [('approval.decide',{}),('approval.consume',{}),('execution.apply',{}),('task.assign_owner',{}),('operations.cancel',{}),('verification.run',{}),('review.plan',{})]:
        with pytest.raises(PermissionError): d._dispatch_request(SimpleNamespace(uid=30),'r',op,payload)
