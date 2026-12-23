import pytest
from engineering_gate_daemon.ipc import ProtocolError,ROLE_PERMISSIONS,validate_payload

def test_handoff_record_strict_schema_and_builder_role():
    payload={'task_id':'task','plan_revision':1,'plan_digest':'a'*64}
    validate_payload('handoff.record',payload)
    assert 'handoff.record' in ROLE_PERMISSIONS['builder']
    assert 'handoff.record' not in ROLE_PERMISSIONS['approver']
    for bad in (payload|{'summary':'caller authority'},payload|{'evidence':[]}):
        with pytest.raises(ProtocolError): validate_payload('handoff.record',bad)
