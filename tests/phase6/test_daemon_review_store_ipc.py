import sqlite3
import pytest
from engineering_gate_daemon.review_store import ReviewStore
from engineering_gate_daemon.ipc import ProtocolError, validate_request
from engineering_gate_core.review_evidence import SignedMilestoneReview

def test_review_store_mode_cache_integrity_and_append_only(tmp_path):
    store=ReviewStore(tmp_path/'reviews.sqlite3')
    assert (tmp_path/'reviews.sqlite3').stat().st_mode & 0o777 == 0o600
    signed=SignedMilestoneReview(b'{"v":1}',b'signature')
    key='a'*64
    store.put(key,signed)
    store.record(key,signed,None)
    assert store.get(key)==signed
    with sqlite3.connect(store.path) as db:
        db.execute("UPDATE semantic_cache SET payload_digest=? WHERE cache_key=?",('0'*64,key))
    with sqlite3.connect(store.path) as db:
        with pytest.raises(sqlite3.IntegrityError): db.execute("UPDATE review_evidence SET record_json='{}'")
    assert store.get(key) is None

def test_review_ipc_payload_is_exact_and_bounded():
    payload={'task_id':'task','plan_revision':1,'plan_digest':'a'*64}
    envelope={'version':1,'request_id':'r1','operation':'review.plan','payload':payload}
    assert validate_request(envelope)==('review.plan',payload)
    for extra in ({**payload,'verdict':'approve'},{**payload,'artifact':{}},{**payload,'provider':'x'}):
        with pytest.raises(ProtocolError):
            validate_request({**envelope,'payload':extra})

def test_approval_request_is_strict_and_builder_only():
    from engineering_gate_daemon.ipc import ROLE_PERMISSIONS
    payload={'task_id':'task','plan_revision':3,'plan_digest':'b'*64}
    req={'version':1,'request_id':'r2','operation':'approval.request','payload':payload}
    assert validate_request(req)==('approval.request',payload)
    assert 'approval.request' in ROLE_PERMISSIONS['builder']
    assert 'approval.request' not in ROLE_PERMISSIONS['approver']
    for bad in ({**payload,'extra':True},{**payload,'plan_digest':'bad'},
                {**payload,'plan_revision':True},{'task_id':'task','plan_revision':3}):
        with pytest.raises(ProtocolError):
            validate_request({**req,'payload':bad})
