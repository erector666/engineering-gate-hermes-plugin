import pytest
from engineering_gate_oversight.contract import CONTRACT_VERSION, VIEW_FIELDS, validate_filter
from engineering_gate_oversight.projection import ProjectionError
from engineering_gate_daemon.ipc import ProtocolError, validate_payload

def test_contract_views_and_bounds():
    assert CONTRACT_VERSION == "oversight-read-contract-v1"
    assert len(VIEW_FIELDS) == 8
    assert "signature" not in VIEW_FIELDS["reviewer_decisions"]
    assert "content" not in VIEW_FIELDS["execution_evidence"]
    validate_payload("oversight.read", {"view":"lifecycle","limit":100,"offset":100000})
    for payload in ({"view":"lifecycle","extra":1},{"view":"wat"},{"view":"audit_search","filter":{"sql":"x"}},{"view":"lifecycle","limit":True}):
        with pytest.raises(ProtocolError): validate_payload("oversight.read", payload)
    with pytest.raises(ValueError): validate_filter("lifecycle", {"unknown":"x"})
