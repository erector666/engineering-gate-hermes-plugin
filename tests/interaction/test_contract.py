import time
import pytest

from engineering_gate_interaction.contract import (
    ClaudeCodeInterventionAdapter, HermesInterventionAdapter,
    HumanDecision, InterventionBroker, InterventionRequest,
)


def req(kind="approval", request_id="req-1", **kw):
    data = dict(request_id=request_id, task_id="task-1", plan_revision=1,
                plan_digest="a" * 64, kind=kind, prompt="Approve exact plan revision 1 / " + "a" * 64,
                expires_at=time.time() + 300, fallback_command="engineering-gate approval-cli pending")
    data.update(kw)
    return InterventionRequest(**data)


def test_exact_binding_identity_and_decision_are_enforced():
    request = req()
    broker = InterventionBroker(HermesInterventionAdapter())
    presented = broker.present(request)
    assert presented["duplicate"] is False and presented["delivery"]["channel"] == "native"
    digest = request.digest()
    assert broker.present(request)["duplicate"] is True
    with pytest.raises(PermissionError):
        broker.decide(request, HumanDecision("req-1", "b" * 64, "human-1", "approve", decided_at=time.time()))
    with pytest.raises(PermissionError):
        broker.decide(request, HumanDecision("req-1", digest, "wrong-human", "approve", decided_at=time.time()),
                      expected_human_id="human-1")
    with pytest.raises(PermissionError):
        broker.decide(request, HumanDecision("req-1", digest, "human-1", "reject", decided_at=time.time() + 1000),
                      expected_human_id="human-1")
    result = broker.decide(request, HumanDecision("req-1", digest, "human-1", "approve", decided_at=time.time()),
                           expected_human_id="human-1")
    assert result["applied"] is True and result["resumed"]["task_id"] == "task-1"
    assert broker.decide(request, HumanDecision("req-1", digest, "human-1", "approve", decided_at=time.time()))["duplicate"] is True


def test_clarification_blocked_and_claude_fallback_contract():
    blocked = req(kind="blocked", request_id="blocked-1", prompt="Blocked: target is outside the approved workspace")
    broker = InterventionBroker(ClaudeCodeInterventionAdapter())
    out = broker.present(blocked)
    assert out["delivery"]["channel"] == "fallback"
    assert "approval-cli" in out["delivery"]["command"]
    assert broker.decide(blocked, HumanDecision("blocked-1", blocked.digest(), "human-1", "acknowledge",
                                                decided_at=time.time()))["applied"] is True
    clarification = req(kind="clarification", request_id="clarify-1", prompt="Clarify which file is intended")
    broker2 = InterventionBroker(HermesInterventionAdapter())
    assert broker2.present(clarification)["delivery"]["channel"] == "fallback"
    assert broker2.decide(clarification, HumanDecision("clarify-1", clarification.digest(), "human-1", "clarify",
                                                       note="use src/a.py", decided_at=time.time()))["applied"] is True


def test_approval_callback_is_daemon_boundary_and_rejection_does_not_mutate():
    request = req(request_id="reject-1")
    calls = []
    broker = InterventionBroker(HermesInterventionAdapter(), approve=lambda request, decision: calls.append((request.request_id, decision.decision)))
    broker.present(request)
    result = broker.decide(request, HumanDecision("reject-1", request.digest(), "human-1", "reject", decided_at=time.time()))
    assert result["applied"] is True
    assert calls == [("reject-1", "reject")]
