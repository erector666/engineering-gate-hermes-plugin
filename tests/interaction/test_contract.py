import time
import pytest

from engineering_gate_interaction.contract import (
    ClaudeCodeInterventionAdapter, HermesInterventionAdapter,
    HumanDecision, InterventionAdapter, InterventionBroker, InterventionRequest,
)


class _TestNativeAdapter(InterventionAdapter):
    harness_id = "test-native"
    native_kinds = frozenset({"approval"})


def req(kind="approval", request_id="req-1", **kw):
    data = dict(request_id=request_id, task_id="task-1", plan_revision=1,
                plan_digest="a" * 64, kind=kind, prompt="Approve exact plan revision 1 / " + "a" * 64,
                expires_at=time.time() + 300, fallback_command="engineering-gate approval-cli pending")
    data.update(kw)
    return InterventionRequest(**data)


def test_exact_binding_identity_and_decision_are_enforced():
    request = req()
    broker = InterventionBroker(_TestNativeAdapter())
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


def test_native_delivery_callback_requires_confirmation_and_tracks_only_success():
    attempts = []

    def deliver(request):
        attempts.append(request.request_id)
        if len(attempts) == 1:
            return {"delivered": False}
        return {"delivered": True, "prompt_message_id": "tg-message-42", "secret": "drop-me"}

    broker = InterventionBroker(_TestNativeAdapter(deliver=deliver))
    request = req()
    with pytest.raises(PermissionError):
        broker.present(request)
    presented = broker.present(request)
    assert presented["duplicate"] is False
    assert presented["delivery"] == {
        "channel": "native", "delivered": True, "prompt_message_id": "tg-message-42"
    }
    assert broker.present(request)["duplicate"] is True
    assert attempts == ["req-1", "req-1"]


@pytest.mark.parametrize("deliver", [lambda request: None, lambda request: [],
                                      lambda request: {"delivered": 0}])
def test_native_delivery_invalid_result_fails_closed_without_tracking(deliver):
    broker = InterventionBroker(_TestNativeAdapter(deliver=deliver))
    request = req()
    with pytest.raises(PermissionError):
        broker.present(request)
    with pytest.raises(PermissionError):
        broker.present(request)


def test_native_delivery_callback_exception_fails_closed_without_tracking():
    def deliver(request):
        raise RuntimeError("transport detail")

    broker = InterventionBroker(_TestNativeAdapter(deliver=deliver))
    with pytest.raises(PermissionError, match="delivery"):
        broker.present(req())
    with pytest.raises(PermissionError, match="delivery"):
        broker.present(req())


def test_resume_callback_overrides_default_and_must_return_mapping():
    request = req(kind="blocked", request_id="resume-1")
    calls = []

    def resume(got_request, decision):
        calls.append((got_request.request_id, decision.decision))
        return {"resumed": "queued", "reference": "resume-ref-1"}

    broker = InterventionBroker(HermesInterventionAdapter(resume=resume))
    result = broker.decide(request, HumanDecision(
        "resume-1", request.digest(), "human-1", "acknowledge", decided_at=time.time()
    ))
    assert result["resumed"] == {"resumed": "queued", "reference": "resume-ref-1"}
    assert calls == [("resume-1", "acknowledge")]

    resume_attempts = []

    def flaky_resume(request, decision):
        resume_attempts.append(request.request_id)
        return None if len(resume_attempts) == 1 else {"resumed": True}

    bad = InterventionBroker(HermesInterventionAdapter(resume=flaky_resume))
    with pytest.raises(PermissionError, match="mapping"):
        bad.decide(request, HumanDecision(
            "resume-1", request.digest(), "human-1", "acknowledge", decided_at=time.time()
        ))
    # A failed resume stays fail-closed and cannot re-run a governance callback.
    assert bad.decide(request, HumanDecision(
        "resume-1", request.digest(), "human-1", "acknowledge", decided_at=time.time()
    ))["duplicate"] is True
    assert resume_attempts == ["resume-1"]


def test_resume_callback_exception_fails_closed():
    request = req(kind="blocked", request_id="resume-error")
    broker = InterventionBroker(HermesInterventionAdapter(
        resume=lambda request, decision: (_ for _ in ()).throw(RuntimeError("detail"))
    ))
    with pytest.raises(PermissionError, match="resume"):
        broker.decide(request, HumanDecision(
            "resume-error", request.digest(), "human-1", "acknowledge", decided_at=time.time()
        ))
