import asyncio
import inspect
import time

import pytest

from adapters.hermes.approval import GateApprovalService
from adapters.hermes.approval_sidecar import ApprovalSidecar
from adapters.hermes.intervention import HermesGateApprovalBridge
from engineering_gate_interaction.contract import (
    HermesInterventionAdapter, HumanDecision, InterventionBroker, InterventionRequest,
)


class FakeGateService:
    def __init__(self, profile_home):
        self.sidecar = ApprovalSidecar(profile_home)
        self.futures = {}

    async def request(self, **binding):
        now = time.time()
        data = {key: binding[key] for key in (
            "profile_id", "session_id", "telegram_user_id", "telegram_chat_id",
            "task_id", "plan_revision", "plan_digest", "workspace_identity",
            "approval_request_id", "approval_packet_digest")}
        data.update(created_at=now, expires_at=now + binding["timeout_seconds"])
        nonce = self.sidecar.create_pending(**data)
        loop = asyncio.get_running_loop()
        self.futures[nonce] = (loop.create_future(), loop, dict(data))
        assert self.sidecar.mark_prompt_delivered(
            nonce, profile_id=binding["profile_id"], prompt_message_id=77,
            plan_chunks_confirmed=True, buttons_sent=True,
        )
        await asyncio.sleep(binding["timeout_seconds"])
        return False


def _request(plan_digest="a" * 64):
    return InterventionRequest(
        request_id="req-1", task_id="task-1", plan_revision=1, plan_digest=plan_digest,
        kind="approval", prompt="Approve exact plan", expires_at=time.time() + 300,
        fallback_command="engineering-gate approval-cli pending",
    )


def _binding(plan_digest="a" * 64):
    return {
        "profile_id": "default", "session_id": "sess-1",
        "telegram_user_id": 111, "telegram_chat_id": 111,
        "task_id": "task-1", "plan_revision": 1, "plan_payload": None,
        "plan_digest": plan_digest, "workspace_identity": {
            "canonical_path": "/tmp/workspace", "device": 1, "inode": 2},
        "approval_request_id": "approval-1", "timeout_seconds": 5,
        "approval_state": None, "approval_packet_body": "{}",
        "approval_packet_digest": "b" * 64,
    }


def test_bridge_confirms_sidecar_delivery_and_never_authorizes(tmp_path):
    service = FakeGateService(tmp_path)
    bridge = HermesGateApprovalBridge(
        service, lambda request: _binding(), poll_interval=0.01, max_wait=5.0,
    )
    broker = InterventionBroker(HermesInterventionAdapter(deliver=bridge.deliver))
    request = _request()
    presented = broker.present(request)
    assert presented["delivery"] == {
        "channel": "native", "delivered": True, "prompt_message_id": "77",
        "reference": presented["delivery"]["reference"],
    }
    records = list(service.futures)
    assert len(records) == 1
    record = service.sidecar.get(records[0], profile_id="default")
    assert record["state"] == "pending" and record["delivered"] is True
    assert bridge.deliver.__self__ is bridge


def test_bridge_rejects_mismatched_binding_without_prompting(tmp_path):
    service = FakeGateService(tmp_path)
    called = []
    bridge = HermesGateApprovalBridge(
        service, lambda request: called.append(1) or _binding("c" * 64),
        poll_interval=0.01, max_wait=0.2,
    )
    with pytest.raises(PermissionError, match="does not match"):
        bridge.deliver(_request())
    assert called == [1] and service.futures == {}


def test_bridge_rejects_non_approval_and_bad_binding(tmp_path):
    service = FakeGateService(tmp_path)
    bridge = HermesGateApprovalBridge(service, lambda request: {}, poll_interval=0.01)
    blocked = InterventionRequest(
        request_id="blocked-1", task_id="task-1", plan_revision=1, plan_digest="a" * 64,
        kind="blocked", prompt="Blocked", expires_at=time.time() + 300,
        fallback_command="engineering-gate approval-cli pending",
    )
    with pytest.raises(PermissionError, match="approval"):
        bridge.deliver(blocked)
    with pytest.raises(PermissionError, match="invalid"):
        bridge.deliver(_request())


def test_bridge_binding_matches_production_gate_service_request_signature():
    parameters = set(inspect.signature(GateApprovalService.request).parameters) - {"self"}
    from adapters.hermes.intervention import _REQUIRED_BINDING
    assert parameters == set(_REQUIRED_BINDING)


def test_bridge_resume_verifies_exact_post_decision_task_state(tmp_path):
    from types import SimpleNamespace
    record = SimpleNamespace(
        task_id="task-1", revision=1, plan_digest="a" * 64,
        approval_request=SimpleNamespace(request_id="approval-1"),
        approval=SimpleNamespace(approved=True),
        state=SimpleNamespace(value="approved"),
    )
    stores = tmp_path / "stores"
    stores.mkdir()
    (stores / "default").write_text("x")
    service = FakeGateService(tmp_path)
    bridge = HermesGateApprovalBridge(
        service, lambda request: _binding(), poll_interval=0.01,
        state_store_provider=lambda profile: SimpleNamespace(load=lambda task_id: record),
    )
    request = _request()
    decision = HumanDecision("req-1", request.digest(), "human-1", "approve",
                             decided_at=time.time())
    assert bridge.resume(request, decision) == {
        "resumed": True, "request_id": "req-1", "task_id": "task-1",
        "task_state": "approved",
    }
    record.state.value = "awaiting_approval"
    with pytest.raises(PermissionError, match="task state"):
        bridge.resume(request, decision)


def test_bridge_resume_provider_is_injected_and_validated(tmp_path):
    service = FakeGateService(tmp_path)
    calls = []

    def resume(request, decision):
        calls.append((request.task_id, decision.decision))
        return {"resumed": "queued"}

    bridge = HermesGateApprovalBridge(
        service, lambda request: _binding(), resume_provider=resume,
    )
    request = _request()
    decision = HumanDecision("req-1", request.digest(), "human-1", "reject",
                             decided_at=time.time())
    assert bridge.resume(request, decision) == {"resumed": "queued"}
    assert calls == [("task-1", "reject")]
    bad = HermesGateApprovalBridge(
        service, lambda request: _binding(), resume_provider=lambda request, decision: None,
    )
    with pytest.raises(PermissionError, match="mapping"):
        bad.resume(request, decision)


def test_factory_wires_bridge_into_contract_adapter_hooks(tmp_path):
    from adapters.hermes.intervention import make_hermes_intervention_adapter
    service = FakeGateService(tmp_path)
    adapter = make_hermes_intervention_adapter(
        service, lambda request: _binding(), poll_interval=0.01, max_wait=5.0,
    )
    assert isinstance(adapter, HermesInterventionAdapter)
    request = _request()
    delivered = adapter.present(request)
    assert delivered["channel"] == "native" and delivered["prompt_message_id"] == "77"
    decision = HumanDecision("req-1", request.digest(), "human-1", "reject",
                             decided_at=time.time())
    assert adapter.resume(request, decision)["resumed"] is True


def test_real_gate_approval_service_prompt_flow_through_bridge(tmp_path):
    from types import SimpleNamespace
    from adapters.hermes.approval import GateApprovalService, canonical_approval_packet
    from engineering_gate_core.models import (
        AcceptanceCriterion, ApprovalRequest, Evidence, InspectionEvidenceRef,
        NormalizedOperation, OperationKind, Plan, PlanReview, RequesterIdentity,
        ReviewVerdict,
    )
    from engineering_gate_core.state_store import StateStore
    from engineering_gate_core.workflow import Event, capture_workspace_identity, new_task

    profile_home = tmp_path / "profile"
    profile_home.mkdir(mode=0o700)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    store = StateStore(profile_home / "engineering-gate-state.sqlite3")
    task_id = "task-live"
    store.create(new_task(task_id, "Approve live task", RequesterIdentity("telegram:42")))
    store.transition(task_id, Event.INSPECTION_RECORDED, InspectionEvidenceRef("i", "ok"))
    store.transition(task_id, Event.ANALYSIS_RECORDED, Evidence("a", "ok"))
    identity = capture_workspace_identity(str(workspace))
    plan = Plan(
        "Approve live task",
        (NormalizedOperation(OperationKind.WRITE, "A", "target"),),
        (AcceptanceCriterion("c1", "task", "write accepted"),),
        ("verify",), workspace_root=str(workspace), workspace_identity=identity,
    )
    store.transition(task_id, Event.PLAN_RECORDED, plan)
    store.transition(task_id, Event.BLAST_RADIUS_RECORDED, Evidence("b", "one target"))
    store.transition(task_id, Event.PLAN_REVIEW_PASSED, PlanReview(ReviewVerdict.APPROVED))
    current = store.load(task_id)
    request_record = ApprovalRequest(task_id, current.revision, current.plan_digest, "live-request")
    store.transition(task_id, Event.APPROVAL_REQUESTED, request_record)
    current = store.load(task_id)

    class FakeBot:
        sent = []
        async def send_message(self, chat_id, text, reply_markup=None):
            self.sent.append((chat_id, text, reply_markup))
            return SimpleNamespace(message_id=1000 + len(self.sent),
                                   chat=SimpleNamespace(id=chat_id))

    bot = FakeBot()
    service = GateApprovalService(
        profile_home, bot=bot, render_plan=lambda plan: "{}",
        state_store_provider=lambda profile: store,
    )
    service.profile_id = "default"
    packet_body, packet_digest = canonical_approval_packet(current, "default")

    def binding_provider(request):
        return {
            "profile_id": "default", "session_id": "sess-1",
            "telegram_user_id": 42, "telegram_chat_id": 42,
            "task_id": task_id, "plan_revision": int(current.revision),
            "plan_payload": current.plan, "plan_digest": str(current.plan_digest),
            "workspace_identity": {"canonical_path": identity.canonical_path,
                                   "device": identity.device, "inode": identity.inode},
            "approval_request_id": current.approval_request.request_id,
            "timeout_seconds": 2, "approval_state": current,
            "approval_packet_body": packet_body, "approval_packet_digest": packet_digest,
        }

    bridge = HermesGateApprovalBridge(
        service, binding_provider, poll_interval=0.01, max_wait=5.0,
    )
    request = InterventionRequest(
        request_id="live-approval", task_id=task_id,
        plan_revision=int(current.revision), plan_digest=str(current.plan_digest),
        kind="approval", prompt="Approve exact live plan revision",
        expires_at=time.time() + 300,
        fallback_command="engineering-gate approval-cli pending",
    )
    delivered = bridge.deliver(request)
    assert delivered["delivered"] is True
    assert delivered["prompt_message_id"].isdigit()
    assert len(bot.sent) >= 2
    nonce = delivered["reference"]
    record = service.sidecar.get(nonce, profile_id="default")
    assert record["delivered"] is True and record["state"] == "pending"
    # No receipt, permit or task-state mutation was created by bridge delivery.
    assert store.load(task_id).approval is None
    assert store.load(task_id).state.value == "awaiting_approval"


def test_bridge_resume_checks_real_approved_state_store_record(tmp_path):
    from adapters.hermes.approval import GateApprovalService
    from engineering_gate_core.models import (
        AcceptanceCriterion, ApprovalReceipt, ApprovalRequest, Evidence,
        InspectionEvidenceRef, NormalizedOperation, OperationKind, Plan,
        PlanReview, RequesterIdentity, ReviewVerdict,
    )
    from engineering_gate_core.state_store import StateStore
    from engineering_gate_core.workflow import Event, capture_workspace_identity, new_task
    profile_home = tmp_path / "profile"
    profile_home.mkdir(mode=0o700)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    store = StateStore(profile_home / "engineering-gate-state.sqlite3")
    task_id = "task-1"
    store.create(new_task(task_id, "Approve real task", RequesterIdentity("telegram:42")))
    store.transition(task_id, Event.INSPECTION_RECORDED, InspectionEvidenceRef("i", "ok"))
    store.transition(task_id, Event.ANALYSIS_RECORDED, Evidence("a", "ok"))
    identity = capture_workspace_identity(str(workspace))
    plan = Plan(
        "Approve real task",
        (NormalizedOperation(OperationKind.WRITE, "A", "target"),),
        (AcceptanceCriterion("c1", "task", "write accepted"),), ("verify",),
        workspace_root=str(workspace), workspace_identity=identity,
    )
    store.transition(task_id, Event.PLAN_RECORDED, plan)
    store.transition(task_id, Event.BLAST_RADIUS_RECORDED, Evidence("b", "one target"))
    store.transition(task_id, Event.PLAN_REVIEW_PASSED, PlanReview(ReviewVerdict.APPROVED))
    current = store.load(task_id)
    store.transition(task_id, Event.APPROVAL_REQUESTED,
                     ApprovalRequest(task_id, current.revision, current.plan_digest, "approval-1"))
    current = store.load(task_id)
    receipt = ApprovalReceipt("approval-1", task_id, current.revision, current.plan_digest,
                              current.task.requester, True)
    updated = store.record_approval(task_id, receipt)
    assert updated.state.value == "approved" and updated.approval.approved is True

    service = FakeGateService(profile_home)
    bridge = HermesGateApprovalBridge(
        service,
        lambda request: {**_binding(str(current.plan_digest)),
                         "task_id": task_id, "plan_revision": int(current.revision),
                         "approval_request_id": "approval-1"},
        poll_interval=0.01,
        state_store_provider=lambda profile: store,
    )
    request = InterventionRequest(
        request_id="req-real", task_id=task_id, plan_revision=int(current.revision),
        plan_digest=str(current.plan_digest), kind="approval",
        prompt="Approve exact task", expires_at=time.time() + 300,
        fallback_command="engineering-gate approval-cli pending",
    )
    decision = HumanDecision("req-real", request.digest(), "human-1", "approve",
                             decided_at=time.time())
    assert bridge.resume(request, decision)["task_state"] == "approved"
