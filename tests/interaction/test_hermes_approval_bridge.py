import asyncio
import inspect
import time

import pytest

from adapters.hermes.approval import GateApprovalService
from adapters.hermes.approval_sidecar import ApprovalSidecar
from adapters.hermes.intervention import HermesGateApprovalBridge
from engineering_gate_interaction.contract import (
    HermesInterventionAdapter, InterventionBroker, InterventionRequest,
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
