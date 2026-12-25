"""Production GateApprovalService bridge for the shared intervention contract.

The bridge never approves anything. It starts the existing Telegram/sidecar
prompt flow through ``GateApprovalService.request``, confirms that the exact
approval prompt reached the destination chat by reading the sidecar record,
and returns only a bounded delivery reference. The Gate daemon remains the
only authority for approval receipts and mutations.
"""
from __future__ import annotations

import threading, time
from collections.abc import Mapping

_REQUIRED_BINDING = frozenset({
    "profile_id", "session_id", "telegram_user_id", "telegram_chat_id",
    "task_id", "plan_revision", "plan_payload", "plan_digest",
    "workspace_identity", "approval_request_id", "timeout_seconds",
    "approval_state", "approval_packet_body", "approval_packet_digest",
})
_CONTEXT_FIELDS = (
    "profile_id", "session_id", "telegram_user_id", "telegram_chat_id",
    "task_id", "plan_revision", "plan_digest", "workspace_identity",
    "approval_request_id", "approval_packet_digest",
)


class HermesGateApprovalBridge:
    """Adapters a task-specific Gate approval binding to contract delivery."""

    def __init__(self, service, binding_provider, *, poll_interval=0.05, max_wait=10.0,
                 resume_provider=None, state_store_provider=None):
        if not callable(binding_provider):
            raise TypeError("binding_provider must be callable")
        if resume_provider is not None and not callable(resume_provider):
            raise TypeError("resume_provider must be callable")
        if state_store_provider is not None and not callable(state_store_provider):
            raise TypeError("state_store_provider must be callable")
        if type(poll_interval) not in (int, float) or poll_interval <= 0:
            raise ValueError("invalid poll_interval")
        if type(max_wait) not in (int, float) or max_wait <= 0:
            raise ValueError("invalid max_wait")
        self.service = service
        self.binding_provider = binding_provider
        self.poll_interval = poll_interval
        self.max_wait = max_wait
        self.resume_provider = resume_provider
        self.state_store_provider = state_store_provider

    def _delivery_binding(self, request):
        try:
            binding = self.binding_provider(request)
        except Exception as exc:
            raise PermissionError("approval binding unavailable") from exc
        if not isinstance(binding, Mapping) or set(binding) != _REQUIRED_BINDING:
            raise PermissionError("approval binding is invalid")
        if (binding["task_id"] != request.task_id
                or binding["plan_revision"] != request.plan_revision
                or binding["plan_digest"] != request.plan_digest):
            raise PermissionError("approval binding does not match the intervention request")
        timeout = binding["timeout_seconds"]
        if type(timeout) not in (int, float) or timeout <= 0 or timeout > 3600:
            raise PermissionError("approval timeout is invalid")
        return dict(binding)

    def _matches(self, data, binding):
        try:
            return all(data[key] == binding[key] for key in _CONTEXT_FIELDS)
        except (KeyError, TypeError):
            return False

    def deliver(self, request):
        """Start the production prompt flow and return only after sidecar confirmation."""
        if request.kind != "approval":
            raise PermissionError("native approval bridge only supports approval requests")
        binding = self._delivery_binding(request)
        timeout = float(binding["timeout_seconds"])
        failure = []

        def run_prompt():
            try:
                import asyncio
                asyncio.run(self.service.request(**binding))
            except BaseException as exc:  # surface only a generic failure to callers
                failure.append(exc)

        thread = threading.Thread(target=run_prompt, name="eg-hermes-approval", daemon=True)
        thread.start()
        deadline = time.monotonic() + min(self.max_wait, timeout)
        while time.monotonic() < deadline:
            for nonce, entry in list(getattr(self.service, "futures", {}).items()):
                data = entry[2] if isinstance(entry, tuple) and len(entry) >= 3 else {}
                if not self._matches(data, binding):
                    continue
                record = self.service.sidecar.get(nonce, profile_id=binding["profile_id"])
                if (record is not None and record.get("delivered") is True
                        and record.get("state") == "pending"):
                    return {"delivered": True, "reference": nonce,
                            "prompt_message_id": str(record["prompt_message_id"])}
            if not thread.is_alive():
                break
            time.sleep(self.poll_interval)
        raise PermissionError("native approval prompt delivery was not confirmed")

    def resume(self, request, decision):
        """Run an injected continuation hook or verify the exact post-decision task state."""
        if self.resume_provider is not None:
            try:
                result = self.resume_provider(request, decision)
            except Exception as exc:
                raise PermissionError("task resume failed") from exc
            if not isinstance(result, Mapping):
                raise PermissionError("task resume result must be a mapping")
            return dict(result)
        if self.state_store_provider is not None:
            if decision.decision not in ("approve", "reject"):
                raise PermissionError("task resume requires an approval decision")
            binding = self._delivery_binding(request)
            try:
                record = self.state_store_provider(binding["profile_id"]).load(request.task_id)
                expected_state = "approved" if decision.decision == "approve" else "rejected"
                if (str(record.task_id) != request.task_id
                        or int(record.revision) != request.plan_revision
                        or str(record.plan_digest) != request.plan_digest
                        or record.approval_request is None
                        or record.approval_request.request_id != binding["approval_request_id"]
                        or record.approval is None
                        or bool(record.approval.approved) is not (decision.decision == "approve")
                        or record.state.value != expected_state):
                    raise PermissionError("task state does not match the native decision")
            except PermissionError:
                raise
            except Exception as exc:
                raise PermissionError("task resume state unavailable") from exc
            return {"resumed": True, "request_id": request.request_id,
                    "task_id": request.task_id, "task_state": expected_state}
        return {"resumed": True, "request_id": request.request_id, "task_id": request.task_id}


def make_hermes_intervention_adapter(service, binding_provider, **kwargs):
    """Build the contract adapter with production delivery/resume hooks wired."""
    from engineering_gate_interaction.contract import HermesInterventionAdapter
    bridge = HermesGateApprovalBridge(service, binding_provider, **kwargs)
    return HermesInterventionAdapter(deliver=bridge.deliver, resume=bridge.resume)


__all__ = ["HermesGateApprovalBridge", "make_hermes_intervention_adapter"]
