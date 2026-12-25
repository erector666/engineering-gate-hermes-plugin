"""Canonical human-intervention contract independent of harness implementation.

Adapters present requests and collect decisions but never grant authority. The
daemon remains the only issuer of approval requests, receipts and permits; this
module defines exact binding, human identity, duplicate suppression and
fail-closed fallback semantics for thin adapters.
"""
from __future__ import annotations
import hashlib, json, re, time
from dataclasses import dataclass, field
from collections.abc import Mapping
from typing import Callable

KINDS = ("approval", "clarification", "blocked")
DECISIONS = {"approval": ("approve", "reject"), "clarification": ("clarify",), "blocked": ("acknowledge",)}
DIGEST_RE = re.compile(r"[0-9a-f]{64}")


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


@dataclass(frozen=True)
class InterventionRequest:
    request_id: str
    task_id: str
    plan_revision: int
    plan_digest: str
    kind: str
    prompt: str
    expires_at: float
    fallback_command: str

    def __post_init__(self):
        for name in ("request_id", "task_id", "prompt", "fallback_command"):
            value = getattr(self, name)
            if type(value) is not str or not value.strip() or len(value) > 8000 or "\x00" in value:
                raise ValueError("invalid intervention " + name)
        if type(self.plan_revision) is not int or self.plan_revision < 0:
            raise ValueError("invalid intervention plan_revision")
        if type(self.plan_digest) is not str or not DIGEST_RE.fullmatch(self.plan_digest):
            raise ValueError("invalid intervention plan_digest")
        if self.kind not in KINDS:
            raise ValueError("invalid intervention kind")
        if type(self.expires_at) not in (int, float) or self.expires_at <= 0:
            raise ValueError("invalid intervention expiry")

    def payload(self):
        return {"request_id": self.request_id, "task_id": self.task_id,
                "plan_revision": self.plan_revision, "plan_digest": self.plan_digest,
                "kind": self.kind, "prompt": self.prompt,
                "expires_at": self.expires_at, "fallback_command": self.fallback_command}

    def digest(self):
        return _digest(self.payload())

    def allowed_decisions(self):
        return DECISIONS[self.kind]


@dataclass(frozen=True)
class HumanDecision:
    request_id: str
    request_digest: str
    human_id: str
    decision: str
    note: str = ""
    decided_at: float = 0.0

    def __post_init__(self):
        for name in ("request_id", "request_digest", "human_id", "decision", "note"):
            value = getattr(self, name)
            if type(value) is not str or (name != "note" and not value.strip()) or len(value) > 8000 or "\x00" in value:
                raise ValueError("invalid human decision " + name)
        if not DIGEST_RE.fullmatch(self.request_digest):
            raise ValueError("invalid decision request digest")
        if self.decision not in ("approve", "reject", "clarify", "acknowledge"):
            raise ValueError("invalid decision")
        if type(self.decided_at) not in (int, float) or self.decided_at < 0:
            raise ValueError("invalid decision time")


class InterventionAdapter:
    """Thin harness adapter; does not own approval or governance state."""
    harness_id = "abstract"
    native_kinds = frozenset()

    def __init__(self, deliver: Callable | None = None, resume: Callable | None = None):
        if deliver is not None and not callable(deliver):
            raise TypeError("deliver must be callable")
        if resume is not None and not callable(resume):
            raise TypeError("resume must be callable")
        self.deliver_callback = deliver
        self.resume_callback = resume

    def native_supports(self, kind):
        return kind in self.native_kinds

    def present(self, request):
        if not self.native_supports(request.kind):
            raise NotImplementedError("native intervention unsupported; use trusted fallback")
        if self.deliver_callback is None:
            return {"channel": "native", "key": self.harness_id + ":" + request.request_id}
        try:
            result = self.deliver_callback(request)
        except Exception as exc:
            raise PermissionError("native intervention delivery failed") from exc
        if not isinstance(result, Mapping) or not result.get("delivered"):
            raise PermissionError("native intervention delivery was not confirmed")
        delivery = {"channel": "native", "delivered": True}
        # Only opaque, bounded references cross this contract boundary.
        for name in ("reference", "delivery_id", "prompt_message_id"):
            value = result.get(name)
            if type(value) is str and value.strip() and len(value) <= 256 and "\x00" not in value:
                delivery[name] = value
        return delivery

    def fallback(self, request):
        return {"channel": "fallback", "command": request.fallback_command}

    def resume(self, request, decision):
        if self.resume_callback is not None:
            try:
                result = self.resume_callback(request, decision)
            except Exception as exc:
                raise PermissionError("intervention resume failed") from exc
            if not isinstance(result, Mapping):
                raise PermissionError("intervention resume result must be a mapping")
            return dict(result)
        return {"request_id": request.request_id, "task_id": request.task_id,
                "resumed": True}


class HermesInterventionAdapter(InterventionAdapter):
    """Hermes approval path is native; clarification/blocked currently fallback."""
    harness_id = "hermes"
    native_kinds = frozenset({"approval"})


class ClaudeCodeInterventionAdapter(InterventionAdapter):
    """Claude Code uses the trusted daemon approval CLI fallback in this baseline."""
    harness_id = "claude-code"
    native_kinds = frozenset()


@dataclass
class InterventionBroker:
    """Duplicate-safe presentation/decision broker around a thin adapter.

    `approve` callback, when supplied, is the daemon-owned approval decision
    boundary. This broker never invents a receipt or executes a mutation.
    """
    adapter: InterventionAdapter
    approve: Callable | None = None
    now: Callable[[], float] = time.time
    _delivered: set = field(default_factory=set)
    _resolved: dict = field(default_factory=dict)

    def present(self, request, *, human_identity=None):
        if type(request) is not InterventionRequest:
            raise TypeError("InterventionRequest required")
        if request.request_id in self._delivered or request.request_id in self._resolved:
            return {"duplicate": True, "request_id": request.request_id,
                    "request_digest": request.digest()}
        delivery = (self.adapter.present(request) if self.adapter.native_supports(request.kind)
                    else self.adapter.fallback(request))
        self._delivered.add(request.request_id)
        return {"duplicate": False, "request_id": request.request_id,
                "request_digest": request.digest(), "delivery": delivery}

    def decide(self, request, decision, *, expected_human_id=None, now=None):
        if type(request) is not InterventionRequest or type(decision) is not HumanDecision:
            raise TypeError("request and decision required")
        if decision.request_id != request.request_id or decision.request_digest != request.digest():
            raise PermissionError("decision does not bind to the exact intervention request")
        if request.request_id in self._resolved:
            return {"duplicate": True, "applied": False}
        if self.now() > request.expires_at or (decision.decided_at and decision.decided_at > request.expires_at):
            raise PermissionError("intervention request expired")
        if expected_human_id is not None and decision.human_id != expected_human_id:
            raise PermissionError("human identity mismatch")
        if decision.decision not in request.allowed_decisions():
            raise PermissionError("decision not allowed for intervention kind")
        if self.adapter.harness_id != "abstract" and decision.decision in ("approve", "reject"):
            if self.approve is not None:
                self.approve(request, decision)
        self._resolved[request.request_id] = decision
        resumed = self.adapter.resume(request, decision)
        return {"duplicate": False, "applied": True,
                "resumed": resumed}


__all__ = ["InterventionRequest", "HumanDecision", "InterventionAdapter",
           "HermesInterventionAdapter", "ClaudeCodeInterventionAdapter",
           "InterventionBroker"]
