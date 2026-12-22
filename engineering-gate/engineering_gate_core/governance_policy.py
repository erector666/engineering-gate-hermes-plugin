"""Deterministic, harness-independent governance policy contracts (Phase 1).

This module is pure standard-library + core model imports. It contains no
Hermes, OpenAI, MCP, or other vendor runtime dependencies and does not perform
I/O or execute project code. Existing lifecycle behavior is unchanged; these
are frozen contracts for later phases.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import json
from typing import NewType

from .models import OperationKind, TaskState

EvidenceDigest = NewType("EvidenceDigest", str)

# Preserve every existing lifecycle terminal state.
TERMINAL_TASK_STATES = frozenset({
    TaskState.COMPLETED,
    TaskState.CANCELLED,
    TaskState.REJECTED,
    TaskState.FAILED,
})


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class RiskInput:
    """Normalized deterministic inputs used to classify one task/operation."""

    operation_kinds: tuple[OperationKind, ...]
    target_count: int
    touches_remote_resource: bool = False
    touches_deployment: bool = False
    security_sensitive: bool = False
    cross_workspace: bool = False

    def __post_init__(self):
        if (type(self.operation_kinds) is not tuple or not self.operation_kinds
                or any(type(kind) is not OperationKind for kind in self.operation_kinds)):
            raise ValueError("operation_kinds must be a nonempty tuple of OperationKind")
        if type(self.target_count) is not int or self.target_count < 1:
            raise ValueError("target_count must be a positive integer")
        for name in ("touches_remote_resource", "touches_deployment",
                     "security_sensitive", "cross_workspace"):
            if type(getattr(self, name)) is not bool:
                raise ValueError(f"{name} must be bool")


def classify_risk(value: RiskInput) -> RiskLevel:
    """Deterministic risk classification; no model/vendor involvement."""
    if type(value) is not RiskInput:
        raise TypeError("RiskInput is required")
    ops = set(value.operation_kinds)
    if value.security_sensitive or value.touches_deployment or value.cross_workspace:
        return RiskLevel.CRITICAL
    if (value.touches_remote_resource or value.target_count > 10
            or OperationKind.DELETE in ops or OperationKind.RENAME in ops
            or len(ops) > 1):
        return RiskLevel.HIGH
    if value.target_count > 1 or OperationKind.WRITE in ops or OperationKind.PATCH in ops:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


@dataclass(frozen=True)
class HumanApprovalPolicy:
    """Deterministic organizational policy for human approval requirements."""

    policy_version: str
    required_for: tuple[RiskLevel, ...] = (
        RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL,
    )
    approval_ttl_seconds: int = 300

    def __post_init__(self):
        if type(self.policy_version) is not str or not self.policy_version.strip():
            raise ValueError("policy_version is required")
        if (type(self.required_for) is not tuple
                or any(type(level) is not RiskLevel for level in self.required_for)
                or len(set(self.required_for)) != len(self.required_for)):
            raise ValueError("required_for must be a tuple of unique RiskLevel values")
        if (type(self.approval_ttl_seconds) is not int
                or not 1 <= self.approval_ttl_seconds <= 3600):
            raise ValueError("approval_ttl_seconds must be between 1 and 3600")

    def requires_human(self, risk: RiskLevel) -> bool:
        if type(risk) is not RiskLevel:
            raise TypeError("RiskLevel is required")
        return risk in self.required_for

    def is_policy_waiver(self, risk: RiskLevel) -> bool:
        """True only when this versioned deterministic policy waives approval."""
        return not self.requires_human(risk)


class ReviewMilestone(str, Enum):
    PLAN_REVIEW = "plan_review"
    RESULT_REVIEW = "result_review"


@dataclass(frozen=True)
class ReviewMilestonePolicy:
    """Policy-defined semantic review; never a per-file-write requirement."""

    policy_version: str
    semantic_review_required_for: tuple[RiskLevel, ...] = (
        RiskLevel.HIGH, RiskLevel.CRITICAL,
    )
    semantic_milestones: tuple[ReviewMilestone, ...] = (
        ReviewMilestone.PLAN_REVIEW, ReviewMilestone.RESULT_REVIEW,
    )

    def __post_init__(self):
        if type(self.policy_version) is not str or not self.policy_version.strip():
            raise ValueError("policy_version is required")
        if (type(self.semantic_review_required_for) is not tuple
                or any(type(level) is not RiskLevel for level in self.semantic_review_required_for)
                or len(set(self.semantic_review_required_for)) != len(self.semantic_review_required_for)):
            raise ValueError("semantic_review_required_for must be unique RiskLevel tuple")
        if (type(self.semantic_milestones) is not tuple
                or any(type(m) is not ReviewMilestone for m in self.semantic_milestones)
                or len(set(self.semantic_milestones)) != len(self.semantic_milestones)):
            raise ValueError("semantic_milestones must be unique ReviewMilestone tuple")

    def semantic_review_required(self, milestone: ReviewMilestone, risk: RiskLevel) -> bool:
        if type(milestone) is not ReviewMilestone or type(risk) is not RiskLevel:
            raise TypeError("ReviewMilestone and RiskLevel are required")
        return (milestone in self.semantic_milestones
                and risk in self.semantic_review_required_for)


@dataclass(frozen=True)
class EscalationPolicy:
    """Daemon policy schema for model escalation; observation is mandatory."""

    policy_version: str
    failure_threshold: int = 2
    required_capability: str = "model_escalation"
    require_independent_observation: bool = True
    on_unavailable: str = "suspend"

    def __post_init__(self):
        if type(self.policy_version) is not str or not self.policy_version.strip():
            raise ValueError("policy_version is required")
        if type(self.failure_threshold) is not int or self.failure_threshold < 1:
            raise ValueError("failure_threshold must be a positive integer")
        if type(self.required_capability) is not str or not self.required_capability.strip():
            raise ValueError("required_capability is required")
        if type(self.require_independent_observation) is not bool:
            raise ValueError("require_independent_observation must be bool")
        if self.on_unavailable not in ("suspend",):
            raise ValueError("on_unavailable must be 'suspend'")


@dataclass(frozen=True)
class GovernancePolicy:
    """Coherent, versioned deterministic policy bundle (no runtime side effects)."""

    policy_version: str
    human_approval: HumanApprovalPolicy
    review_milestones: ReviewMilestonePolicy
    escalation: EscalationPolicy

    def __post_init__(self):
        if type(self.policy_version) is not str or not self.policy_version.strip():
            raise ValueError("policy_version is required")
        if not isinstance(self.human_approval, HumanApprovalPolicy):
            raise ValueError("human_approval policy required")
        if not isinstance(self.review_milestones, ReviewMilestonePolicy):
            raise ValueError("review_milestones policy required")
        if not isinstance(self.escalation, EscalationPolicy):
            raise ValueError("escalation policy required")


def canonical_evidence_digest(value: object) -> EvidenceDigest:
    """Stable SHA-256 digest of canonical JSON evidence (no NaN/infinity)."""
    try:
        encoded = json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("evidence must be canonicalizable JSON") from exc
    return EvidenceDigest(hashlib.sha256(encoded).hexdigest())


__all__ = [
    "EvidenceDigest", "TERMINAL_TASK_STATES", "RiskLevel", "RiskInput",
    "classify_risk", "HumanApprovalPolicy", "ReviewMilestone",
    "ReviewMilestonePolicy", "EscalationPolicy", "GovernancePolicy",
    "canonical_evidence_digest",
]
