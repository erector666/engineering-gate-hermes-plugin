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
import math
from typing import NewType

from .models import NormalizedOperation, OperationKind, Plan, TaskState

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
class TrustedNormalizedRiskInput:
    """Trusted normalized risk input.

    Constructed only by the trusted normalization layer from validated,
    normalized operations/scope. It must never be built from raw agent JSON,
    agent assertions, or unvalidated tool arguments.
    """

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
        if OperationKind.UNKNOWN in self.operation_kinds:
            raise ValueError("unknown operation cannot be risk-classified")
        if type(self.target_count) is not int or self.target_count < 1:
            raise ValueError("target_count must be a positive integer")
        for name in ("touches_remote_resource", "touches_deployment",
                     "security_sensitive", "cross_workspace"):
            if type(getattr(self, name)) is not bool:
                raise ValueError(f"{name} must be bool")


# Backward-compatible name; explicitly a trusted-normalized input type.
RiskInput = TrustedNormalizedRiskInput


def normalize_plan_risk(plan: Plan) -> RiskLevel:
    """Classify risk from a validated authoritative Plan, including target scope.

    Target checks are deterministic, case-insensitive substring/prefix rules.
    Noncanonical, absolute, escaping, or explicitly cross-workspace paths are
    critical; malformed plans fail closed with ValueError.
    """
    from pathlib import PureWindowsPath
    from urllib.parse import urlsplit
    if type(plan) is not Plan or type(plan.operations) is not tuple or not plan.operations:
        raise ValueError("a Plan with nonempty normalized operations is required")
    kinds = []
    remote = deployment = security = cross = False
    deploy_tokens = ("deploy/", "deployment", ".github/workflows", "vercel.json", "firebase.json",
        "dockerfile", "docker-compose", "helm", "k8s", "terraform", "cloudbuild", "serverless", "fly.", "render.", "netlify")
    security_tokens = ("secrets", "credentials", "auth", "iam", "security", "private-key", "private_key", "private-keys", "private_keys", "firestore.rules", "storage.rules")
    for op in plan.operations:
        if (type(op) is not NormalizedOperation or type(op.kind) is not OperationKind or op.kind is OperationKind.UNKNOWN
                or type(op.target) is not str or not op.target.strip()):
            raise ValueError("malformed or unknown normalized operation")
        target = op.target
        lowered = target.lower()
        kinds.append(op.kind)
        parsed = urlsplit(target)
        scheme = bool(parsed.scheme)
        if op.kind is OperationKind.DELEGATE or scheme or lowered.startswith(("remote", "mcp", "api", "db", "sql", "http", "https")):
            remote = True
        if any(token in lowered for token in deploy_tokens): deployment = True
        base = lowered.rsplit("/", 1)[-1]
        if base == ".env" or base.startswith(".env.") or base.endswith((".pem", ".key")) or base in ("id_rsa", "id_ed25519") or any(token in lowered for token in security_tokens):
            security = True
        parts = target.split("/")
        if (not scheme and (target.startswith("/") or PureWindowsPath(target).drive or "\\" in target
                or any(p in ("", ".", "..") for p in parts))):
            cross = True
        if plan.workspace_root:
            root = str(plan.workspace_root).replace("\\", "/").rstrip("/").lower()
            if root and root in lowered and target.lower() != root:
                cross = True
        if any(token in lowered for token in ("../", "/../", "other-workspace", "another-workspace")):
            cross = True
    return classify_risk(TrustedNormalizedRiskInput(tuple(kinds), len(kinds), remote, deployment, security, cross))


def classify_risk(value: TrustedNormalizedRiskInput) -> RiskLevel:
    """Deterministic risk classification; no model/vendor involvement.

    Fails closed for unknown operations and validates every supported
    OperationKind. EXECUTE/DELEGATE are treated as high-risk operations.
    """
    if type(value) is not TrustedNormalizedRiskInput:
        raise TypeError("TrustedNormalizedRiskInput is required")
    ops = set(value.operation_kinds)
    if OperationKind.UNKNOWN in ops:
        raise ValueError("unknown operation cannot be risk-classified")
    if value.security_sensitive or value.touches_deployment or value.cross_workspace:
        return RiskLevel.CRITICAL
    if (value.touches_remote_resource or value.target_count > 10
            or OperationKind.DELETE in ops or OperationKind.RENAME in ops
            or OperationKind.EXECUTE in ops or OperationKind.DELEGATE in ops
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


MANDATORY_SEMANTIC_REVIEW_RISKS = frozenset({RiskLevel.HIGH, RiskLevel.CRITICAL})
MANDATORY_SEMANTIC_REVIEW_MILESTONES = frozenset({
    ReviewMilestone.PLAN_REVIEW, ReviewMilestone.RESULT_REVIEW,
})


@dataclass(frozen=True)
class ReviewMilestonePolicy:
    """Policy-defined semantic review; never a per-file-write requirement.

    High and critical risk semantic review at both plan/result milestones is
    mandatory from the approved architecture; configurations that omit these
    requirements are rejected.
    """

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
        if not MANDATORY_SEMANTIC_REVIEW_RISKS.issubset(set(self.semantic_review_required_for)):
            raise ValueError("high and critical risk semantic review is mandatory")
        if not MANDATORY_SEMANTIC_REVIEW_MILESTONES.issubset(set(self.semantic_milestones)):
            raise ValueError("plan and result semantic review milestones are mandatory")

    def semantic_review_required(self, milestone: ReviewMilestone, risk: RiskLevel) -> bool:
        if type(milestone) is not ReviewMilestone or type(risk) is not RiskLevel:
            raise TypeError("ReviewMilestone and RiskLevel are required")
        return (milestone in self.semantic_milestones
                and risk in self.semantic_review_required_for)


@dataclass(frozen=True)
class OperationReviewContract:
    """Mandatory semantic-review contract for a high-risk operation kind."""

    operation_kind: OperationKind
    risk_level: RiskLevel
    required_milestones: tuple[ReviewMilestone, ...]

    def __post_init__(self):
        if type(self.operation_kind) is not OperationKind or self.operation_kind is OperationKind.UNKNOWN:
            raise ValueError("a known OperationKind is required")
        if type(self.risk_level) is not RiskLevel:
            raise ValueError("RiskLevel is required")
        if (type(self.required_milestones) is not tuple
                or any(type(m) is not ReviewMilestone for m in self.required_milestones)
                or not self.required_milestones):
            raise ValueError("required_milestones must be a nonempty ReviewMilestone tuple")

    def requires_semantic_review(self, milestone: ReviewMilestone) -> bool:
        return milestone in self.required_milestones


HIGH_RISK_REVIEW_MILESTONES = (
    ReviewMilestone.PLAN_REVIEW,
    ReviewMilestone.RESULT_REVIEW,
)
HIGH_RISK_OPERATION_CONTRACTS = {
    OperationKind.DELETE: OperationReviewContract(
        OperationKind.DELETE, RiskLevel.HIGH, HIGH_RISK_REVIEW_MILESTONES),
    OperationKind.RENAME: OperationReviewContract(
        OperationKind.RENAME, RiskLevel.HIGH, HIGH_RISK_REVIEW_MILESTONES),
    OperationKind.EXECUTE: OperationReviewContract(
        OperationKind.EXECUTE, RiskLevel.HIGH, HIGH_RISK_REVIEW_MILESTONES),
    OperationKind.DELEGATE: OperationReviewContract(
        OperationKind.DELEGATE, RiskLevel.HIGH, HIGH_RISK_REVIEW_MILESTONES),
}


def high_risk_review_contract(operation_kind: OperationKind) -> OperationReviewContract | None:
    if type(operation_kind) is not OperationKind:
        raise TypeError("OperationKind is required")
    if operation_kind is OperationKind.UNKNOWN:
        raise ValueError("unknown operation has no review contract and must fail closed")
    return HIGH_RISK_OPERATION_CONTRACTS.get(operation_kind)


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
        if self.require_independent_observation is not True:
            raise ValueError("independent escalation observation is mandatory")
        if self.on_unavailable != "suspend":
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


def _validate_canonical_evidence(value, path: str = "$") -> None:
    """Reject ambiguous/non-JSON types before hashing evidence."""
    if value is None or type(value) in (str, int, bool):
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("evidence floats must be finite")
        return
    if type(value) is list:
        for index, item in enumerate(value):
            _validate_canonical_evidence(item, f"{path}[{index}]")
        return
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("evidence object keys must be strings")
            _validate_canonical_evidence(item, f"{path}.{key}")
        return
    raise ValueError(f"ambiguous/non-JSON evidence type at {path}: {type(value).__name__}")


def canonical_evidence_digest(value: object) -> EvidenceDigest:
    """Stable SHA-256 digest of canonical JSON evidence.

    Rejects ambiguous types (tuples, sets, bytes, non-string keys, custom
    objects, NaN/infinity) so semantically different inputs cannot collide.
    """
    _validate_canonical_evidence(value)
    try:
        encoded = json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("evidence must be canonicalizable JSON") from exc
    return EvidenceDigest(hashlib.sha256(encoded).hexdigest())


__all__ = [
    "EvidenceDigest", "TERMINAL_TASK_STATES", "RiskLevel",
    "TrustedNormalizedRiskInput", "RiskInput", "classify_risk",
    "HumanApprovalPolicy", "ReviewMilestone", "ReviewMilestonePolicy",
    "MANDATORY_SEMANTIC_REVIEW_RISKS", "MANDATORY_SEMANTIC_REVIEW_MILESTONES",
    "OperationReviewContract", "HIGH_RISK_OPERATION_CONTRACTS",
    "HIGH_RISK_REVIEW_MILESTONES", "high_risk_review_contract",
    "EscalationPolicy", "GovernancePolicy", "canonical_evidence_digest",
]
