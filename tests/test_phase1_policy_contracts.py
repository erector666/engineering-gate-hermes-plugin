import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))

from engineering_gate_core.models import OperationKind, TaskState
from engineering_gate_core.governance_policy import (
    EscalationPolicy,
    GovernancePolicy,
    HumanApprovalPolicy,
    ReviewMilestone,
    ReviewMilestonePolicy,
    RiskInput,
    RiskLevel,
    TERMINAL_TASK_STATES,
    canonical_evidence_digest,
    classify_risk,
)


def test_terminal_states_preserved():
    assert TERMINAL_TASK_STATES == {
        TaskState.COMPLETED, TaskState.CANCELLED,
        TaskState.REJECTED, TaskState.FAILED,
    }


def test_risk_classification_is_deterministic_and_ordered():
    assert classify_risk(RiskInput((OperationKind.READ,), 1)) is RiskLevel.LOW
    assert classify_risk(RiskInput((OperationKind.WRITE,), 1)) is RiskLevel.MEDIUM
    assert classify_risk(RiskInput((OperationKind.WRITE,), 2)) is RiskLevel.MEDIUM
    assert classify_risk(RiskInput((OperationKind.WRITE,), 1, touches_remote_resource=True)) is RiskLevel.HIGH
    assert classify_risk(RiskInput((OperationKind.DELETE,), 1)) is RiskLevel.HIGH
    assert classify_risk(RiskInput((OperationKind.WRITE,), 1, security_sensitive=True)) is RiskLevel.CRITICAL
    for value in (
        RiskInput((OperationKind.WRITE,), 1, touches_remote_resource=True),
        RiskInput((OperationKind.READ,), 1, security_sensitive=True),
    ):
        assert classify_risk(value) is classify_risk(value)


def test_human_approval_policy_defaults_and_configurable_waiver():
    default = HumanApprovalPolicy("org-v1")
    assert default.requires_human(RiskLevel.LOW)
    assert default.requires_human(RiskLevel.CRITICAL)
    assert not default.is_policy_waiver(RiskLevel.HIGH)

    low_only = HumanApprovalPolicy("org-v2", required_for=(RiskLevel.HIGH, RiskLevel.CRITICAL))
    assert not low_only.requires_human(RiskLevel.LOW)
    assert low_only.is_policy_waiver(RiskLevel.LOW)
    assert low_only.requires_human(RiskLevel.HIGH)


def test_review_milestones_are_policy_driven_not_per_write():
    policy = ReviewMilestonePolicy("review-v1")
    assert policy.semantic_review_required(ReviewMilestone.PLAN_REVIEW, RiskLevel.HIGH)
    assert policy.semantic_review_required(ReviewMilestone.RESULT_REVIEW, RiskLevel.CRITICAL)
    assert not policy.semantic_review_required(ReviewMilestone.PLAN_REVIEW, RiskLevel.LOW)
    assert not policy.semantic_review_required(ReviewMilestone.RESULT_REVIEW, RiskLevel.MEDIUM)

    no_result = ReviewMilestonePolicy("review-v2", semantic_milestones=(ReviewMilestone.PLAN_REVIEW,))
    assert no_result.semantic_review_required(ReviewMilestone.PLAN_REVIEW, RiskLevel.HIGH)
    assert not no_result.semantic_review_required(ReviewMilestone.RESULT_REVIEW, RiskLevel.HIGH)


def test_escalation_policy_requires_independent_observation_and_suspends():
    policy = EscalationPolicy("escalation-v1")
    assert policy.require_independent_observation is True
    assert policy.on_unavailable == "suspend"
    assert policy.failure_threshold == 2
    governance = GovernancePolicy(
        "governance-v1",
        HumanApprovalPolicy("org-v1"),
        ReviewMilestonePolicy("review-v1"),
        policy,
    )
    assert governance.escalation.on_unavailable == "suspend"

    try:
        EscalationPolicy("bad", on_unavailable="continue")
        raise AssertionError("unsupported escalation fallback must be rejected")
    except ValueError:
        pass


def test_evidence_digest_is_canonical_and_content_sensitive():
    first = canonical_evidence_digest({"b": 2, "a": 1})
    second = canonical_evidence_digest({"a": 1, "b": 2})
    changed = canonical_evidence_digest({"a": 1, "b": 3})
    assert first == second
    assert first != changed
    assert len(first) == 64
    try:
        canonical_evidence_digest({"bad": float("nan")})
        raise AssertionError("non-finite values must not be canonical evidence")
    except ValueError:
        pass


def test_core_contract_imports_without_vendor_runtime_dependencies():
    code = (
        "import sys; "
        f"sys.path.insert(0, {str(ROOT / 'engineering-gate')!r}); "
        "import engineering_gate_core.governance_policy as p; "
        "bad = [m for m in sys.modules if m.split('.')[0] in "
        "('hermes', 'openai', 'anthropic', 'mcp')]; "
        "assert not bad, bad"
    )
    result = subprocess.run([sys.executable, "-I", "-c", code],
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
