import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))

from engineering_gate_core.models import OperationKind, TaskState
from engineering_gate_core.governance_policy import (
    EscalationPolicy,
    GovernancePolicy,
    HumanApprovalPolicy,
    OperationReviewContract,
    ReviewMilestone,
    ReviewMilestonePolicy,
    RiskInput,
    RiskLevel,
    TERMINAL_TASK_STATES,
    TrustedNormalizedRiskInput,
    canonical_evidence_digest,
    classify_risk,
    high_risk_review_contract,
)


def test_terminal_states_preserved():
    assert TERMINAL_TASK_STATES == {
        TaskState.COMPLETED, TaskState.CANCELLED,
        TaskState.REJECTED, TaskState.FAILED,
    }


def test_risk_classification_covers_every_supported_operation_kind():
    expected = {
        OperationKind.READ: RiskLevel.LOW,
        OperationKind.WRITE: RiskLevel.MEDIUM,
        OperationKind.PATCH: RiskLevel.MEDIUM,
        OperationKind.DELETE: RiskLevel.HIGH,
        OperationKind.RENAME: RiskLevel.HIGH,
        OperationKind.EXECUTE: RiskLevel.HIGH,
        OperationKind.DELEGATE: RiskLevel.HIGH,
    }
    assert set(expected) == set(OperationKind) - {OperationKind.UNKNOWN}
    for kind, level in expected.items():
        assert classify_risk(RiskInput((kind,), 1)) is level
    with pytest.raises(ValueError):
        RiskInput((OperationKind.UNKNOWN,), 1)
    with pytest.raises(ValueError):
        classify_risk(TrustedNormalizedRiskInput((OperationKind.UNKNOWN,), 1))
    assert RiskInput is TrustedNormalizedRiskInput
    assert "Trusted normalized" in TrustedNormalizedRiskInput.__doc__


def test_risk_classification_high_risk_flags_and_multi_operation():
    assert classify_risk(RiskInput((OperationKind.WRITE,), 1, touches_remote_resource=True)) is RiskLevel.HIGH
    assert classify_risk(RiskInput((OperationKind.WRITE,), 2)) is RiskLevel.MEDIUM
    assert classify_risk(RiskInput((OperationKind.READ, OperationKind.WRITE), 1)) is RiskLevel.HIGH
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

    with pytest.raises(ValueError):
        ReviewMilestonePolicy("bad-risks", semantic_review_required_for=(RiskLevel.LOW,))
    with pytest.raises(ValueError):
        ReviewMilestonePolicy("bad-milestones", semantic_milestones=(ReviewMilestone.PLAN_REVIEW,))
    with pytest.raises(ValueError):
        ReviewMilestonePolicy("missing-critical", semantic_review_required_for=(RiskLevel.HIGH,))


def test_high_risk_operation_review_contracts():
    for kind in (OperationKind.DELETE, OperationKind.RENAME, OperationKind.EXECUTE, OperationKind.DELEGATE):
        contract = high_risk_review_contract(kind)
        assert isinstance(contract, OperationReviewContract)
        assert contract.risk_level is RiskLevel.HIGH
        assert contract.requires_semantic_review(ReviewMilestone.PLAN_REVIEW)
        assert contract.requires_semantic_review(ReviewMilestone.RESULT_REVIEW)
    for kind in (OperationKind.READ, OperationKind.WRITE, OperationKind.PATCH):
        assert high_risk_review_contract(kind) is None
    with pytest.raises(ValueError):
        high_risk_review_contract(OperationKind.UNKNOWN)
    with pytest.raises(ValueError):
        OperationReviewContract(OperationKind.UNKNOWN, RiskLevel.HIGH, (ReviewMilestone.PLAN_REVIEW,))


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

    with pytest.raises(ValueError):
        EscalationPolicy("no-observation", require_independent_observation=False)
    with pytest.raises(ValueError):
        EscalationPolicy("bad-fallback", on_unavailable="continue")


def test_evidence_digest_is_canonical_and_content_sensitive():
    first = canonical_evidence_digest({"b": 2, "a": 1})
    second = canonical_evidence_digest({"a": 1, "b": 2})
    changed = canonical_evidence_digest({"a": 1, "b": 3})
    assert first == second
    assert first != changed
    assert len(first) == 64


@pytest.mark.parametrize("value", [
    {"bad": float("nan")},
    {"bad": float("inf")},
    {"bad": (1, 2)},
    {"bad": {1, 2}},
    {"bad": b"bytes"},
    {1: "non-string-key"},
    {"bad": object()},
    {"bad": {1, 2, 3}},
])
def test_evidence_digest_rejects_ambiguous_or_non_json_types(value):
    with pytest.raises(ValueError):
        canonical_evidence_digest(value)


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
