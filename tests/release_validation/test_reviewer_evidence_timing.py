from dataclasses import replace
from datetime import datetime, timezone
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from engineering_gate_core.models import (
    AcceptanceCriterion, Evidence, EvidenceProvenance, NormalizedOperation,
    OperationKind, Plan, PlanRevision, RequesterIdentity, TaskState,
    WorkspaceIdentity,
)
from engineering_gate_core.workflow import canonical_plan_digest, new_task
from engineering_gate_core.governance_policy import ReviewMilestonePolicy
from engineering_gate_core.review_provider import AIReviewerProvider, ReviewerProviderIdentity
from engineering_gate_core.review_producers import produce_plan_review
from engineering_gate_core.signed_authorization import ReviewerPublicKey
from reviewer_service.milestone_service import sign_milestone_review


def high_risk_plan_state():
    record = new_task("t", "objective", RequesterIdentity("implementer"))
    plan = Plan("objective", (NormalizedOperation(OperationKind.EXECUTE, "src/a", "rationale"),),
                (AcceptanceCriterion("c", "criterion", "check"),), ("check",))
    plan = replace(plan, workspace_identity=WorkspaceIdentity("/snapshot", 1, 2))
    return replace(record, state=TaskState.PLAN_REVIEW, plan=plan,
                   plan_digest=canonical_plan_digest(plan), revision=PlanRevision(1),
                   blast_radius=Evidence("br", "observed", True, EvidenceProvenance.GATE_OBSERVED))


def test_slow_reviewer_crossing_second_boundary_validates_after_return():
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    key_record = ReviewerPublicKey("key", "reviewer", "generic", public)

    class SlowProvider(AIReviewerProvider):
        @property
        def identity(self):
            return ReviewerProviderIdentity("key", "reviewer", "generic")

        def review(self, request, inspector):
            # A real provider may finish after the second boundary. The old
            # producer verified against the pre-call clock and rejected this as
            # future evidence.
            time.sleep(1.2)
            payload = {
                "schema_version": 1, "signature_algorithm": "Ed25519",
                "key_id": self.identity.key_id, "review_id": "id",
                "reviewer_id": self.identity.reviewer_id,
                "reviewer_provider": self.identity.reviewer_provider,
                "milestone": request.milestone, "task_id": request.task_id,
                "plan_revision": request.plan_revision,
                "plan_digest": request.plan_digest,
                "evidence_digest": request.evidence_digest,
                "snapshot_tree_digest": request.snapshot_tree_digest,
                "risk_level": request.risk_level,
                "policy_version": request.policy_version,
                "verdict": "approve", "findings": [],
                "reviewed_at": datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            return sign_milestone_review(payload, private)

    out = produce_plan_review(high_risk_plan_state(), policy=ReviewMilestonePolicy("v1"),
                              provider=SlowProvider(), key_lookup=lambda key: key_record)
    assert out.verdict.value == "approved"
    assert out.verified_evidence.reviewed_at <= datetime.now(timezone.utc)
