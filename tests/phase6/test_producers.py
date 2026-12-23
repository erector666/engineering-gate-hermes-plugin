from dataclasses import replace
from datetime import datetime,timezone
import json
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from engineering_gate_core.models import *
from engineering_gate_core.workflow import canonical_plan_digest
from engineering_gate_core.governance_policy import ReviewMilestonePolicy
from engineering_gate_core.review_evidence import *
from engineering_gate_core.review_provider import *
from engineering_gate_core.review_producers import *
from engineering_gate_core.signed_authorization import ReviewerPublicKey

NOW=datetime(2026,12,23,tzinfo=timezone.utc)
def state(high=False):
    s=__import__('engineering_gate_core.workflow',fromlist=['new_task']).new_task("t","objective",RequesterIdentity("implementer"))
    kind=OperationKind.EXECUTE if high else OperationKind.READ
    p=Plan("objective",(NormalizedOperation(kind,"src/a","rationale"),),(AcceptanceCriterion("c","criterion","check"),),("check",))
    p=replace(p,workspace_identity=WorkspaceIdentity("/snapshot",1,2))
    return replace(s,state=TaskState.PLAN_REVIEW,plan=p,plan_digest=canonical_plan_digest(p),revision=PlanRevision(1),blast_radius=Evidence("br","observed",True,EvidenceProvenance.GATE_OBSERVED))
class Provider(AIReviewerProvider):
    def __init__(self,key,record): self.key=key;self._identity=ReviewerProviderIdentity(record.key_id,record.reviewer_id,record.reviewer_provider);self.calls=0
    @property
    def identity(self): return self._identity
    def review(self,r,inspector):
        self.calls+=1
        p={"schema_version":1,"signature_algorithm":"Ed25519","key_id":self.identity.key_id,"review_id":"id","reviewer_id":self.identity.reviewer_id,"reviewer_provider":self.identity.reviewer_provider,"milestone":r.milestone,"task_id":r.task_id,"plan_revision":r.plan_revision,"plan_digest":r.plan_digest,"evidence_digest":r.evidence_digest,"snapshot_tree_digest":r.snapshot_tree_digest,"risk_level":r.risk_level,"policy_version":r.policy_version,"verdict":"approve","findings":[],"reviewed_at":"2026-12-23T00:00:00Z"}
        from reviewer_service.milestone_service import sign_milestone_review
        return sign_milestone_review(p,self.key)
def keypair():
    k=Ed25519PrivateKey.generate(); pub=k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    return k,ReviewerPublicKey("key","reviewer","generic",pub)
def test_deterministic_and_required_unavailable():
    policy=ReviewMilestonePolicy("v1")
    out=produce_plan_review(state(),policy=policy)
    assert out.deterministic and out.verdict is ReviewVerdict.APPROVED
    with pytest.raises(ReviewerUnavailable): produce_plan_review(state(True),policy=policy)
def test_cache_hit_and_provider_identity_binding():
    k,record=keypair(); p=Provider(k,record); cache=InMemoryReviewCache(); lookup=lambda key:record
    first=produce_plan_review(state(True),policy=ReviewMilestonePolicy("v1"),provider=p,cache=cache,key_lookup=lookup,now=NOW)
    second=produce_plan_review(state(True),policy=ReviewMilestonePolicy("v1"),provider=p,cache=cache,key_lookup=lookup,now=NOW)
    assert first.verdict is ReviewVerdict.APPROVED and second.cached and p.calls==1
    assert "approval" not in produce_plan_review.__code__.co_names and "permit" not in produce_plan_review.__code__.co_names

def test_result_review_serializes_real_phase5_dataclasses_and_never_passes_failed_criteria():
    from hashlib import sha256
    from engineering_gate_core.models import VerificationResult, ObservedCommandEvidence, _ISSUER, VerificationCommand
    from engineering_gate_core.workflow import canonical_plan_digest
    base=state(False)
    root=__import__('pathlib').Path('/tmp/phase6-workspace')
    ident=WorkspaceIdentity(str(root),1,2)
    plan=replace(base.plan,workspace_identity=ident,verification_commands=(VerificationCommand(('pytest','-q'),('c',),30,4096),))
    digest=canonical_plan_digest(plan)
    base=replace(base,state=TaskState.VERIFYING,plan=plan,plan_digest=digest)
    evidence=ObservedCommandEvidence._issue(_issuer=_ISSUER,task_id=base.task_id,plan_revision=base.revision,plan_digest=digest,
        criterion_id='c',argv=('pytest','-q'),workspace_identity=ident,started_at='2026-12-23T00:00:00Z',completed_at='2026-12-23T00:00:01Z',
        exit_code=0,stdout_digest=sha256(b'ok').hexdigest(),stderr_digest=sha256(b'').hexdigest(),output_summary='ok',timed_out=False)
    base=replace(base,verification=(VerificationResult('c',(evidence,)),))
    out=produce_result_review(base,policy=ReviewMilestonePolicy('v1'))
    assert out.verdict is ReviewVerdict.PASS
    failed_evidence=ObservedCommandEvidence._restore(**{name:getattr(evidence,name) for name in ('task_id','plan_revision','plan_digest','criterion_id','provenance','argv','workspace_identity','started_at','completed_at','stdout_digest','stderr_digest','output_summary','timed_out','execution_id')} | {'exit_code':1})
    failed=replace(base,verification=(VerificationResult('c',(failed_evidence,)),))
    out=produce_result_review(failed,policy=ReviewMilestonePolicy('v1'))
    assert out.verdict is ReviewVerdict.IMPLEMENT_FIX and out.artifact.verdict is ReviewVerdict.IMPLEMENT_FIX
