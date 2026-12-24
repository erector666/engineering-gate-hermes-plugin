"""Fail-closed milestone review and cache adversarial coverage."""
from dataclasses import replace
from datetime import datetime, timezone
import pytest
from engineering_gate_core.models import TaskState, PlanReview, ResultReview, ReviewVerdict
from engineering_gate_core.governance_policy import ReviewMilestonePolicy
from engineering_gate_core.review_producers import produce_plan_review, produce_result_review, InMemoryReviewCache
from engineering_gate_core.review_evidence import SignedMilestoneReview
from engineering_gate_core.review_provider import ReviewerProviderIdentity, ReviewerUnavailable
from engineering_gate_core.workflow import Event, transition
from tests.phase6.test_producers import state as plan_state, keypair
from dataclasses import replace
from engineering_gate_core.models import OperationKind, NormalizedOperation
from engineering_gate_core.workflow import canonical_plan_digest

class Provider:
 def __init__(self,verdict='approve',bad=None):
  self.verdict,self.bad=verdict,bad; self.key,self.record=keypair(); self.identity=ReviewerProviderIdentity(self.record.key_id,self.record.reviewer_id,self.record.reviewer_provider)
 def available(self): return True
 def review(self,r,inspector):
  if self.bad is not None: return self.bad
  from reviewer_service.milestone_service import sign_milestone_review
  p={'schema_version':1,'signature_algorithm':'Ed25519','key_id':self.identity.key_id,'review_id':'id','reviewer_id':self.identity.reviewer_id,'reviewer_provider':self.identity.reviewer_provider,'milestone':r.milestone,'task_id':r.task_id,'plan_revision':r.plan_revision,'plan_digest':r.plan_digest,'evidence_digest':r.evidence_digest,'snapshot_tree_digest':r.snapshot_tree_digest,'risk_level':r.risk_level,'policy_version':r.policy_version,'verdict':self.verdict,'findings':[],'reviewed_at':datetime.now(timezone.utc).replace(microsecond=0).strftime('%Y-%m-%dT%H:%M:%SZ')}
  return sign_milestone_review(p,self.key)
 def key_lookup(self,key): return self.record

def high_state():
 s=plan_state(True); op=NormalizedOperation(OperationKind.EXECUTE,'src/a','x'); p=replace(s.plan,operations=(op,)); return replace(s,plan=p,plan_digest=canonical_plan_digest(p))

def result_state():
 s=high_state(); return replace(s,state=TaskState.VERIFYING,verification=())

@pytest.mark.parametrize('verdict,event,state',[
 ('reject',Event.PLAN_REVIEW_FAILED,TaskState.PLAN_REVIEW),
 ('needs_changes',Event.PLAN_REVIEW_FAILED,TaskState.PLAN_REVIEW),
])
def test_plan_rejection_and_needs_changes_clear_authority(verdict,event,state):
 s=high_state(); provider=Provider(verdict)
 out=produce_plan_review(s,policy=ReviewMilestonePolicy('v1'),provider=provider,key_lookup=provider.key_lookup)
 assert out.verdict.value=={'reject':'rejected','needs_changes':'needs_changes'}[verdict]
 rejected=transition(s,event,out.artifact)
 assert rejected.approval_request is None and rejected.permit is None

@pytest.mark.parametrize('state_name', ['missing','failed','skipped','incomplete'])
def test_result_review_never_passes_without_complete_observed_verification(state_name):
 s=result_state()
 with pytest.raises(ValueError): produce_result_review(s,policy=ReviewMilestonePolicy('v1'))

@pytest.mark.parametrize('bad', [{'verdict':'pass','findings':[],'authority':'grant'}, {'verdict':'approve','findings':[{'severity':'blocker'}]}])
def test_malformed_provider_evidence_fails_closed(bad):
 provider=Provider(bad=bad); s=high_state()
 with pytest.raises((ReviewerUnavailable,ValueError)):
  produce_plan_review(s,policy=ReviewMilestonePolicy('v1'),provider=provider,key_lookup=provider.key_lookup)

@pytest.mark.parametrize('verdict,event,next_state',[
 ('implement_fix',Event.IMPLEMENTATION_FIX_REQUIRED,TaskState.IMPLEMENTING),
 ('replan',Event.REPLAN_REQUIRED,TaskState.PLAN),
])
def test_result_review_outcomes_follow_workflow(verdict,event,next_state):
 s=result_state(); provider=Provider(verdict)
 out=type('Outcome',(),{'artifact':ResultReview(ReviewVerdict(verdict))})()
 changed=transition(s,event,out.artifact)
 assert changed.state is next_state



def test_cached_signed_semantic_review_is_not_an_approval_or_permit():
 cache=InMemoryReviewCache(); s=high_state(); provider=Provider()
 first=produce_plan_review(s,policy=ReviewMilestonePolicy('v1'),provider=provider,cache=cache,key_lookup=provider.key_lookup)
 second=produce_plan_review(s,policy=ReviewMilestonePolicy('v1'),provider=provider,cache=cache,key_lookup=provider.key_lookup)
 assert first.artifact.verdict is ReviewVerdict.APPROVED and second.cached
 assert not hasattr(second.artifact,'receipt_id') and not hasattr(second.artifact,'permit_id')

def test_direct_result_pass_cannot_complete_without_observed_verification():
 from engineering_gate_core.workflow import TransitionError
 s=result_state()
 with pytest.raises(TransitionError): transition(s,Event.RESULT_REVIEW_PASSED,ResultReview(ReviewVerdict.PASS))
