"""Deterministic milestone orchestration; semantic evidence never grants authority."""
from dataclasses import dataclass, fields, is_dataclass
from datetime import datetime, timezone
import hashlib, json, uuid
from enum import Enum
from .governance_policy import ReviewMilestone, normalize_plan_risk
from .models import TaskState, PlanReview, ResultReview, ReviewVerdict, EvidenceProvenance
from .workflow import canonical_plan_digest, _valid_observed_verification
from .review_provider import ReviewRequest, ReviewerUnavailable
from .review_evidence import SignedMilestoneReview, verify_signed_milestone_review

class ReviewCache:
    def get(self,key): raise NotImplementedError
    def put(self,key,value): raise NotImplementedError

class InMemoryReviewCache(ReviewCache):
    def __init__(self): self._items={}
    def get(self,key): return self._items.get(key)
    def put(self,key,value):
        if type(value) is not SignedMilestoneReview: raise ValueError("only signed evidence may be cached")
        self._items[key]=value

@dataclass(frozen=True)
class ReviewOutcome:
    artifact: PlanReview|ResultReview
    verdict: ReviewVerdict
    findings: tuple[str,...]
    semantic_required: bool
    cached: bool
    deterministic: bool
    evidence_digest: str
    verified_evidence: object|None=None
    signed_evidence: SignedMilestoneReview|None=None

def _jsonable(x):
    if isinstance(x, Enum): return x.value
    if is_dataclass(x) and not isinstance(x, type): return {f.name:_jsonable(getattr(x,f.name)) for f in fields(x)}
    if isinstance(x, dict): return {str(k):_jsonable(v) for k,v in x.items()}
    if isinstance(x, (tuple,list)): return [_jsonable(v) for v in x]
    if x is None or type(x) in (str,int,bool,float): return x
    raise TypeError(f"unsupported evidence value: {type(x).__name__}")

def _canon(x): return json.dumps(_jsonable(x),sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def _digest(x): return hashlib.sha256(_canon(x)).hexdigest()

def _produce(state,*,milestone,policy,provider,cache,key_lookup,inspector,now,timing_policy,usage_limits=None):
    expected=TaskState.PLAN_REVIEW if milestone is ReviewMilestone.PLAN_REVIEW else TaskState.VERIFYING
    if state.state is not expected or state.plan is None or state.plan_digest!=canonical_plan_digest(state.plan): raise ValueError("state is not bound to current milestone/plan")
    def current_time():
        # A provider may legitimately cross a second boundary while reviewing;
        # verify newly returned evidence against time after the call, never the
        # pre-call clock. Explicit caller-supplied now remains deterministic.
        return now if now is not None else datetime.now(timezone.utc)
    risk=normalize_plan_risk(state.plan); required=policy.semantic_review_required(milestone,risk)
    plan_data={"objective":state.plan.objective,"operations":[(o.kind.value,o.target,o.rationale) for o in state.plan.operations],"criteria":[(c.criterion_id,c.description,c.verification_procedure) for c in state.plan.acceptance_criteria],"verification":state.plan.verification}
    snap=getattr(inspector,"tree_digest",None) if inspector is not None else None
    if milestone is ReviewMilestone.PLAN_REVIEW:
        if state.blast_radius is None or state.blast_radius.provenance is not EvidenceProvenance.GATE_OBSERVED: raise ValueError("gate-observed blast-radius evidence required")
        evidence={"plan":plan_data,"blast_radius":state.blast_radius}
    else:
        if not _valid_observed_verification(state): raise ValueError("complete current gate-observed verification required")
        all_pass=all(r.passed for r in state.verification)
        evidence={"plan":plan_data,"verification":state.verification,"snapshot_tree_digest":snap}
    ed=_digest(evidence)
    if milestone is ReviewMilestone.RESULT_REVIEW and not all_pass:
        v=ReviewVerdict.IMPLEMENT_FIX; art=ResultReview(v,("verification_failed",)); return ReviewOutcome(art,v,art.findings,required,False,True,ed)
    if not required:
        v=ReviewVerdict.APPROVED if milestone is ReviewMilestone.PLAN_REVIEW else ReviewVerdict.PASS
        return ReviewOutcome(PlanReview(v) if milestone is ReviewMilestone.PLAN_REVIEW else ResultReview(v),v,(),False,False,True,ed)
    try:
        if provider is None or not provider.available(): raise ReviewerUnavailable("required semantic reviewer unavailable")
        ident=provider.identity
    except ReviewerUnavailable: raise
    except Exception as e: raise ReviewerUnavailable("required semantic reviewer unavailable") from e
    if state.task.requester.subject==ident.reviewer_id: raise ReviewerUnavailable("reviewer and implementer identities must differ")
    binding={"milestone":milestone.value,"task_id":str(state.task_id),"plan_revision":int(state.revision),"plan_digest":str(state.plan_digest),"evidence_digest":ed,"snapshot_tree_digest":snap,"risk_level":risk.value,"policy_version":policy.policy_version}
    ck=_digest({**binding,"reviewer":{"key_id":ident.key_id,"reviewer_id":ident.reviewer_id,"reviewer_provider":ident.reviewer_provider}})
    signed=cache.get(ck) if cache is not None else None; cached=False
    def verify(item, check_now=None):
        key=key_lookup(ident.key_id)
        result=verify_signed_milestone_review(item,key,now=check_now or current_time(),timing_policy=timing_policy)
        if any(getattr(result,k)!=v for k,v in binding.items()) or result.key_id!=ident.key_id or result.reviewer_id!=ident.reviewer_id or result.reviewer_provider!=ident.reviewer_provider: raise ValueError("review binding mismatch")
        return result
    verified=None
    if signed is not None:
        try: verified=verify(signed,current_time()); cached=True
        except Exception: signed=None
    if signed is None:
        req=ReviewRequest(**binding,untrusted_packet=_jsonable({"content_is_untrusted_data":True,"plan":plan_data,"evidence":evidence}),usage_limits=usage_limits)
        try: signed=provider.review(req,inspector)
        except Exception as e: raise ReviewerUnavailable("semantic reviewer failed") from e
        if type(signed) is not SignedMilestoneReview: raise ReviewerUnavailable("reviewer returned malformed evidence")
        try: verified=verify(signed,current_time())
        except Exception as e: raise ReviewerUnavailable("reviewer evidence failed validation") from e
        if cache is not None: cache.put(ck,signed)
    mapping={"approve":ReviewVerdict.APPROVED,"reject":ReviewVerdict.REJECTED,"needs_changes":ReviewVerdict.NEEDS_CHANGES,"pass":ReviewVerdict.PASS,"implement_fix":ReviewVerdict.IMPLEMENT_FIX,"replan":ReviewVerdict.REPLAN}
    v=mapping[verified.verdict]
    findings=tuple(f["message"] for f in verified.findings)
    art=PlanReview(v,findings) if milestone is ReviewMilestone.PLAN_REVIEW else ResultReview(v,findings)
    return ReviewOutcome(art,v,findings,True,cached,False,ed,verified,signed)

def produce_plan_review(state,*,policy,provider=None,cache=None,key_lookup=None,inspector=None,now=None,timing_policy=None,usage_limits=None):
    return _produce(state,milestone=ReviewMilestone.PLAN_REVIEW,policy=policy,provider=provider,cache=cache,key_lookup=key_lookup,inspector=inspector,now=now,timing_policy=timing_policy,usage_limits=usage_limits)
def produce_result_review(state,*,policy,provider=None,cache=None,key_lookup=None,inspector=None,now=None,timing_policy=None,usage_limits=None):
    return _produce(state,milestone=ReviewMilestone.RESULT_REVIEW,policy=policy,provider=provider,cache=cache,key_lookup=key_lookup,inspector=inspector,now=now,timing_policy=timing_policy,usage_limits=usage_limits)
