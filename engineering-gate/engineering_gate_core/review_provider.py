"""Provider-neutral interface for semantic milestone review."""
from dataclasses import dataclass
from abc import ABC, abstractmethod
import json
from .review_evidence import SignedMilestoneReview

class ReviewerUnavailable(RuntimeError): pass

@dataclass(frozen=True)
class ReviewerProviderIdentity:
    key_id: str
    reviewer_id: str
    reviewer_provider: str
    def __post_init__(self):
        if any(type(x) is not str or not x.strip() or len(x)>256 for x in (self.key_id,self.reviewer_id,self.reviewer_provider)): raise ValueError("invalid reviewer identity")

@dataclass(frozen=True)
class ReviewRequest:
    milestone: str
    task_id: str
    plan_revision: int
    plan_digest: str
    evidence_digest: str
    snapshot_tree_digest: str|None
    risk_level: str
    policy_version: str
    untrusted_packet: dict
    usage_limits: dict|None=None
    def __post_init__(self):
        if self.milestone not in ("plan_review","result_review") or type(self.untrusted_packet) is not dict: raise ValueError("invalid review request")
        if self.usage_limits is not None and (type(self.usage_limits) is not dict or any(k not in ("max_requests","max_tokens","max_cost_usd") for k in self.usage_limits) or any(type(v) not in (int,float) or isinstance(v,bool) or v<0 for v in self.usage_limits.values())): raise ValueError("invalid usage limits")
        if type(self.plan_revision) is not int or self.plan_revision<0: raise ValueError("invalid revision")
        for x in (self.task_id,self.plan_digest,self.evidence_digest,self.risk_level,self.policy_version):
            if type(x) is not str or not x: raise ValueError("invalid binding")
        if self.snapshot_tree_digest is not None and type(self.snapshot_tree_digest) is not str: raise ValueError("invalid snapshot digest")

def canonical_json_payload(value): return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf-8")

class AIReviewerProvider(ABC):
    @property
    @abstractmethod
    def identity(self)->ReviewerProviderIdentity: ...
    def available(self)->bool: return True
    @abstractmethod
    def review(self, request:ReviewRequest, inspector)->SignedMilestoneReview: ...
