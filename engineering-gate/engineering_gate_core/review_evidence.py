"""Canonical, signed evidence for milestone reviews."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib, json, re
from .authorization_policy import AUTHORIZATION_TIMING_V1, AuthorizationTimingPolicy
from .signed_authorization import ReviewerPublicKey, SignatureVerificationError

DOMAIN_PREFIX = b"engineering-gate/milestone-review/v1\x00"
FIELDS = frozenset(("schema_version", "signature_algorithm", "key_id", "review_id", "reviewer_id", "reviewer_provider", "milestone", "task_id", "plan_revision", "plan_digest", "evidence_digest", "snapshot_tree_digest", "risk_level", "policy_version", "verdict", "findings", "reviewed_at"))
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_STAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\Z")

class MilestoneReviewError(ValueError): pass

@dataclass(frozen=True)
class SignedMilestoneReview:
    canonical_payload: bytes
    signature: bytes

@dataclass(frozen=True)
class VerifiedMilestoneReview:
    review_id: str
    reviewer_id: str
    reviewer_provider: str
    milestone: str
    task_id: str
    plan_revision: int
    plan_digest: str
    evidence_digest: str
    snapshot_tree_digest: str | None
    risk_level: str
    policy_version: str
    verdict: str
    findings: tuple[dict, ...]
    reviewed_at: datetime
    key_id: str
    payload_digest: str

def canonical_json(payload):
    try: return json.dumps(payload, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("utf-8", "strict")
    except (TypeError, ValueError, UnicodeEncodeError) as e: raise MilestoneReviewError("payload is not canonicalizable") from e

def _pairs(pairs):
    d={}
    for k,v in pairs:
        if k in d: raise MilestoneReviewError("duplicate JSON key")
        d[k]=v
    return d

def validate_payload(p):
    if type(p) is not dict or set(p) != FIELDS: raise MilestoneReviewError("wrong payload fields")
    if type(p["schema_version"]) is not int or p["schema_version"] != 1 or p["signature_algorithm"] != "Ed25519": raise MilestoneReviewError("unsupported schema")
    for k in ("key_id","review_id","reviewer_id","reviewer_provider","task_id","policy_version"):
        if type(p[k]) is not str or not p[k] or len(p[k]) > 256 or not p[k].strip(): raise MilestoneReviewError("invalid identity/text field")
    if type(p["plan_revision"]) is not int or p["plan_revision"] < 0: raise MilestoneReviewError("invalid revision")
    for k in ("plan_digest","evidence_digest"):
        if type(p[k]) is not str or not _HEX.fullmatch(p[k]): raise MilestoneReviewError("invalid digest")
    if p["snapshot_tree_digest"] is not None and (type(p["snapshot_tree_digest"]) is not str or not _HEX.fullmatch(p["snapshot_tree_digest"])): raise MilestoneReviewError("invalid snapshot digest")
    if p["milestone"] not in ("plan_review","result_review") or p["risk_level"] not in ("low","medium","high","critical"): raise MilestoneReviewError("invalid milestone/risk")
    verdicts={"plan_review":{"approve","reject","needs_changes"},"result_review":{"pass","implement_fix","replan"}}
    if type(p["verdict"]) is not str or p["verdict"] not in verdicts[p["milestone"]]: raise MilestoneReviewError("invalid verdict")
    fs=p["findings"]
    if type(fs) is not list or len(fs)>20: raise MilestoneReviewError("invalid findings")
    for f in fs:
        if type(f) is not dict or set(f)!={"severity","code","message"} or f["severity"] not in ("info","minor","major","blocker") or type(f["severity"]) is not str: raise MilestoneReviewError("invalid finding")
        if type(f["code"]) is not str or not 1<=len(f["code"])<=64 or not re.fullmatch(r"[a-z0-9]+(?:_[a-z0-9]+)*",f["code"]): raise MilestoneReviewError("invalid finding code")
        if type(f["message"]) is not str or len(f["message"])>500: raise MilestoneReviewError("invalid finding message")
    if p["verdict"] in ("approve","pass") and any(f["severity"] in ("major","blocker") for f in fs): raise MilestoneReviewError("approving verdict contradicts finding")
    if type(p["reviewed_at"]) is not str or not _STAMP.fullmatch(p["reviewed_at"]): raise MilestoneReviewError("invalid timestamp")
    try: return datetime.strptime(p["reviewed_at"],"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as e: raise MilestoneReviewError("invalid timestamp") from e

def verify_signed_milestone_review(evidence, key_record, *, now, timing_policy=None):
    if type(evidence) is not SignedMilestoneReview or type(key_record) is not ReviewerPublicKey: raise MilestoneReviewError("trusted signed evidence and key required")
    if type(evidence.canonical_payload) is not bytes or type(evidence.signature) is not bytes: raise MilestoneReviewError("payload/signature must be bytes")
    if not isinstance(now,datetime) or now.tzinfo is None or now.utcoffset()!=timedelta(0): raise MilestoneReviewError("UTC now required")
    try: p=json.loads(evidence.canonical_payload.decode("utf-8"),object_pairs_hook=_pairs,parse_constant=lambda _: (_ for _ in ()).throw(MilestoneReviewError("invalid constant")))
    except Exception as e: raise MilestoneReviewError("invalid payload JSON") from e
    stamp=validate_payload(p)
    if canonical_json(p)!=evidence.canonical_payload: raise MilestoneReviewError("noncanonical payload")
    if key_record.enabled is not True or key_record.revoked is not False or (p["key_id"],p["reviewer_id"],p["reviewer_provider"])!=(key_record.key_id,key_record.reviewer_id,key_record.reviewer_provider): raise MilestoneReviewError("key disabled, revoked or identity mismatch")
    now=now.astimezone(timezone.utc)
    tp=AUTHORIZATION_TIMING_V1 if timing_policy is None else timing_policy
    if type(tp) is not AuthorizationTimingPolicy or stamp>now or now-stamp>timedelta(seconds=tp.max_review_age_seconds): raise MilestoneReviewError("stale/future evidence")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(key_record.public_key).verify(evidence.signature,DOMAIN_PREFIX+evidence.canonical_payload)
    except Exception as e: raise MilestoneReviewError("signature verification failed") from e
    return VerifiedMilestoneReview(p["review_id"],p["reviewer_id"],p["reviewer_provider"],p["milestone"],p["task_id"],p["plan_revision"],p["plan_digest"],p["evidence_digest"],p["snapshot_tree_digest"],p["risk_level"],p["policy_version"],p["verdict"],tuple(p["findings"]),stamp,p["key_id"],hashlib.sha256(evidence.canonical_payload).hexdigest())
