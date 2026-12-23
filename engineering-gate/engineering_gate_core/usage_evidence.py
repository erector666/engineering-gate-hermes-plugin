"""Strict signed provider usage/model reports."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib, json, math, re
from .review_evidence import canonical_json
from .signed_authorization import ReviewerPublicKey

DOMAIN_PREFIX=b"engineering-gate:model-usage:v1\0"
FIELDS=frozenset(('schema_version','signature_algorithm','key_id','task_id','plan_revision','plan_digest','review_id','provider_id','model_id','request_count','tokens','cost_usd','token_measurement','cost_measurement','measured_at'))
_HEX=re.compile(r'[0-9a-f]{64}\Z'); _STAMP=re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\Z')
@dataclass(frozen=True)
class SignedUsageReport:
    canonical_payload: bytes
    signature: bytes
def validate_usage_payload(p):
    if type(p)is not dict or set(p)!=FIELDS: raise ValueError('usage report fields invalid')
    if type(p['schema_version'])is not int or p['schema_version']!=1 or p['signature_algorithm']!='Ed25519': raise ValueError('usage schema invalid')
    for k in ('key_id','task_id','review_id','provider_id','model_id'):
        if type(p[k])is not str or not p[k] or len(p[k])>256 or not p[k].strip(): raise ValueError('usage identity invalid')
    if type(p['plan_revision'])is not int or p['plan_revision']<0 or type(p['plan_digest'])is not str or not _HEX.fullmatch(p['plan_digest']): raise ValueError('usage binding invalid')
    if type(p['request_count']) is not int or p['request_count'] < 0: raise ValueError('usage request count invalid')
    if p['tokens'] is not None and (type(p['tokens'])is not int or p['tokens']<0): raise ValueError('usage tokens invalid')
    if p['cost_usd'] is not None and (type(p['cost_usd']) not in (int,float) or not math.isfinite(p['cost_usd']) or p['cost_usd']<0): raise ValueError('usage cost invalid')
    for k in ('token_measurement','cost_measurement'):
        if p[k] not in ('measured','estimated','unavailable'): raise ValueError('usage measurement invalid')
    if (p['tokens'] is None)!=(p['token_measurement']=='unavailable') or (p['cost_usd'] is None)!=(p['cost_measurement']=='unavailable'): raise ValueError('usage value/measurement mismatch')
    if type(p['measured_at'])is not str or not _STAMP.fullmatch(p['measured_at']): raise ValueError('usage timestamp invalid')
    try: return datetime.strptime(p['measured_at'],'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    except ValueError as e: raise ValueError('usage timestamp invalid') from e
def verify_signed_usage_report(report,key_record,*,now,task_id=None,plan_revision=None,plan_digest=None,review_id=None):
    if type(report)is not SignedUsageReport or type(key_record)is not ReviewerPublicKey: raise ValueError('signed report and reviewer key required')
    p=json.loads(report.canonical_payload.decode('utf8'),object_pairs_hook=lambda pairs: _unique(pairs))
    stamp=validate_usage_payload(p)
    if canonical_json(p)!=report.canonical_payload: raise ValueError('usage report is not canonical')
    if key_record.enabled is not True or key_record.revoked is not False or p['key_id']!=key_record.key_id: raise ValueError('usage key disabled/revoked/mismatched')
    if now.tzinfo is None or now.utcoffset()!=timedelta(0) or stamp>now or (now-stamp).total_seconds()>900: raise ValueError('usage report expired or future dated')
    for k,v in (('task_id',task_id),('plan_revision',plan_revision),('plan_digest',plan_digest),('review_id',review_id)):
        if v is not None and p[k]!=v: raise ValueError('usage binding mismatch')
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    Ed25519PublicKey.from_public_bytes(key_record.public_key).verify(report.signature,DOMAIN_PREFIX+report.canonical_payload)
    return p
def _unique(pairs):
    d={}
    for k,v in pairs:
        if k in d: raise ValueError('duplicate JSON field')
        d[k]=v
    return d
