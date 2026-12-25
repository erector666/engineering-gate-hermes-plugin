"""Deterministic operational budgets and signed escalation attestations."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib, json
try:
    from engineering_gate_core.governance_policy import RiskLevel
except ImportError:
    from ..engineering_gate_core.governance_policy import RiskLevel

@dataclass(frozen=True)
class TaskBudget:
    max_correction_attempts:int=3
    max_wall_seconds:int=3600
    max_model_calls:int=100
    max_tokens:int=200000
    max_cost_usd:float=10.0
    max_no_progress:int=2
    max_review_failures:int=3
    def __post_init__(self):
        for n in ('max_correction_attempts','max_wall_seconds','max_model_calls','max_tokens','max_no_progress','max_review_failures'):
            v=getattr(self,n)
            if type(v) is not int or v<1: raise ValueError(f'{n} must be a positive integer')
        if type(self.max_cost_usd) not in (int,float) or isinstance(self.max_cost_usd,bool) or not 0<self.max_cost_usd<1e9: raise ValueError('max_cost_usd must be positive and finite')

@dataclass(frozen=True)
class OperationalPolicy:
    version:str='operations-v1'
    budgets:tuple[tuple[RiskLevel,TaskBudget],...]=tuple((r,TaskBudget()) for r in RiskLevel)
    required_escalation_after:int=2
    def __post_init__(self):
        if type(self.version)is not str or not self.version.strip(): raise ValueError('policy version required')
        if type(self.budgets)is not tuple or {r for r,_ in self.budgets}!=set(RiskLevel) or len(self.budgets)!=len(RiskLevel) or any(type(r)is not RiskLevel or type(b)is not TaskBudget for r,b in self.budgets): raise ValueError('budgets must define each risk exactly once')
        if type(self.required_escalation_after)is not int or self.required_escalation_after<1: raise ValueError('invalid escalation threshold')
    def budget_for(self,risk):
        if type(risk)is not RiskLevel: raise ValueError('trusted risk required')
        return dict(self.budgets)[risk]

def canonical_fingerprint(value): return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
def failure_fingerprint(kind,binding,findings,verification=None): return canonical_fingerprint({'kind':kind,'binding':binding,'findings':findings,'verification':verification})
def result_review_correction_fingerprint(binding,verdict,findings,verification_evidence): return failure_fingerprint('result_review',binding,{'verdict':verdict,'findings':findings},canonical_fingerprint(verification_evidence))
def plan_review_failure_fingerprint(binding,findings): return failure_fingerprint('plan_review',binding,findings)

ATTESTATION_FIELDS=frozenset({'schema_version','signature_algorithm','key_id','attestation_id','task_id','plan_revision','plan_digest','provider_id','model_id','capability','observed_by','issued_at','expires_at'})
ATTESTATION_DOMAIN=b'engineering-gate:model-escalation-attestation:v1\0'
def verify_model_attestation(attestation,signature,key_registry,*,task_id,plan_revision,plan_digest,now=None,required_capability='model_escalation'):
    """Verify canonical Ed25519 evidence against an enabled, unrevoked key entry."""
    if type(attestation)is not dict or set(attestation)!=ATTESTATION_FIELDS or attestation.get('schema_version')!=1 or attestation.get('signature_algorithm')!='Ed25519': return False
    if (attestation['task_id'],attestation['plan_revision'],attestation['plan_digest'])!=(task_id,plan_revision,plan_digest) or attestation['capability']!=required_capability:return False
    try:
        issued=datetime.fromisoformat(attestation['issued_at'].replace('Z','+00:00')); expires=datetime.fromisoformat(attestation['expires_at'].replace('Z','+00:00')); now=now or datetime.now(timezone.utc)
        if issued.tzinfo is None or expires.tzinfo is None or issued>now or expires<=now or (now-issued).total_seconds()>3600 or expires<=issued:return False
        entry=key_registry(attestation['key_id']) if callable(key_registry) else key_registry.get(attestation['key_id'])
        if not entry or getattr(entry,'revoked',False) or getattr(entry,'disabled',False) or getattr(entry,'enabled',True) is False: return False
        public=getattr(entry,'public_key',entry)
        if isinstance(public,str): public=bytes.fromhex(public)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        sig=bytes.fromhex(signature) if isinstance(signature,str) else signature
        canonical=json.dumps(attestation,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
        Ed25519PublicKey.from_public_bytes(public).verify(sig,ATTESTATION_DOMAIN+canonical)
        return True
    except Exception:return False
