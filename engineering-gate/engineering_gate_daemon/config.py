"""Daemon-owned role map and deterministic human-approval policy."""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path

try:
    from engineering_gate_core.governance_policy import HumanApprovalPolicy, RiskLevel, ReviewMilestonePolicy, EscalationPolicy
except ImportError:
    from ..engineering_gate_core.governance_policy import HumanApprovalPolicy, RiskLevel, ReviewMilestonePolicy, EscalationPolicy
try:
    from engineering_gate_core.operations_policy import OperationalPolicy, TaskBudget
except ImportError:
    from ..engineering_gate_core.operations_policy import OperationalPolicy, TaskBudget

from .paths import current_uid, current_gid, validate_owned_file
from .actor_identity import is_actor_id

CONFIG_VERSION = "engineering-gate-daemon-config-v1"
DEFAULT_POLICY_VERSION = "missing-policy-v0"
DEFAULT_POLICY = HumanApprovalPolicy(DEFAULT_POLICY_VERSION, tuple(RiskLevel), 300)


@dataclass(frozen=True)
class DaemonConfig:
    protocol_version: int
    approver_uids: frozenset[int | str]
    builder_uids: frozenset[int | str]
    policy: HumanApprovalPolicy
    review_policy: ReviewMilestonePolicy = ReviewMilestonePolicy("phase6-review-v1")
    operations_policy: OperationalPolicy = OperationalPolicy()
    escalation_policy: EscalationPolicy = EscalationPolicy("phase7-escalation-v1")
    oversight_uids: frozenset[int | str] = frozenset()

    def role_for_uid(self, uid):
        return self.role_for_actor(uid)

    def role_for_actor(self, actor_id):
        if not is_actor_id(actor_id):
            return None
        if actor_id in self.approver_uids:
            return "approver"
        if actor_id in self.builder_uids:
            return "builder"
        if actor_id in self.oversight_uids:
            return "oversight"
        return None


def _valid_uid(value):
    return type(value) is int and 0 <= value <= 2**32 - 2


def _parse_roles(raw):
    if type(raw) is not dict or not {"approver", "builder"} <= set(raw) or set(raw) - {"approver", "builder", "oversight"}:
        raise ValueError("daemon config roles must contain approval and builder UID lists")
    parsed = {}
    for role in ("approver", "builder", "oversight"):
        values = raw.get(role, [])
        if type(values) is not list or any(not (is_actor_id(value) and (type(value) is str or _valid_uid(value))) for value in values):
            raise ValueError(f"daemon config role {role!r} must contain valid UIDs or Windows SIDs")
        if len(set(values)) != len(values):
            raise ValueError(f"daemon config role {role!r} contains duplicate identities")
        parsed[role] = frozenset(values)
    if (parsed["approver"] & parsed["builder"]) or (parsed["oversight"] & (parsed["approver"] | parsed["builder"])):
        raise ValueError("daemon config role identities must be disjoint")
    return parsed


def _parse_policy(raw):
    if raw is None:
        return DEFAULT_POLICY
    if type(raw) is not dict or set(raw) != {"version", "required_for", "approval_ttl_seconds"}:
        raise ValueError("daemon config approval_policy schema is invalid")
    version = raw["version"]
    required = raw["required_for"]
    ttl = raw["approval_ttl_seconds"]
    if type(required) is not list or any(type(value) is not str for value in required):
        raise ValueError("daemon config required_for must be a list of risk levels")
    try:
        levels = tuple(RiskLevel(value) for value in required)
    except ValueError as exc:
        raise ValueError("daemon config required_for contains an unknown risk level") from exc
    if any(type(value) is not str for value in (version,)) or not version.strip():
        raise ValueError("daemon config policy version is invalid")
    try:
        return HumanApprovalPolicy(version, levels, ttl)
    except (TypeError, ValueError) as exc:
        raise ValueError("daemon config approval policy is invalid") from exc


def load_config(paths):
    path = Path(paths.config)
    if not path.exists() and not path.is_symlink():
        return DaemonConfig(1, frozenset(), frozenset(), DEFAULT_POLICY)
    validate_owned_file(path, uid=current_uid(), gid=current_gid(), mode=0o600,
                        label="daemon config file")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_strict_pairs)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError("daemon config file is malformed") from exc
    allowed={"version", "protocol_version", "roles", "approval_policy", "review_policy", "operations_policy", "escalation_policy"}
    if type(raw) is not dict or not {"version", "protocol_version", "roles", "approval_policy"} <= set(raw) or set(raw)-allowed:
        raise ValueError("daemon config schema is invalid")
    if raw.get("version") != CONFIG_VERSION or raw.get("protocol_version") != 1:
        raise ValueError("daemon config version/protocol is unsupported")
    roles = _parse_roles(raw["roles"])
    policy = _parse_policy(raw["approval_policy"])
    rp=_parse_review_policy(raw.get("review_policy"))
    op=_parse_operations_policy(raw.get("operations_policy"))
    ep=_parse_escalation_policy(raw.get("escalation_policy"))
    return DaemonConfig(1, roles["approver"], roles["builder"], policy, rp, op, ep, roles["oversight"])

def _parse_escalation_policy(raw):
    if raw is None: return EscalationPolicy("phase7-escalation-v1")
    if type(raw)is not dict or set(raw)!={"policy_version","failure_threshold","required_capability","require_independent_observation","on_unavailable"}: raise ValueError('daemon escalation policy schema is invalid')
    try:return EscalationPolicy(**raw)
    except (TypeError,ValueError) as exc:raise ValueError('daemon escalation policy is invalid') from exc

def _parse_operations_policy(raw):
    if raw is None: return OperationalPolicy()
    try:
        if type(raw)is not dict or set(raw)!={"version","budgets","required_escalation_after"}: raise ValueError()
        budgets=[]
        if type(raw['budgets']) is not dict: raise ValueError()
        for risk in RiskLevel:
            item=raw['budgets'][risk.value]
            if type(item)is not dict or set(item)!={"max_correction_attempts","max_wall_seconds","max_model_calls","max_tokens","max_cost_usd","max_no_progress","max_review_failures"}: raise ValueError()
            budgets.append((risk,TaskBudget(**item)))
        if len(raw['budgets'])!=len(budgets): raise ValueError()
        return OperationalPolicy(raw['version'],tuple(budgets),raw['required_escalation_after'])
    except (TypeError,ValueError,KeyError) as exc: raise ValueError("daemon operational policy is invalid") from exc

def _parse_review_policy(raw):
    if raw is None: return ReviewMilestonePolicy("phase6-review-v1")
    if type(raw) is not dict or set(raw)!={"version","semantic_review_required_for","semantic_milestones"}: raise ValueError("daemon config review policy schema is invalid")
    try:
        from engineering_gate_core.governance_policy import ReviewMilestone
        return ReviewMilestonePolicy(raw["version"],tuple(RiskLevel(x) for x in raw["semantic_review_required_for"]),tuple(ReviewMilestone(x) for x in raw["semantic_milestones"]))
    except (TypeError,ValueError,KeyError) as exc: raise ValueError("daemon config review policy is invalid") from exc


def _strict_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate daemon config field")
        result[key] = value
    return result


def config_payload(*, approver_uids=(), builder_uids=(), oversight_uids=(), policy_version=DEFAULT_POLICY_VERSION,
                   required_for=tuple(level.value for level in RiskLevel), approval_ttl_seconds=300,
                   review_policy=None, operations_policy=None, escalation_policy=None):
    payload = {
        "version": CONFIG_VERSION,
        "protocol_version": 1,
        "roles": {
            "approver": list(approver_uids),
            "builder": list(builder_uids),
            "oversight": list(oversight_uids),
        },
        "approval_policy": {
            "version": policy_version,
            "required_for": list(required_for),
            "approval_ttl_seconds": approval_ttl_seconds,
        },
    }
    if review_policy is not None:
        if type(review_policy) is not ReviewMilestonePolicy:
            raise ValueError("review_policy must be ReviewMilestonePolicy")
        payload["review_policy"] = {
            "version": review_policy.policy_version,
            "semantic_review_required_for": [level.value for level in review_policy.semantic_review_required_for],
            "semantic_milestones": [milestone.value for milestone in review_policy.semantic_milestones],
        }
    if operations_policy is not None:
        if type(operations_policy)is not OperationalPolicy: raise ValueError('operations_policy must be OperationalPolicy')
        payload['operations_policy']={'version':operations_policy.version,'required_escalation_after':operations_policy.required_escalation_after,'budgets':{risk.value:budget.__dict__ for risk,budget in operations_policy.budgets}}
    if escalation_policy is not None:
        if type(escalation_policy)is not EscalationPolicy: raise ValueError('escalation_policy must be EscalationPolicy')
        payload['escalation_policy']={name:getattr(escalation_policy,name) for name in ('policy_version','failure_threshold','required_capability','require_independent_observation','on_unavailable')}
    return payload


def write_config(paths, **kwargs):
    validate_owned_dir_parent = paths.data_dir
    if not validate_owned_dir_parent.exists():
        raise FileNotFoundError("daemon data directory does not exist")
    from .paths import validate_owned_dir
    validate_owned_dir(paths.data_dir, uid=current_uid(), gid=current_gid(), mode=0o700,
                       label="daemon data directory")
    payload = json.dumps(config_payload(**kwargs), sort_keys=True, indent=2) + "\n"
    from .paths import ensure_private_file
    ensure_private_file(paths.config, mode=0o600)
    fd = os.open(paths.config, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, payload.encode("utf-8"))
    finally:
        os.close(fd)
    return paths.config


__all__ = [
    "CONFIG_VERSION", "DEFAULT_POLICY_VERSION", "DEFAULT_POLICY", "DaemonConfig",
    "load_config", "config_payload", "write_config",
]
