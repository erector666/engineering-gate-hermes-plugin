"""Allowlisted, bounded contract for daemon-side human oversight reads."""
CONTRACT_VERSION = "oversight-read-contract-v1"
DEFAULT_LIMIT = 50
MAX_LIMIT = 100
MAX_OFFSET = 100_000
MAX_SOURCE_ROWS = 10_000
MAX_ITEM_BYTES = 16_384
MAX_TEXT = 512
DENYLISTED_FIELDS = frozenset({"content", "stdout", "stderr", "signature", "private_key", "credential", "canonical_payload", "raw_payload", "payload"})

VIEW_FIELDS = {
    "lifecycle": ("task_id", "objective", "requester_subject", "state", "revision", "plan_digest", "history", "handoff"),
    "approvals": ("kind", "task_id", "request_id", "revision", "plan_digest", "policy_version", "decision", "issued_at", "expires_at", "consumed_at", "approver_id", "artifact_digest", "status", "risk_level"),
    "reviewer_decisions": ("review_id", "task_id", "plan_revision", "plan_digest", "evidence_digest", "snapshot_tree_digest", "milestone", "reviewer_id", "reviewer_provider", "key_id", "signed_evidence_status", "verdict", "findings", "payload_digest", "classification", "risk_level", "policy_version", "reviewed_at"),
    "execution_evidence": ("entry_kind", "task_id", "plan_revision", "plan_digest", "target", "permit_id", "permit_hash", "permit_status", "outcome", "artifact_digest", "audit_outcome", "error_class", "started_at", "completed_at", "created_at", "expires_at", "event_id", "authorization_id"),
    "verification_results": ("task_id", "plan_revision", "plan_digest", "criterion_id", "criterion_ids", "manifest_digest", "snapshot_id", "snapshot_digest", "evidence_digest", "accepted", "test_id", "argv", "exit_code", "timed_out", "skipped", "output_cap", "output_summary", "stdout_digest", "stderr_digest", "reason", "adapter_passed"),
    "budgets": ("task_id", "plan_revision", "plan_digest", "risk", "budget", "usage", "reservations", "measurement_counts", "overruns", "status", "suspended_reason", "as_of"),
    "blocked_operations": ("event_id", "event_type", "reason_code", "actor_id", "task_id", "at", "opaque_id", "outcome", "coverage"),
    "audit_search": ("event_id", "event_type", "reason_code", "task_id", "actor_id", "at", "outcome", "opaque_id", "digest"),
}
FILTERS = {v: frozenset({"state", "decision", "verdict", "outcome", "event", "actor_id", "since", "until"}) for v in VIEW_FIELDS}
FILTERS["audit_search"] = frozenset({"task_id", "event", "actor_id", "since", "until", "outcome"})

def validate_view(view):
    if type(view) is not str or view not in VIEW_FIELDS:
        raise ValueError("unknown oversight view")
    return view

def validate_filter(view, value):
    validate_view(view)
    if value is None: return {}
    if type(value) is not dict or set(value) - FILTERS[view]: raise ValueError("unknown oversight filter")
    out = {}
    for k, v in value.items():
        if type(v) is not str or not v or len(v) > 128 or any(ord(c) < 32 for c in v): raise ValueError("invalid oversight filter value")
        out[k] = v
    return out
