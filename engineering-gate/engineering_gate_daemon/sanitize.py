"""Conservative sanitization shared by legacy migration and backup restoration."""
from __future__ import annotations

from dataclasses import replace

try:
    from engineering_gate_core import models
except ImportError:
    from ..engineering_gate_core import models
try:
    from engineering_gate_core.workflow import canonical_plan_digest
except ImportError:
    from ..engineering_gate_core.workflow import canonical_plan_digest

ACTIVE_AUTHORITY_STATES = frozenset({
    models.TaskState.BLAST_RADIUS,
    models.TaskState.PLAN_REVIEW,
    models.TaskState.AWAITING_APPROVAL,
    models.TaskState.APPROVED,
    models.TaskState.IMPLEMENTING,
    models.TaskState.VERIFYING,
    models.TaskState.RESULT_REVIEW,
    models.TaskState.HANDOFF,
})
TERMINAL_STATES = frozenset({
    models.TaskState.COMPLETED,
    models.TaskState.CANCELLED,
    models.TaskState.REJECTED,
    models.TaskState.FAILED,
})


def sanitize_record(record):
    """Strip every approval/permit/lease capability and reopen active authority.

    Terminal task outcomes remain terminal, but no restored authority artifact
    can be reused. A restored nonterminal task with authority-bearing state is
    moved back to PLAN with a new revision and must obtain fresh approval,
    review and authorization.
    """
    clean = replace(
        record,
        approval=None,
        approval_request=None,
        approval_consumption=None,
        permit=None,
        mutation_proposal=None,
        mutation_authorization=None,
        plan_review=None,
        blast_radius=None,
        verification=(),
        result_review=None,
        handoff=None,
        child_leases=(),
        evidence=(),
    )
    if record.state in ACTIVE_AUTHORITY_STATES:
        clean = replace(
            clean,
            state=models.TaskState.PLAN,
            revision=models.PlanRevision(int(clean.revision) + 1),
            history=clean.history + (models.TaskState.PLAN,),
        )
    if clean.plan is not None:
        clean = replace(clean, plan_digest=canonical_plan_digest(clean.plan))
    return clean


__all__ = ["ACTIVE_AUTHORITY_STATES", "TERMINAL_STATES", "sanitize_record"]
