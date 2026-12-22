"""Compatibility exports for the canonical v5 judge validator.

There is one judge schema and one parser. The implementation lives in
``policy.judge``; this module exists only for callers that still import the
historical ``engineering_gate_policy.verdicts`` path.
"""

from policy.judge import (
    Failure,
    JudgeDecision,
    JudgeProviderError,
    JudgeTimeout,
    Risk,
    Verdict,
    evaluate_provider_result,
    is_approving,
    parse_verdict,
    run_judge,
    validate_judge_output,
)

__all__ = [
    "Failure",
    "JudgeDecision",
    "JudgeProviderError",
    "JudgeTimeout",
    "Risk",
    "Verdict",
    "evaluate_provider_result",
    "is_approving",
    "parse_verdict",
    "run_judge",
    "validate_judge_output",
]