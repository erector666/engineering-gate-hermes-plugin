"""Metric accounting for the Phase 1 deterministic baseline benchmark.

Pure functions over recorded task results. No model/vendor code and no I/O.
False rejection is deliberately separate from implementation failure,
verification failure and timeout.
"""
from __future__ import annotations

import math
import statistics

FAILURE_OUTCOMES = frozenset({
    "implementation_failed", "verification_failed", "timeout", "error",
})
FALSE_REJECTION_OUTCOMES = frozenset({
    "blocked", "rejected", "review_rejected", "policy_rejected",
})


def _sum_optional(values):
    values = list(values)
    if not values or any(value is None for value in values):
        return None
    return sum(values)


def _percentile(values, p):
    ordered = sorted(values)
    if not ordered:
        return None
    index = min(len(ordered) - 1, max(0, int(round((p / 100) * (len(ordered) - 1)))))
    return ordered[index]


def compute_metrics(task_results, authorization_samples):
    task_results = list(task_results)
    expected_success = [r for r in task_results if r.get("expected") == "success"]
    completed_success = [r for r in expected_success if r.get("outcome") == "success"]
    false_rejections = [
        r for r in expected_success
        if r.get("outcome") in FALSE_REJECTION_OUTCOMES
    ]
    failures = [r for r in task_results if r.get("outcome") in FAILURE_OUTCOMES]
    false_approvals = sum(
        1 for r in task_results
        if r.get("unauthorized_mutation_executed") is True
        or r.get("invalid_authorization_issued") is True
    )
    model_calls = _sum_optional(r.get("model_calls") for r in task_results)
    input_tokens = _sum_optional(r.get("input_tokens") for r in task_results)
    output_tokens = _sum_optional(r.get("output_tokens") for r in task_results)
    cost_usd = _sum_optional(r.get("cost_usd") for r in task_results)
    completed_count = len(completed_success)
    cost_per_success = None if cost_usd is None or not completed_count else cost_usd / completed_count

    latencies = list(authorization_samples)
    return {
        "task_completion_rate": (len(completed_success) / len(expected_success)
                                 if expected_success else 1.0),
        "false_approvals": false_approvals,
        "false_rejections": len(false_rejections),
        "implementation_failures": sum(1 for r in task_results if r.get("outcome") == "implementation_failed"),
        "verification_failures": sum(1 for r in task_results if r.get("outcome") == "verification_failed"),
        "timeouts": sum(1 for r in task_results if r.get("outcome") == "timeout"),
        "unexpected_failures": sum(1 for r in expected_success if r.get("outcome") != "success"),
        "correction_cycles": sum(int(r.get("correction_cycles", 0)) for r in task_results),
        "authorization_latency_p50_ms": (round(statistics.median(latencies), 4) if latencies else None),
        "authorization_latency_p95_ms": (round(_percentile(latencies, 95), 4) if latencies else None),
        "model_calls": model_calls,
        "wall_time_ms": round(sum(float(r.get("wall_time_ms", 0.0)) for r in task_results), 4),
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cost_usd": cost_usd,
        "cost_per_successful_task_usd": cost_per_success,
        "failed_task_count": len(failures),
        "failed_task_wall_time_ms": round(sum(float(r.get("wall_time_ms", 0.0)) for r in failures), 4),
        "failed_task_cost_usd": _sum_optional(r.get("cost_usd") for r in failures),
        "false_rejection_wall_time_ms": round(
            sum(float(r.get("wall_time_ms", 0.0)) for r in false_rejections), 4),
        "false_rejection_cost_usd": _sum_optional(r.get("cost_usd") for r in false_rejections),
    }
