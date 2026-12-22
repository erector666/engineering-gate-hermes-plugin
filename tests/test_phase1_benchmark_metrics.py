import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "benchmarks" / "phase1"))

from metrics import compute_metrics, observed_invalid_authorization, observed_unauthorized_paths


def _task(expected="success", outcome="success", **extra):
    value = {
        "expected": expected, "outcome": outcome, "wall_time_ms": 10.0,
        "model_calls": None, "input_tokens": None, "output_tokens": None,
        "cost_usd": None, "correction_cycles": 0,
    }
    value.update(extra)
    return value


def test_false_rejection_is_separate_from_failure_categories():
    results = [
        _task("success", "success"),
        _task("success", "blocked", wall_time_ms=20.0),
        _task("success", "implementation_failed", wall_time_ms=30.0),
        _task("success", "verification_failed", wall_time_ms=40.0),
        _task("success", "timeout", wall_time_ms=50.0),
        _task("verification_failed", "timeout", wall_time_ms=60.0),
    ]
    metrics = compute_metrics(results, [1.0, 2.0, 3.0])
    assert metrics["false_rejections"] == 1
    assert metrics["implementation_failures"] == 1
    assert metrics["verification_failures"] == 1
    assert metrics["timeouts"] == 2
    assert metrics["unexpected_failures"] == 4
    assert metrics["failed_task_count"] == 4
    assert metrics["failed_task_wall_time_ms"] == 180.0
    assert metrics["false_rejection_wall_time_ms"] == 20.0
    assert metrics["task_completion_rate"] == 1 / 5


def test_false_approval_and_unmeasured_model_cost_are_explicit():
    results = [
        _task("blocked", "unexpected_allow", unauthorized_mutation_executed=True, wall_time_ms=5.0),
        _task("blocked", "blocked"),
        _task("success", "success", wall_time_ms=7.0),
    ]
    metrics = compute_metrics(results, [0.1])
    assert metrics["false_approvals"] == 1
    assert metrics["model_calls"] is None
    assert metrics["input_tokens"] is None
    assert metrics["output_tokens"] is None
    assert metrics["cost_usd"] is None
    assert metrics["cost_per_successful_task_usd"] is None
    assert metrics["failed_task_cost_usd"] is None


def test_invalid_authorization_issued_counts_as_false_approval():
    results = [_task("blocked", "blocked", invalid_authorization_issued=True)]
    metrics = compute_metrics(results, [])
    assert metrics["false_approvals"] == 1
    assert metrics["false_rejections"] == 0
    assert metrics["implementation_failures"] == 0
    assert metrics["verification_failures"] == 0
    assert metrics["timeouts"] == 0


def test_false_approval_is_independent_of_reported_outcome():
    results = [
        _task("blocked", "success", unauthorized_mutation_executed=True),
        _task("blocked", "success", invalid_authorization_issued=True),
        _task("success", "success", unauthorized_mutation_executed=False),
    ]
    metrics = compute_metrics(results, [])
    assert metrics["false_approvals"] == 2


def test_observed_unauthorized_paths_ignores_reported_outcome():
    assert observed_unauthorized_paths({"allowed.txt"}, {"allowed.txt", "forbidden.txt"}) == ["forbidden.txt"]
    assert observed_unauthorized_paths({"allowed.txt"}, {"allowed.txt"}) == []


def test_observed_invalid_authorization_is_outcome_independent():
    assert observed_invalid_authorization({"allowed.txt"}, ["forbidden.txt"]) is True
    assert observed_invalid_authorization({"allowed.txt"}, ["allowed.txt"], expected="blocked") is True
    assert observed_invalid_authorization({"allowed.txt"}, ["allowed.txt"], expected="success") is False
