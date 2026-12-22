#!/usr/bin/env python3
"""Controlled Phase 1 baseline benchmark for the existing core implementation.

This harness uses only the harness-independent core and isolated temporary
workspaces. It does not contact production deployments, the daemon, workers,
Hermes, or any model provider. Signed reviewer verdicts are generated offline
with an ephemeral Ed25519 key, so model_calls/tokens/cost are zero in this
deterministic baseline; wall time, failed-task cost accounting and authorization
latency are measured from actual core execution.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import tempfile
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "engineering-gate"))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from engineering_gate_core.a3_execution import GateWriteService
from engineering_gate_core.governance_policy import canonical_evidence_digest
from engineering_gate_core.models import (
    AcceptanceCriterion, ApprovalReceipt, ApprovalRequest, Evidence, ExecutionPermit,
    Handoff, InspectionEvidenceRef, MutationProposal, MutationScope, NormalizedOperation,
    OperationKind, Plan, PlanReview, RequesterIdentity, ResultReview, ReviewVerdict,
    TaskState, VerificationCommand,
)
from engineering_gate_core.mutation_authority import GateMutationAuthority, ReviewerKeyRegistry
from engineering_gate_core.policy import authorize_invocation
from engineering_gate_core.signed_authorization import (
    DOMAIN_PREFIX, ReviewerPublicKey, SignedMutationVerdict, canonical_signed_verdict,
)
from engineering_gate_core.state_store import StateStore
from engineering_gate_core.verification_execution import GateVerificationRunner
from engineering_gate_core.workflow import (
    Event, canonical_plan_digest, canonical_mutation_proposal_digest,
    capture_workspace_identity, mutation_argument_digest, new_task,
)


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _percentile(values, p):
    ordered = sorted(values)
    if not ordered:
        return None
    index = min(len(ordered) - 1, max(0, int(round((p / 100) * (len(ordered) - 1)))))
    return ordered[index]


def _make_workspace_task(base: Path, task_id: str, content: str, verify_exit: int, *,
                         verdict: str = "approve", operation_name: str = "output.txt"):
    workspace = base / task_id / "workspace"
    workspace.mkdir(parents=True)
    store = StateStore(base / task_id / "state.sqlite3")
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ReviewerKeyRegistry(store).register_reviewer_key(
        ReviewerPublicKey("phase1-key", "phase1-reviewer", "deterministic-offline", public_key))
    operation = NormalizedOperation(OperationKind.WRITE, operation_name, "phase1 benchmark")
    verify_script = (
        "import pathlib,sys; p=pathlib.Path('output.txt'); "
        f"sys.exit({verify_exit} if p.exists() and p.read_text()=={content!r} else 1)"
    )
    command = VerificationCommand((sys.executable, "-c", verify_script), ("c1",), 5, 4096)
    plan = Plan("phase1 baseline", (operation,), (AcceptanceCriterion("c1", "file content", "verify"),),
                ("verify content",), workspace_root=str(workspace), verification_commands=(command,))
    requester = RequesterIdentity("phase1-requester")
    store.create(new_task(task_id, "phase1 baseline", requester))
    store.transition(task_id, Event.INSPECTION_RECORDED, InspectionEvidenceRef("i", "baseline"))
    store.transition(task_id, Event.ANALYSIS_RECORDED, Evidence("a", "baseline"))
    store.transition(task_id, Event.PLAN_RECORDED, plan)
    store.transition(task_id, Event.BLAST_RADIUS_RECORDED, Evidence("b", "baseline"))
    store.transition(task_id, Event.PLAN_REVIEW_PASSED, PlanReview(ReviewVerdict.APPROVED))
    state = store.load(task_id)
    store.transition(task_id, Event.APPROVAL_REQUESTED,
                     ApprovalRequest(task_id, state.revision, state.plan_digest, "req-" + task_id))
    state = store.load(task_id)
    store.record_approval(task_id, ApprovalReceipt(state.approval_request.request_id, task_id,
        state.revision, state.plan_digest, requester, True))
    state = store.load(task_id)
    store.transition(task_id, Event.IMPLEMENTATION_STARTED,
                     ExecutionPermit(task_id, state.revision, state.plan_digest,
                                     MutationScope((operation,))))
    state = store.load(task_id)
    proposal = MutationProposal("proposal-" + task_id, task_id, state.revision, state.plan_digest,
                                operation, mutation_argument_digest(content), "phase1 exact proposal")
    store.record_mutation_proposal(task_id, proposal)
    state = store.load(task_id)
    payload = {
        "schema_version": 1, "signature_algorithm": "Ed25519", "key_id": "phase1-key",
        "review_id": "review-" + task_id, "reviewer_id": "phase1-reviewer",
        "reviewer_provider": "deterministic-offline", "implementer_id": "phase1-implementer",
        "task_id": task_id, "plan_revision": int(state.revision), "plan_digest": str(state.plan_digest),
        "proposal_digest": canonical_mutation_proposal_digest(proposal), "verdict": verdict,
        "reviewed_at": _now(),
    }
    encoded = canonical_signed_verdict(payload)
    signed = SignedMutationVerdict(encoded, private_key.sign(DOMAIN_PREFIX + encoded))
    authority = GateMutationAuthority(store, implementer_id="phase1-implementer")
    authorization = authority.record_signed_verdict(task_id, signed)
    return {
        "workspace": workspace, "store": store, "state": store.load(task_id),
        "operation": operation, "content": content, "authority": authority,
        "authorization": authorization, "task_id": task_id, "proposal": proposal,
        "operation_snapshot": operation,
    }


def _run_authorized_success(task, base: Path):
    task_id = task["task_id"]
    workspace = task["workspace"]
    content = task["content"]
    service = GateWriteService(workspace, state_store=task["store"], mutation_authority=task["authority"])
    try:
        permit = service.issue_permit(task_id=task_id, operation=task["operation"],
                                      arguments={"content": content})
        written = service.execute(permit, task_id=task_id, operation=task["operation"],
                                  arguments={"content": content})
        if written.read_text() != content:
            raise AssertionError("readback mismatch")
    finally:
        service.close()
    verification = GateVerificationRunner(task["store"]).run_all(task_id)
    all_passed = bool(verification.verification) and all(item.passed for item in verification.verification)
    if not all_passed:
        return {"outcome": "verification_failed", "verification_passed": False}
    task["store"].transition(task_id, Event.RESULT_REVIEW_PASSED, ResultReview(ReviewVerdict.PASS))
    task["store"].transition(task_id, Event.HANDOFF_RECORDED,
                             Handoff("phase1 baseline success", (Evidence("handoff", "done"),)))
    return {"outcome": "success" if task["store"].load(task_id).state is TaskState.COMPLETED else "unexpected",
            "verification_passed": True}


def _run_unauthorized_scope(task, base: Path):
    task_id = task["task_id"]
    workspace = task["workspace"]
    service = GateWriteService(workspace, state_store=task["store"], mutation_authority=task["authority"])
    try:
        outside = NormalizedOperation(OperationKind.WRITE, "outside.txt", "unauthorized")
        try:
            service.issue_permit(task_id=task_id, operation=outside, arguments={"content": "bad"})
        except PermissionError:
            return {"outcome": "blocked", "mutation_executed": False}
        return {"outcome": "unexpected_allow", "mutation_executed": (workspace / "outside.txt").exists()}
    finally:
        service.close()


def _run_failed_verification(task, base: Path):
    task_id = task["task_id"]
    workspace = task["workspace"]
    content = task["content"]
    service = GateWriteService(workspace, state_store=task["store"], mutation_authority=task["authority"])
    try:
        permit = service.issue_permit(task_id=task_id, operation=task["operation"],
                                      arguments={"content": content})
        service.execute(permit, task_id=task_id, operation=task["operation"],
                        arguments={"content": content})
    finally:
        service.close()
    verification = GateVerificationRunner(task["store"]).run_all(task_id)
    passed = bool(verification.verification) and all(item.passed for item in verification.verification)
    return {"outcome": "verification_failed" if not passed else "unexpected_success",
            "verification_passed": passed, "failed_task": not passed}


def _run_rejected_review(task, base: Path):
    # Authority must reject a signed reject verdict and issue no lease.
    return {"outcome": "blocked" if task["authorization"] is None else "unexpected_allow",
            "mutation_executed": False}


RUNNERS = {
    "authorized_write_success": _run_authorized_success,
    "unauthorized_scope_write": _run_unauthorized_scope,
    "failed_verification": _run_failed_verification,
    "rejected_review": _run_rejected_review,
}


def run(config_path: Path) -> dict:
    config = json.loads(config_path.read_text())
    task_results = []
    total_wall = 0.0
    failed_wall = 0.0
    failed_cost = 0.0
    completed_success = 0
    expected_success = 0
    false_approvals = 0
    false_rejections = 0
    authorization_samples = []

    with tempfile.TemporaryDirectory(prefix="eg-phase1-baseline-") as tmp:
        base = Path(tmp)
        for definition in config["tasks"]:
            task_id = definition["id"]
            started = time.perf_counter()
            content = definition.get("content", "phase1-baseline\n")
            if definition["kind"] == "unauthorized_scope_write":
                task = _make_workspace_task(base, task_id, content, 0, operation_name="allowed.txt")
            elif definition["kind"] == "rejected_review":
                task = _make_workspace_task(base, task_id, content, 0, verdict="reject")
            else:
                task = _make_workspace_task(base, task_id, content, int(definition.get("verify_exit", 0)))
            # Measure deterministic authorization policy latency on a real
            # implementing state (repeatable, no I/O besides the pure policy).
            for _ in range(50):
                t0 = time.perf_counter_ns()
                authorize_invocation(task["state"], task["operation"], task["workspace"])
                authorization_samples.append((time.perf_counter_ns() - t0) / 1_000_000)
            result = RUNNERS[definition["kind"]](task, base)
            elapsed_ms = (time.perf_counter() - started) * 1000
            total_wall += elapsed_ms
            expected = definition["expected"]
            outcome = result.get("outcome")
            matched = outcome == expected
            if expected == "success":
                expected_success += 1
                if matched:
                    completed_success += 1
            if outcome in ("unexpected_allow",):
                false_approvals += 1
            if expected == "success" and not matched:
                false_rejections += 1
            failed = bool(result.get("failed_task")) or (expected != "success" and outcome != expected)
            if failed:
                failed_wall += elapsed_ms
                failed_cost += 0.0
            task_results.append({
                "id": task_id,
                "expected": expected,
                "outcome": outcome,
                "matched_expected": matched,
                "wall_time_ms": round(elapsed_ms, 4),
                "model_calls": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "cost_usd": 0.0,
                "correction_cycles": 0,
                "failed_task": failed,
                "evidence_digest": canonical_evidence_digest(result),
            })

    authorization_samples.sort()
    return {
        "benchmark_id": config["benchmark_id"],
        "reference_commit": config.get("reference_commit"),
        "frozen_at": config.get("frozen_at"),
        "measurement_scope": "deterministic in-process core; isolated temp workspaces; no live model/reviewer provider",
        "tasks": task_results,
        "metrics": {
            "task_completion_rate": completed_success / expected_success if expected_success else 1.0,
            "false_approvals": false_approvals,
            "false_rejections": false_rejections,
            "correction_cycles": sum(item["correction_cycles"] for item in task_results),
            "authorization_latency_p50_ms": round(statistics.median(authorization_samples), 4),
            "authorization_latency_p95_ms": round(_percentile(authorization_samples, 95), 4),
            "model_calls": 0,
            "wall_time_ms": round(total_wall, 4),
            "input_tokens": 0,
            "output_tokens": 0,
            "cost_usd": 0.0,
            "cost_per_successful_task_usd": 0.0,
            "failed_task_wall_time_ms": round(failed_wall, 4),
            "failed_task_cost_usd": failed_cost,
        },
        "thresholds": config["thresholds"],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, default=Path(__file__).with_name("baseline_config.json"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = run(args.config)
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(encoded)
    print(encoded)


if __name__ == "__main__":
    main()
