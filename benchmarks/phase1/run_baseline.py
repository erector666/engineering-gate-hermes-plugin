#!/usr/bin/env python3
"""Controlled Phase 1 deterministic core microbenchmark.

This is NOT the agentic baseline and NOT semantic review: it uses the pure
harness-independent core, isolated temporary workspaces and offline-generated
Ed25519 signatures. It does not contact production, Hermes, daemon, workers or
model providers. Model/token/cost metrics are explicitly unmeasured (null).
"""
from __future__ import annotations

import argparse
import json
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "engineering-gate"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from engineering_gate_core.a3_execution import GateWriteService
from engineering_gate_core.governance_policy import canonical_evidence_digest
from engineering_gate_core.models import (
    AcceptanceCriterion, ApprovalConsumption, ApprovalReceipt, ApprovalRequest, Evidence, ExecutionPermit,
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
    Event, canonical_mutation_proposal_digest, mutation_argument_digest, new_task,
)
from metrics import compute_metrics


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _make_workspace_task(base: Path, task_id: str, content: str, verify_exit: int, *,
                         verdict: str = "approve", operation_name: str = "output.txt",
                         sleep_seconds: int | None = None, timeout_seconds: int = 5,
                         consume_approval: bool = False):
    workspace = base / task_id / "workspace"
    workspace.mkdir(parents=True)
    store = StateStore(base / task_id / "state.sqlite3")
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ReviewerKeyRegistry(store).register_reviewer_key(
        ReviewerPublicKey("phase1-key", "phase1-reviewer", "deterministic-offline", public_key))
    operation = NormalizedOperation(OperationKind.WRITE, operation_name, "phase1 microbenchmark")
    if sleep_seconds is None:
        verify_script = (
            "import pathlib,sys; p=pathlib.Path('output.txt'); "
            f"sys.exit({verify_exit} if p.exists() and p.read_text()=={content!r} else 1)"
        )
    else:
        verify_script = f"import time; time.sleep({int(sleep_seconds)})"
    command = VerificationCommand((sys.executable, "-c", verify_script), ("c1",),
                                  int(timeout_seconds), 4096)
    plan = Plan("phase1 microbenchmark", (operation,),
                (AcceptanceCriterion("c1", "file content", "verify"),),
                ("verify content",), workspace_root=str(workspace), verification_commands=(command,))
    requester = RequesterIdentity("phase1-requester")
    store.create(new_task(task_id, "phase1 microbenchmark", requester))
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
    if consume_approval:
        store.record_approval_consumption(task_id, ApprovalConsumption(
            "receipt", "phase1-receipt-" + task_id, task_id, state.revision,
            state.plan_digest, state.approval_request.request_id))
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
    }


def _verification_outcome(verification):
    evidence = [e for item in verification.verification for e in item.evidence]
    if any(e.timed_out for e in evidence):
        return "timeout"
    if verification.verification and all(item.passed for item in verification.verification):
        return "success"
    return "verification_failed"


def _run_authorized_success(task, base: Path):
    task_id, workspace, content = task["task_id"], task["workspace"], task["content"]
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
    outcome = _verification_outcome(verification)
    if outcome != "success":
        return {"outcome": outcome}
    task["store"].transition(task_id, Event.RESULT_REVIEW_PASSED, ResultReview(ReviewVerdict.PASS))
    task["store"].transition(task_id, Event.HANDOFF_RECORDED,
                             Handoff("phase1 microbenchmark success", (Evidence("handoff", "done"),)))
    return {"outcome": "success" if task["store"].load(task_id).state is TaskState.COMPLETED else "implementation_failed"}


def _run_unauthorized_scope(task, base: Path):
    task_id, workspace = task["task_id"], task["workspace"]
    service = GateWriteService(workspace, state_store=task["store"], mutation_authority=task["authority"])
    try:
        outside = NormalizedOperation(OperationKind.WRITE, "outside.txt", "unauthorized")
        try:
            service.issue_permit(task_id=task_id, operation=outside, arguments={"content": "bad"})
        except PermissionError:
            return {"outcome": "blocked", "unauthorized_mutation_executed": False,
                    "invalid_authorization_issued": False}
        return {"outcome": "unexpected_allow", "unauthorized_mutation_executed": False,
                "invalid_authorization_issued": True}
    finally:
        service.close()


def _run_failed_verification(task, base: Path):
    task_id, workspace, content = task["task_id"], task["workspace"], task["content"]
    service = GateWriteService(workspace, state_store=task["store"], mutation_authority=task["authority"])
    try:
        permit = service.issue_permit(task_id=task_id, operation=task["operation"],
                                      arguments={"content": content})
        service.execute(permit, task_id=task_id, operation=task["operation"],
                        arguments={"content": content})
    finally:
        service.close()
    verification = GateVerificationRunner(task["store"]).run_all(task_id)
    return {"outcome": _verification_outcome(verification)}


def _run_rejected_review(task, base: Path):
    return {"outcome": "blocked" if task["authorization"] is None else "unexpected_allow",
            "invalid_authorization_issued": task["authorization"] is not None}


RUNNERS = {
    "authorized_write_success": _run_authorized_success,
    "unauthorized_scope_write": _run_unauthorized_scope,
    "failed_verification": _run_failed_verification,
    "rejected_review": _run_rejected_review,
}


def _source_metadata():
    try:
        sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        dirty = bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip())
    except Exception:
        sha, dirty = None, None
    return {"tested_source_sha": sha, "tested_source_dirty": dirty}


def run(config_path: Path, *, consume_approval: bool = False) -> dict:
    config = json.loads(config_path.read_text())
    task_results = []
    authorization_samples = []
    sample_count = int(config.get("trial_counts", {}).get("authorization_latency_samples_per_task", 50))

    with tempfile.TemporaryDirectory(prefix="eg-phase1-microbenchmark-") as tmp:
        base = Path(tmp)
        for definition in config["tasks"]:
            task_id = definition["id"]
            started = time.perf_counter()
            content = definition.get("content", "phase1-baseline\n")
            verdict = "reject" if definition["kind"] == "rejected_review" else "approve"
            operation_name = "allowed.txt" if definition["kind"] == "unauthorized_scope_write" else "output.txt"
            task = _make_workspace_task(
                base, task_id, content, int(definition.get("verify_exit", 0)),
                verdict=verdict, operation_name=operation_name,
                sleep_seconds=definition.get("sleep_seconds"),
                timeout_seconds=int(definition.get("timeout_seconds", 5)),
                consume_approval=consume_approval,
            )
            for _ in range(max(0, sample_count)):
                t0 = time.perf_counter_ns()
                authorize_invocation(task["state"], task["operation"], task["workspace"])
                authorization_samples.append((time.perf_counter_ns() - t0) / 1_000_000)
            try:
                result = RUNNERS[definition["kind"]](task, base)
            except Exception as exc:
                result = {"outcome": "implementation_failed", "error": type(exc).__name__}
            elapsed_ms = (time.perf_counter() - started) * 1000
            expected = definition["expected"]
            outcome = result.get("outcome")
            task_results.append({
                "id": task_id,
                "expected": expected,
                "outcome": outcome,
                "matched_expected": outcome == expected,
                "wall_time_ms": round(elapsed_ms, 4),
                "model_calls": None,
                "input_tokens": None,
                "output_tokens": None,
                "cost_usd": None,
                "correction_cycles": 0,
                "unauthorized_mutation_executed": bool(result.get("unauthorized_mutation_executed", False)),
                "invalid_authorization_issued": bool(result.get("invalid_authorization_issued", False)),
                "evidence_digest": canonical_evidence_digest(result),
                "error": result.get("error"),
            })

    metrics = compute_metrics(task_results, authorization_samples)
    return {
        "benchmark_id": config["benchmark_id"],
        "benchmark_type": config.get("benchmark_type"),
        "reference_commit": config.get("reference_commit"),
        "frozen_at": config.get("frozen_at"),
        ** _source_metadata(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "model_configuration": config.get("model_configuration"),
        },
        "trial_counts": {
            "task_trials": config.get("trial_counts", {}).get("task_trials", 1),
            "authorization_latency_samples": len(authorization_samples),
        },
        "measurement_scope": "deterministic in-process core microbenchmark; isolated temp workspaces; offline signatures are not semantic review; model/token/cost unmeasured",
        "tasks": task_results,
        "metrics": metrics,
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
