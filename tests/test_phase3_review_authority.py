from dataclasses import replace
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))

from engineering_gate_core.models import (
    AcceptanceCriterion, ApprovalConsumption, ApprovalReceipt, ApprovalRequest,
    ExecutionPermit, MutationScope, NormalizedOperation, OperationKind, Plan,
    RequesterIdentity, Task, TaskState, TaskStateRecord,
)
from engineering_gate_core.policy import PolicyAction, authorize_invocation
from engineering_gate_core.workflow import canonical_plan_digest, capture_workspace_identity
from engineering_gate_core.workflow import Event, new_task
from engineering_gate_core.state_store import StateStore
from engineering_gate_daemon.approval_store import ApprovalStore
from engineering_gate_daemon.config import DaemonConfig, DEFAULT_POLICY
from engineering_gate_daemon.paths import DaemonPaths
from engineering_gate_daemon.service import Daemon


def _state(tmp_path, consumption=None):
    root = tmp_path.resolve()
    op = NormalizedOperation(OperationKind.WRITE, "approved.txt", "write")
    plan = Plan("write", (op,), (AcceptanceCriterion("a", "done", "verify"),), ("verify",),
                workspace_root=str(root), workspace_identity=capture_workspace_identity(str(root)))
    digest = canonical_plan_digest(plan)
    task = Task("task", "write", RequesterIdentity("requester"))
    request = ApprovalRequest(task.task_id, 2, digest, "request")
    state = TaskStateRecord(task, TaskState.IMPLEMENTING, 2, (), plan=plan, plan_digest=digest,
        approval_request=request, approval=ApprovalReceipt("request", task.task_id, 2, digest, task.requester, True),
        permit=ExecutionPermit(task.task_id, 2, digest, MutationScope((op,))))
    if consumption is not None:
        state = replace(state, approval_consumption=consumption)
    return state, op


def test_approved_without_consumption_cannot_authorize(tmp_path):
    state, op = _state(tmp_path)
    assert authorize_invocation(state, op, tmp_path).action is PolicyAction.BLOCK


@pytest.mark.parametrize("kind,artifact_id", [("receipt", "wrong-receipt"), ("waiver", "wrong-waiver")])
def test_consumption_must_bind_current_task_revision_digest_and_request(tmp_path, kind, artifact_id):
    state, op = _state(tmp_path, ApprovalConsumption(kind, artifact_id, "other", 2,
                                                       "0" * 64, "wrong-request"))
    assert authorize_invocation(state, op, tmp_path).action is PolicyAction.BLOCK


def test_valid_consumption_and_exact_fresh_permit_authorize_only_planned_operation(tmp_path):
    state, op = _state(tmp_path)
    consumption = ApprovalConsumption("receipt", "receipt-1", state.task_id, state.revision,
                                      state.plan_digest, state.approval_request.request_id)
    state = replace(state, approval_consumption=consumption)
    assert authorize_invocation(state, op, tmp_path).action is PolicyAction.ALLOW
    other = NormalizedOperation(OperationKind.WRITE, "other.txt", "other")
    assert authorize_invocation(state, other, tmp_path).action is PolicyAction.BLOCK
    stale = replace(state, approval_consumption=replace(consumption, revision=1))
    assert authorize_invocation(stale, op, tmp_path).action is PolicyAction.BLOCK


def test_restart_reconciles_durable_receipt_after_lifecycle_write_crash(tmp_path, monkeypatch):
    paths = DaemonPaths(tmp_path / "data", tmp_path / "run")
    paths.data_dir.mkdir(mode=0o700)
    paths.socket_dir.mkdir(mode=0o710)
    (tmp_path / "workspace").mkdir()
    store = StateStore(paths.state)
    approvals = ApprovalStore(paths)
    task_id = "crash-task"
    store.create(new_task(task_id, "change", RequesterIdentity("requester")))
    store.transition(task_id, Event.INSPECTION_RECORDED, __import__("engineering_gate_core.models", fromlist=["InspectionEvidenceRef"]).InspectionEvidenceRef("inspection", "ok"))
    store.transition(task_id, Event.ANALYSIS_RECORDED, __import__("engineering_gate_core.models", fromlist=["Evidence"]).Evidence("analysis", "ok"))
    plan = Plan("change", (NormalizedOperation(OperationKind.READ, "file.txt", "inspect"),),
                (AcceptanceCriterion("a", "done", "verify"),), ("verify",),
                workspace_root=str((tmp_path / "workspace").resolve()),
                workspace_identity=capture_workspace_identity(str((tmp_path / "workspace").resolve())))
    store.transition(task_id, Event.PLAN_RECORDED, plan)
    store.transition(task_id, Event.BLAST_RADIUS_RECORDED, __import__("engineering_gate_core.models", fromlist=["Evidence"]).Evidence("blast", "low"))
    store.transition(task_id, Event.PLAN_REVIEW_PASSED, __import__("engineering_gate_core.models", fromlist=["PlanReview", "ReviewVerdict"]).PlanReview(__import__("engineering_gate_core.models", fromlist=["ReviewVerdict"]).ReviewVerdict.APPROVED))
    pending = store.load(task_id)
    store.transition(task_id, Event.APPROVAL_REQUESTED,
                     ApprovalRequest(pending.task_id, pending.revision, pending.plan_digest, "crash-request"))
    pending = store.load(task_id)
    approvals.create_receipt(task_id=task_id, plan_revision=int(pending.revision), plan_digest=str(pending.plan_digest),
        approval_request_id=pending.approval_request.request_id, approver_uid=100, approver_gid=100,
        policy_version=DEFAULT_POLICY.policy_version, decision="approve", ttl_seconds=300)

    daemon = Daemon(paths)
    daemon.store, daemon.approvals = store, approvals
    daemon.config = DaemonConfig(1, frozenset(), frozenset(), DEFAULT_POLICY)
    monkeypatch.setattr(store, "record_approval", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("simulated crash")))
    daemon._reconcile_approval_artifacts()
    assert store.load(task_id).state is TaskState.AWAITING_APPROVAL
    monkeypatch.undo()

    restarted = Daemon(paths)
    restarted.store, restarted.approvals = StateStore(paths.state), ApprovalStore(paths)
    restarted.config = DaemonConfig(1, frozenset(), frozenset(), DEFAULT_POLICY)
    restarted._reconcile_approval_artifacts()
    assert restarted.store.load(task_id).state is TaskState.APPROVED
    assert restarted.store.load(task_id).approval_consumption is None
    receipt = restarted.approvals.list_receipts(task_id)[0]
    restarted.approvals.consume_receipt(receipt_id=receipt["receipt_id"], task_id=task_id,
        plan_revision=receipt["plan_revision"], plan_digest=receipt["plan_digest"],
        approval_request_id=receipt["approval_request_id"])
    after_consume_crash = Daemon(paths)
    after_consume_crash.store, after_consume_crash.approvals = StateStore(paths.state), ApprovalStore(paths)
    after_consume_crash.config = DaemonConfig(1, frozenset(), frozenset(), DEFAULT_POLICY)
    after_consume_crash._reconcile_approval_artifacts()
    binding = after_consume_crash.store.load(task_id).approval_consumption
    assert binding is not None and binding.kind == "receipt" and binding.artifact_id == receipt["receipt_id"]
