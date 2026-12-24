"""Fail-closed plan checks run before a worker permit can be reserved."""
from types import SimpleNamespace
import pytest

from engineering_gate_daemon.service import Daemon
from engineering_gate_core.models import NormalizedOperation, OperationKind, TaskState


class NoPermitLedger:
    def reserve(self, **kwargs):
        raise AssertionError("invalid plan reached permit reservation")


@pytest.mark.parametrize("operations, message", [
    ((NormalizedOperation(OperationKind.WRITE, "out/a.txt"),
      NormalizedOperation(OperationKind.DELETE, "out/b.txt")), "unsupported operation"),
    ((NormalizedOperation(OperationKind.WRITE, "out/a.txt"),
      NormalizedOperation(OperationKind.WRITE, "out/a.txt")), "duplicate or ambiguous"),
])
def test_invalid_write_plan_is_denied_before_permit_or_worker(monkeypatch, operations, message):
    task = SimpleNamespace(
        plan=SimpleNamespace(operations=operations, verification_commands=(), acceptance_criteria=()),
        state=TaskState.APPROVED,
    )
    daemon = object.__new__(Daemon)
    daemon.permits = NoPermitLedger()
    monkeypatch.setattr(daemon, "_require_execution_binding", lambda payload: (task, object()))

    with pytest.raises(PermissionError, match=message):
        daemon._execution_apply_locked({"operation_kind": "write", "target": "out/a.txt", "content": "x"})
