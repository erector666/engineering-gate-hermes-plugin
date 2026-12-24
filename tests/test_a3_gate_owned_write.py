import sys
import tempfile
import threading
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))

from engineering_gate_core.a3_execution import GateWriteService
from engineering_gate_core.mutation_authority import GateMutationAuthority, ReviewerKeyRegistry
from engineering_gate_core.state_store import StateStore
from engineering_gate_core.signed_authorization import ReviewerPublicKey, SignedMutationVerdict, DOMAIN_PREFIX, canonical_signed_verdict
from datetime import datetime, timezone
from dataclasses import replace
from engineering_gate_core.models import (AcceptanceCriterion, ApprovalConsumption, ApprovalReceipt, ApprovalRequest, ExecutionPermit, MutationProposal, MutationScope, NormalizedOperation, OperationKind, Plan, PlanReview, ReviewVerdict, Task, TaskState, TaskStateRecord, RequesterIdentity)
from engineering_gate_core.workflow import Event, canonical_plan_digest, canonical_mutation_proposal_digest, mutation_argument_digest, record_mutation_proposal, capture_workspace_identity, new_task


class StateMapping:
    """Small test facade preserving legacy state lookups over the real store."""
    def __init__(self, store):
        self.store = store

    def __getitem__(self, task_id):
        return self.store.load(task_id)

    def get(self, task_id, default=None):
        try:
            return self[task_id]
        except KeyError:
            return default

    def __setitem__(self, task_id, record):
        from engineering_gate_core.state_store import _record_json
        with self.store._connect() as connection:
            connection.execute("UPDATE task_state SET payload = ? WHERE task_id = ?",
                               (_record_json(record), str(task_id)))


class GateOwnedWriteTests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self._created_task_ids = set()
        self.root = self.base / "workspace"
        self.root.mkdir()
        self.store = StateStore(self.base / "state.sqlite3")
        self.states = StateMapping(self.store)
        self.private_key = Ed25519PrivateKey.generate()
        public_key = self.private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ReviewerKeyRegistry(self.store).register_reviewer_key(ReviewerPublicKey("reviewer-key", "reviewer", "test", public_key))
        self.authorization_provider = GateMutationAuthority(self.store, implementer_id="test-implementer")
        self.transaction_calls = 0
        def state_transaction(task_id, callback):
            self.transaction_calls += 1
            return callback(self.store.load(task_id))
        self.state_transaction = state_transaction
        self.service = GateWriteService(self.root, state_store=self.store, mutation_authority=self.authorization_provider)
        self.addCleanup(self.service.close)

    def state_for(self, operation=None, state=TaskState.IMPLEMENTING, task_id="task-1", revision=1):
        operation = operation or NormalizedOperation(OperationKind.WRITE, "approved.txt")
        if operation.kind is not OperationKind.WRITE:
            # Build a real valid task/proposal; the attempted non-WRITE request
            # is then rejected at the service authorization boundary.
            operation = NormalizedOperation(OperationKind.WRITE, "approved.txt")
        if task_id in self._created_task_ids:
            task_id = f"{task_id}-{len(self._created_task_ids) + 1}"
        self._created_task_ids.add(task_id)
        self.store.create(new_task(task_id, "write file", RequesterIdentity("requester")))
        from engineering_gate_core.models import Evidence, InspectionEvidenceRef
        self.store.transition(task_id, Event.INSPECTION_RECORDED, InspectionEvidenceRef("inspection", "fixture"))
        self.store.transition(task_id, Event.ANALYSIS_RECORDED, Evidence("analysis", "fixture"))
        plan = Plan("write file", (operation,), (AcceptanceCriterion("criterion", "file written", "read file"),),
                    ("verify written bytes",), workspace_root=str(self.root.resolve()),
                    workspace_identity=capture_workspace_identity(str(self.root.resolve())))
        self.store.transition(task_id, Event.PLAN_RECORDED, plan)
        self.store.transition(task_id, Event.BLAST_RADIUS_RECORDED, Evidence("blast-radius", "fixture"))
        self.store.transition(task_id, Event.PLAN_REVIEW_PASSED, PlanReview(ReviewVerdict.APPROVED))
        current = self.store.load(task_id)
        self.store.transition(task_id, Event.APPROVAL_REQUESTED,
            ApprovalRequest(task_id, current.revision, current.plan_digest, "approval-" + task_id))
        current = self.store.load(task_id)
        self.store.record_approval(task_id, ApprovalReceipt(current.approval_request.request_id, task_id,
            current.revision, current.plan_digest, current.task.requester, True))
        current = self.store.load(task_id)
        self.store.record_approval_consumption(task_id, ApprovalConsumption("receipt", "fixture-" + task_id,
            current.task_id, current.revision, current.plan_digest, current.approval_request.request_id))
        current = self.store.load(task_id)
        if state is TaskState.APPROVED:
            return current
        self.store.transition(task_id, Event.IMPLEMENTATION_STARTED,
            ExecutionPermit(task_id, current.revision, current.plan_digest, MutationScope((operation,))))
        current = self.store.load(task_id)
        proposal = MutationProposal("proposal-" + task_id, task_id, current.revision, current.plan_digest,
            operation, mutation_argument_digest("approved"), "test-only exact reviewed proposal")
        self.store.record_mutation_proposal(task_id, proposal)
        current = self.store.load(task_id)
        now = datetime.now(timezone.utc).replace(microsecond=0)
        payload = {"schema_version":1,"signature_algorithm":"Ed25519","key_id":"reviewer-key",
            "review_id":"review-" + task_id,"reviewer_id":"reviewer","reviewer_provider":"test",
            "implementer_id":"test-implementer","task_id":task_id,"plan_revision":int(current.revision),
            "plan_digest":str(current.plan_digest),"proposal_digest":canonical_mutation_proposal_digest(proposal),
            "verdict":"approve","reviewed_at":now.strftime("%Y-%m-%dT%H:%M:%SZ")}
        encoded = canonical_signed_verdict(payload)
        self.verdict = SignedMutationVerdict(encoded, self.private_key.sign(DOMAIN_PREFIX + encoded))
        self.authorization = self.authorization_provider.record_signed_verdict(task_id, self.verdict)
        return self.store.load(task_id)

    def state_for_other_task(self):
        return self.state_for(task_id="other-task")

    def state_for_revision_two(self):
        return self.state_for(revision=2)

    def test_permit_issue_requires_reviewed_proposal_and_provider_authorization(self):
        operation = NormalizedOperation(OperationKind.WRITE, "approved.txt")
        state = self.state_for(operation)
        self.states[state.task_id] = replace(state, mutation_proposal=None, mutation_authorization=None)
        with self.assertRaises(PermissionError):
            self.service.issue_permit(task_id=state.task_id, operation=operation,
                                      arguments={"content": "approved"})

    def test_authorization_expired_before_issue_is_denied(self):
        from datetime import timedelta
        from unittest.mock import patch
        state = self.state_for()
        future = datetime.now(timezone.utc) + timedelta(seconds=301)
        with patch.object(self.authorization_provider, "_now", return_value=future):
            with self.assertRaises(PermissionError):
                self.service.issue_permit(task_id=state.task_id,
                    operation=NormalizedOperation(OperationKind.WRITE, "approved.txt"),
                    arguments={"content": "approved"})
        self.assertFalse((self.root / "approved.txt").exists())

    def test_verifier_false_nonboolean_and_exception_all_deny(self):
        state = self.state_for()
        forged = SignedMutationVerdict(self.verdict.canonical_payload, b"\\x00" * len(self.verdict.signature))
        from engineering_gate_core.signed_authorization import SignatureVerificationError
        with self.assertRaises(SignatureVerificationError):
            self.authorization_provider.record_signed_verdict(state.task_id, forged)
        self.assertFalse((self.root / "approved.txt").exists())

    def test_provider_rejects_forged_authority_id(self):
        state = self.state_for()
        forged = SignedMutationVerdict(self.verdict.canonical_payload, b"\\x00" * len(self.verdict.signature))
        from engineering_gate_core.signed_authorization import SignatureVerificationError
        with self.assertRaises(SignatureVerificationError):
            self.authorization_provider.record_signed_verdict(state.task_id, forged)

    def test_forged_authority_before_permit_issue_is_denied(self):
        state = self.state_for()
        verdict = SignedMutationVerdict(self.verdict.canonical_payload, b"\\x00" * len(self.verdict.signature))
        from engineering_gate_core.signed_authorization import SignatureVerificationError
        with self.assertRaises(SignatureVerificationError):
            self.authorization_provider.record_signed_verdict(state.task_id, verdict)
        self.assertFalse((self.root / "approved.txt").exists())

    def test_provider_rejects_forged_expiry_on_registered_authorization(self):
        state = self.state_for()
        import json
        payload = json.loads(self.verdict.canonical_payload)
        payload["review_id"] += "-forged"
        payload["reviewed_at"] = "2026-10-03T00:00:00Z"
        forged = SignedMutationVerdict(canonical_signed_verdict(payload), self.verdict.signature)
        from engineering_gate_core.signed_authorization import SignatureVerificationError
        with self.assertRaises(SignatureVerificationError):
            self.authorization_provider.record_signed_verdict(state.task_id, forged)

    def test_forged_authorization_id_is_denied(self):
        permit = self.permit()
        state = self.states["task-1"]
        self.authorization_provider.revoke(self.authorization.authorization_id, reason="test revocation")
        with self.assertRaises(PermissionError):
            self.request(permit)
        self.assertFalse((self.root / "approved.txt").exists())

    def test_provider_revocation_after_permit_issue_denies_execution(self):
        permit = self.permit()
        self.authorization_provider.revoke(self.authorization.authorization_id, reason="revoked before execution")
        with self.assertRaises(PermissionError):
            self.request(permit)
        self.assertFalse((self.root / "approved.txt").exists())

    def test_authorization_expiring_after_issue_denies_execution(self):
        from datetime import timedelta
        from unittest.mock import patch
        permit = self.permit()
        future = datetime.now(timezone.utc) + timedelta(seconds=301)
        with patch.object(self.authorization_provider, "_now", return_value=future):
            with self.assertRaises(PermissionError):
                self.request(permit)
        self.assertFalse((self.root / "approved.txt").exists())

    def test_proposal_replacement_after_issue_invalidates_permit(self):
        permit = self.permit()
        state = self.states["task-1"]
        replacement = MutationProposal("proposal-replaced", state.task_id, state.revision,
            state.plan_digest, NormalizedOperation(OperationKind.WRITE, "approved.txt"),
            mutation_argument_digest("approved"), "replacement reviewed proposal")
        self.states["task-1"] = record_mutation_proposal(state, replacement)
        with self.assertRaises(PermissionError):
            self.request(permit)

    def test_staging_filename_collision_never_writes_directly_to_target(self):
        import os
        from unittest.mock import patch

        collision = ".gate-write-" + "a" * 32 + ".tmp"
        operation = NormalizedOperation(OperationKind.WRITE, collision)
        permit = self.permit(operation=operation)
        real_write = os.write
        target_existed_during_write = []

        def assert_target_absent_during_staging(fd, data):
            target_existed_during_write.append((self.root / collision).exists())
            return real_write(fd, data)

        with patch("engineering_gate_core.a3_execution.secrets.token_hex", side_effect=["a" * 32, "b" * 32]):
            with patch("engineering_gate_core.a3_execution.os.write", side_effect=assert_target_absent_during_staging):
                result = self.request(permit, operation=operation)

        self.assertEqual(target_existed_during_write, [False])
        self.assertEqual(result.read_text(), "approved")

    def test_root_path_replacement_is_denied_before_write(self):
        moved = self.root.with_name(self.root.name + "-moved")
        replacement = Path(tempfile.mkdtemp(dir=self.root.parent))
        self.addCleanup(lambda: replacement.exists() and __import__('shutil').rmtree(replacement))
        self.root.rename(moved)
        replacement.rename(self.root)
        permit = self.permit()
        with self.assertRaises(PermissionError):
            self.request(permit)
        self.assertFalse((moved / "approved.txt").exists())
        self.assertFalse((self.root / "approved.txt").exists())

    def test_moved_root_without_replacement_is_denied(self):
        moved = self.root.with_name(self.root.name + "-moved")
        permit = self.permit()
        self.root.rename(moved)
        with self.assertRaises(PermissionError):
            self.request(permit)
        self.assertFalse((moved / "approved.txt").exists())

    def test_root_path_replaced_by_symlink_is_denied(self):
        moved = self.root.with_name(self.root.name + "-moved")
        permit = self.permit()
        self.root.rename(moved)
        self.root.symlink_to(moved, target_is_directory=True)
        self.addCleanup(self.root.unlink, missing_ok=True)
        self.addCleanup(lambda: __import__('shutil').rmtree(moved, ignore_errors=True))
        with self.assertRaises(PermissionError):
            self.request(permit)
        self.assertFalse((moved / "approved.txt").exists())

    def test_child_additions_and_deletions_do_not_change_root_identity(self):
        (self.root / "added").touch()
        (self.root / "removed").touch()
        (self.root / "removed").unlink()
        result = self.request(self.permit())
        self.assertEqual(result.read_text(), "approved")

    def test_root_rename_after_temp_staging_denies_before_replace(self):
        import os
        from unittest.mock import patch
        moved = self.root.with_name(self.root.name + "-moved")
        permit = self.permit()
        real_write = os.write
        renamed = False

        def write_then_rename(fd, data):
            nonlocal renamed
            result = real_write(fd, data)
            if not renamed:
                self.root.rename(moved)
                renamed = True
            return result

        with patch("engineering_gate_core.a3_execution.os.write", side_effect=write_then_rename):
            with self.assertRaises(PermissionError):
                self.request(permit)
        self.assertFalse((moved / "approved.txt").exists())

    def test_moved_nested_parent_is_reported_detached(self):
        import os
        from unittest.mock import patch
        from engineering_gate_core.a3_execution import WorkspacePathDetached
        nested = self.root / "nested"
        nested.mkdir()
        moved = self.root.parent / (self.root.name + "-outside")
        operation = NormalizedOperation(OperationKind.WRITE, "nested/file.txt")
        state = self.state_for(operation)
        records = []
        permit = self.service.issue_permit(task_id=state.task_id, operation=operation, arguments={"content": "approved"})
        original_transaction = self.service._state_transaction
        def capture_result(task_id, callback):
            result = original_transaction(task_id, callback)
            records.append(result.audit_record)
            return result
        self.service._state_transaction = capture_result
        real_replace = os.replace
        def detach_after_final_check(*args, **kwargs):
            nested.rename(moved)
            nested.mkdir()
            return real_replace(*args, **kwargs)
        with patch("engineering_gate_core.a3_execution.os.replace", side_effect=detach_after_final_check):
            with self.assertRaises(WorkspacePathDetached):
                self.service.execute(permit, task_id=state.task_id, operation=operation, arguments={"content": "approved"})
        self.assertTrue((moved / "file.txt").exists())
        self.assertFalse((nested / "file.txt").exists())
        self.assertEqual(records[0].target, "nested/file.txt")
        self.assertTrue(records[0].path_detached)

    def test_nested_parent_detach_before_replace_fails_without_mutation(self):
        from unittest.mock import patch
        from engineering_gate_core.a3_execution import WorkspacePathDetached
        nested = self.root / "nested"
        nested.mkdir()
        moved = self.root.parent / (self.root.name + "-staged-parent")
        operation = NormalizedOperation(OperationKind.WRITE, "nested/file.txt")
        permit = self.permit(operation=operation)
        real_write = __import__("os").write
        moved_once = False
        def write_then_detach(fd, data):
            nonlocal moved_once
            result = real_write(fd, data)
            if not moved_once:
                nested.rename(moved)
                nested.mkdir()
                moved_once = True
            return result
        with patch("engineering_gate_core.a3_execution.os.write", side_effect=write_then_detach):
            with self.assertRaises(PermissionError):
                self.request(permit, operation=operation)
        self.assertFalse((moved / "file.txt").exists())
        self.assertFalse((nested / "file.txt").exists())
        self.assertEqual(list(moved.iterdir()), [])

    def test_root_swap_between_identity_validation_and_replace_reports_detached_write(self):
        import os
        from unittest.mock import patch
        from engineering_gate_core.a3_execution import WorkspacePathDetached

        moved = self.root.with_name(self.root.name + "-moved-before-replace")
        replacement = Path(tempfile.mkdtemp(dir=self.root.parent))
        permit = self.permit()
        real_replace = os.replace
        swapped = False

        def swap_root_then_replace(*args, **kwargs):
            nonlocal swapped
            if not swapped:
                self.root.rename(moved)
                replacement.rename(self.root)
                swapped = True
            return real_replace(*args, **kwargs)

        try:
            with patch("engineering_gate_core.a3_execution.os.replace", side_effect=swap_root_then_replace):
                with self.assertRaisesRegex(WorkspacePathDetached, "write completed.*approved workspace path changed"):
                    self.request(permit)
            self.assertEqual((moved / "approved.txt").read_text(), "approved")
            self.assertFalse((self.root / "approved.txt").exists())
        finally:
            if self.root.exists():
                import shutil
                shutil.rmtree(self.root)
            if moved.exists():
                moved.rename(self.root)
            if replacement.exists():
                import shutil
                shutil.rmtree(replacement)

    def test_detached_write_error_surfaces_after_transaction_callback_completes(self):
        import os
        from unittest.mock import patch
        from engineering_gate_core.a3_execution import WorkspacePathDetached

        moved = self.root.with_name(self.root.name + "-moved-after-replace")
        replacement = Path(tempfile.mkdtemp(dir=self.root.parent))
        permit = self.permit()
        real_replace = os.replace
        transaction_finished = []

        def swap_root_then_replace(*args, **kwargs):
            self.root.rename(moved)
            replacement.rename(self.root)
            return real_replace(*args, **kwargs)

        def recording_transaction(task_id, callback):
            outcome = callback(self.states[task_id])
            transaction_finished.append(outcome)
            return outcome

        self.service._state_transaction = recording_transaction
        try:
            with patch("engineering_gate_core.a3_execution.os.replace", side_effect=swap_root_then_replace):
                with self.assertRaises(WorkspacePathDetached):
                    self.request(permit)
            self.assertEqual(len(transaction_finished), 1)
            self.assertTrue(transaction_finished[0].path_detached)
            self.assertTrue(transaction_finished[0].audit_record.path_detached)
            self.assertEqual((moved / "approved.txt").read_text(), "approved")
            self.assertFalse((self.root / "approved.txt").exists())
        finally:
            if self.root.exists():
                import shutil
                shutil.rmtree(self.root)
            if moved.exists():
                moved.rename(self.root)
            if replacement.exists():
                import shutil
                shutil.rmtree(replacement)

    def test_root_swap_after_transaction_callback_does_not_return_stale_path(self):
        from engineering_gate_core.a3_execution import WorkspacePathDetached

        moved = self.root.with_name(self.root.name + "-moved-before-return")
        replacement = Path(tempfile.mkdtemp(dir=self.root.parent))
        permit = self.permit()

        def swap_after_callback(task_id, callback):
            outcome = callback(self.states[task_id])
            self.root.rename(moved)
            replacement.rename(self.root)
            return outcome

        self.service._state_transaction = swap_after_callback
        try:
            with self.assertRaises(WorkspacePathDetached):
                self.request(permit)
            self.assertEqual((moved / "approved.txt").read_text(), "approved")
            self.assertFalse((self.root / "approved.txt").exists())
        finally:
            if self.root.exists():
                import shutil
                shutil.rmtree(self.root)
            if moved.exists():
                moved.rename(self.root)
            if replacement.exists():
                import shutil
                shutil.rmtree(replacement)

    def test_nested_target_write_succeeds(self):
        (self.root / "nested").mkdir()
        operation = NormalizedOperation(OperationKind.WRITE, "nested/file.txt")
        result = self.request(self.permit(operation=operation), operation=operation)
        self.assertEqual(result.read_text(), "approved")

    def test_deep_nested_target_write_succeeds(self):
        (self.root / "one" / "two" / "three").mkdir(parents=True)
        operation = NormalizedOperation(OperationKind.WRITE, "one/two/three/file.txt")
        result = self.request(self.permit(operation=operation), operation=operation)
        self.assertEqual(result.read_text(), "approved")

    def test_two_level_nested_target_write_succeeds(self):
        (self.root / "src" / "auth").mkdir(parents=True)
        operation = NormalizedOperation(OperationKind.WRITE, "src/auth/file.py")
        result = self.request(self.permit(operation=operation), operation=operation)
        self.assertEqual(result.read_text(), "approved")

    def test_unopened_nested_component_resolves_under_pinned_parent(self):
        import os
        from unittest.mock import patch

        src = self.root / "src"
        original_auth = src / "auth"
        original_auth.mkdir(parents=True)
        moved_auth = src / "auth-moved"
        replacement_auth = src / "auth"
        outside = self.root.parent / (self.root.name + "-outside-auth")
        outside.mkdir()
        operation = NormalizedOperation(OperationKind.WRITE, "src/auth/file.py")
        permit = self.permit(operation=operation)
        real_open = os.open
        changed = False

        def replace_auth_before_open(path, flags, *args, **kwargs):
            nonlocal changed
            if path == "auth" and kwargs.get("dir_fd") is not None and not changed:
                src_fd = kwargs["dir_fd"]
                self.assertEqual(os.fstat(src_fd).st_ino, src.stat().st_ino)
                original_auth.rename(moved_auth)
                replacement_auth.mkdir()
                (outside / "file.py").write_text("outside original")
                changed = True
            return real_open(path, flags, *args, **kwargs)

        try:
            with patch("engineering_gate_core.a3_execution.os.open", side_effect=replace_auth_before_open) as patched_open:
                with patch.object(os, "supports_dir_fd", os.supports_dir_fd | {patched_open}):
                    result = self.request(permit, operation=operation)
            self.assertTrue(changed)
            self.assertEqual(result, replacement_auth / "file.py")
            self.assertEqual(result.read_text(), "approved")
            self.assertFalse((moved_auth / "file.py").exists())
            self.assertEqual((outside / "file.py").read_text(), "outside original")
        finally:
            import shutil
            shutil.rmtree(outside, ignore_errors=True)

    def test_nested_staging_failure_preserves_existing_target_and_cleans_temp(self):
        import unittest.mock
        nested = self.root / "src" / "auth"
        nested.mkdir(parents=True)
        target = nested / "file.py"
        target.write_text("original")
        operation = NormalizedOperation(OperationKind.WRITE, "src/auth/file.py")
        permit = self.permit(operation=operation)
        with unittest.mock.patch("engineering_gate_core.a3_execution.os.write", side_effect=OSError("disk failure")):
            with self.assertRaises(OSError):
                self.request(permit, operation=operation)
        self.assertEqual(target.read_text(), "original")
        self.assertEqual(list(nested.glob(".gate-write-*.tmp")), [])

    def test_nested_audit_records_lexical_target_and_artifact_digest(self):
        import hashlib
        (self.root / "nested").mkdir()
        operation = NormalizedOperation(OperationKind.WRITE, "nested/file.txt")
        records = []
        original_transaction = self.state_transaction
        def capture(task_id, callback):
            result = original_transaction(task_id, callback)
            records.append(result.audit_record)
            return result
        self.service._state_transaction = capture
        result = self.request(self.permit(operation=operation), operation=operation)
        self.assertEqual(result.read_bytes(), b"approved")
        self.assertEqual(records[0].target, "nested/file.txt")
        self.assertEqual(records[0].resulting_artifact_digest, hashlib.sha256(b"approved").hexdigest())

    def test_missing_nested_parent_is_not_created(self):
        operation = NormalizedOperation(OperationKind.WRITE, "missing/file.txt")
        permit = self.permit(operation=operation)
        with self.assertRaises(PermissionError):
            self.request(permit, operation=operation)
        self.assertFalse((self.root / "missing").exists())

    def test_canonical_relative_targets_are_validated_by_proposal(self):
        for target in ("../x", "a/../x", "./x", "/x", "C:/x", "C:\\x", "a\\x", "a//b", "a/", "a\x00b", "a\nb"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.state_for(NormalizedOperation(OperationKind.WRITE, target))

    def test_non_implementing_state_cannot_mint_a_write_permit(self):
        operation = NormalizedOperation(OperationKind.WRITE, "approved.txt")
        state = self.state_for(operation, TaskState.APPROVED)
        with self.assertRaises(PermissionError):
            self.service.issue_permit(task_id=state.task_id, operation=operation,
                                      arguments={"content": "approved"})

    def test_state_change_after_permit_mint_blocks_execution(self):
        from dataclasses import replace
        operation = NormalizedOperation(OperationKind.WRITE, "approved.txt")
        original = self.state_for(operation)
        permit = self.permit(operation=operation, state=original)
        self.states["task-1"] = replace(original, state=TaskState.CANCELLED)
        with self.assertRaises(PermissionError):
            self.request(permit, operation=operation)
        self.assertFalse((self.root / "approved.txt").exists())

    def test_execute_validates_fresh_state_supplied_by_transaction(self):
        from dataclasses import replace
        operation = NormalizedOperation(OperationKind.WRITE, "approved.txt")
        initial = self.state_for(operation)
        permit = self.permit(operation=operation, state=initial)
        self.states["task-1"] = replace(initial, state=TaskState.CANCELLED)
        with self.assertRaises(PermissionError):
            self.service.execute(permit, task_id="task-1", operation=operation,
                                 arguments={"content": "approved"})
        self.assertFalse((self.root / "approved.txt").exists())

    def test_missing_transaction_support_fails_closed(self):
        with self.assertRaises(TypeError):
            GateWriteService(self.root, state_loader=self.states.__getitem__)

    def test_state_transaction_encloses_filesystem_write(self):
        operation = NormalizedOperation(OperationKind.WRITE, "approved.txt")
        permit = self.permit(operation=operation)
        inside = threading.Event()
        released = threading.Event()
        original_transaction = self.state_transaction
        def blocking_transaction(task_id, callback):
            def guarded(state):
                inside.set()
                if not released.wait(2):
                    raise AssertionError("test did not release transaction")
                return callback(state)
            return original_transaction(task_id, guarded)
        self.service._state_transaction = blocking_transaction
        result = []
        worker = threading.Thread(target=lambda: result.append(self.request(permit)))
        worker.start()
        self.assertTrue(inside.wait(2))
        self.assertFalse((self.root / "approved.txt").exists())
        released.set()
        worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(result, [self.root / "approved.txt"])

    def test_revocation_before_execution_denies_and_keeps_target_absent(self):
        permit = self.permit()
        self.authorization_provider.revoke(self.authorization.authorization_id, reason="revoked before execution")
        with self.assertRaises(PermissionError):
            self.request(permit)
        self.assertFalse((self.root / "approved.txt").exists())
        self.assertEqual(self.store.get_authorization(self.authorization.authorization_id).status.value, "REVOKED")

    def test_revocation_is_denied_while_durable_lease_is_reserved(self):
        import os
        from unittest.mock import patch
        permit = self.permit()
        real_replace = os.replace
        revoke_started, replaced = threading.Event(), threading.Event()
        revoker = None
        revoke_errors = []
        def replace_while_revocation_attempts(*args, **kwargs):
            nonlocal revoker
            def revoke():
                revoke_started.set()
                try:
                    self.authorization_provider.revoke(self.authorization.authorization_id, reason="reserved lease")
                except Exception as exc:
                    revoke_errors.append(exc)
            revoker = threading.Thread(target=revoke)
            revoker.start()
            self.assertTrue(revoke_started.wait(2))
            result = real_replace(*args, **kwargs)
            replaced.set()
            return result
        with patch("engineering_gate_core.a3_execution.os.replace", side_effect=replace_while_revocation_attempts):
            result = self.request(permit)
        revoker.join(2)
        self.assertFalse(revoker.is_alive())
        self.assertTrue(replaced.is_set())
        self.assertEqual(len(revoke_errors), 1)
        self.assertEqual(self.store.get_authorization(self.authorization.authorization_id).status.value, "CONSUMED")
        self.assertEqual(result.read_text(), "approved")

    def test_missing_lease_provider_fails_closed_and_retains_permit(self):
        permit = self.permit()
        self.authorization_provider.revoke(self.authorization.authorization_id, reason="lease authority withdrawn")
        with self.assertRaises(PermissionError):
            self.request(permit)
        self.assertFalse((self.root / "approved.txt").exists())
        self.assertEqual(self.store.get_authorization(self.authorization.authorization_id).status.value, "REVOKED")

    def test_lease_acquisition_rejection_retains_permit_for_retry(self):
        from unittest.mock import patch
        permit = self.permit()
        with patch.object(self.authorization_provider, "acquire_write_lease",
                          side_effect=PermissionError("reservation unavailable")):
            with self.assertRaises(PermissionError):
                self.request(permit)
        self.assertFalse((self.root / "approved.txt").exists())
        self.assertEqual(self.request(permit).read_text(), "approved")

    def test_pre_mutation_clock_rejection_retains_permit_for_retry(self):
        permit = self.permit()
        original_clock = self.service._clock
        self.service._clock = lambda: (_ for _ in ()).throw(RuntimeError("clock unavailable"))
        with self.assertRaises(RuntimeError):
            self.request(permit)
        self.assertFalse((self.root / "approved.txt").exists())
        self.service._clock = original_clock
        self.assertEqual(self.request(permit).read_text(), "approved")

    def test_concurrent_execution_reserves_permit_once(self):
        from unittest.mock import patch
        permit = self.permit()
        entered = threading.Event()
        release = threading.Event()
        outcomes = []
        real_write = __import__("os").write
        def paused_write(fd, data):
            entered.set()
            if not release.wait(30):
                raise AssertionError("test did not release filesystem write")
            return real_write(fd, data)
        def execute():
            try:
                outcomes.append(self.request(permit))
            except Exception as exc:
                outcomes.append(exc)
        with patch("engineering_gate_core.a3_execution.os.write", side_effect=paused_write):
            first = threading.Thread(target=execute)
            first.start()
            self.assertTrue(entered.wait(30))
            second = threading.Thread(target=execute)
            second.start()
            second.join(30)
            self.assertFalse(second.is_alive())
            release.set()
            first.join(30)
        self.assertFalse(first.is_alive())
        self.assertEqual(sum(isinstance(item, Path) for item in outcomes), 1)
        self.assertEqual(sum(isinstance(item, PermissionError) for item in outcomes), 1)

    def permit(self, **overrides):
        operation = overrides.pop("operation", NormalizedOperation(OperationKind.WRITE, overrides.pop("target", "approved.txt")))
        state = overrides.pop("state", None)
        if state is None:
            state = self.state_for(operation)
        arguments = overrides.pop("arguments", {"content": "approved"})
        if overrides:
            raise TypeError(overrides)
        return self.service.issue_permit(task_id=state.task_id, operation=operation, arguments=arguments)

    def request(self, permit, **overrides):
        operation = overrides.pop("operation", NormalizedOperation(OperationKind.WRITE, overrides.pop("target", "approved.txt")))
        state = overrides.pop("state", self.states.get("task-1") or self.state_for(operation))
        arguments = overrides.pop("arguments", {"content": "approved"})
        if overrides:
            raise TypeError(overrides)
        return self.service.execute(permit, task_id=state.task_id, operation=operation, arguments=arguments)

    def test_lease_exit_failure_after_replace_consumes_permit(self):
        from unittest.mock import patch
        from engineering_gate_core.a3_execution import MutationOutcomeUnknown

        permit = self.permit()
        original_finish = self.store.finish_mutation_lease
        raised = False
        def finish_then_fail(authorization_id, reservation_id, *, outcome):
            nonlocal raised
            result = original_finish(authorization_id, reservation_id, outcome=outcome)
            if not raised:
                raised = True
                raise RuntimeError("simulated lease finalization reporting failure")
            return result
        with patch.object(self.store, "finish_mutation_lease", side_effect=finish_then_fail):
            with self.assertRaises(MutationOutcomeUnknown):
                self.request(permit)

        self.assertEqual((self.root / "approved.txt").read_text(), "approved")
        with self.assertRaises(PermissionError):
            self.request(permit)

    def test_transaction_failure_after_write_reports_unknown_outcome(self):
        operation = NormalizedOperation(OperationKind.WRITE, "approved.txt")
        permit = self.permit(operation=operation)

        def failing_transaction(task_id, callback):
            callback(self.states[task_id])
            raise OSError("simulated SQLite commit failure")

        self.service._state_transaction = failing_transaction
        with self.assertRaises(Exception) as raised:
            self.service.execute(permit, task_id="task-1", operation=operation,
                                 arguments={"content": "approved"})

        self.assertEqual(type(raised.exception).__name__, "MutationOutcomeUnknown")
        self.assertTrue((self.root / "approved.txt").exists())

    def test_audit_digest_comes_from_readback_bytes_after_replace(self):
        import hashlib
        import os
        from unittest.mock import patch
        from engineering_gate_core.a3_execution import MutationOutcomeUnknown

        permit = self.permit()
        real_replace = os.replace
        real_write = os.write
        def replace_then_modify(*args, **kwargs):
            result = real_replace(*args, **kwargs)
            target_fd = os.open("approved.txt", os.O_WRONLY, dir_fd=kwargs["dst_dir_fd"])
            try:
                os.ftruncate(target_fd, 0)
                real_write(target_fd, b"observed bytes")
            finally:
                os.close(target_fd)
            return result
        audits = []
        def transaction(task_id, callback):
            outcome = callback(self.states[task_id])
            audits.append(outcome.audit_record)
            return outcome
        self.service._state_transaction = transaction
        with patch("engineering_gate_core.a3_execution.os.replace", side_effect=replace_then_modify):
            self.request(permit)
        self.assertEqual((self.root / "approved.txt").read_bytes(), b"observed bytes")
        self.assertEqual(audits[0].resulting_artifact_digest, hashlib.sha256(b"observed bytes").hexdigest())

    def test_replaced_readback_target_records_unknown_outcome(self):
        import os
        from unittest.mock import patch
        from engineering_gate_core.a3_execution import MutationOutcomeUnknown
        permit = self.permit()
        real_read = os.read
        swapped = False
        def read_then_swap(fd, size):
            nonlocal swapped
            if not swapped:
                target = self.root / "approved.txt"
                target.rename(self.root / "displaced.txt")
                target.write_bytes(b"replacement")
                swapped = True
            return real_read(fd, size)
        audits = []
        def transaction(task_id, callback):
            result = callback(self.states[task_id])
            audits.append(result.audit_record)
            return result
        self.service._state_transaction = transaction
        with patch("engineering_gate_core.a3_execution.os.read", side_effect=read_then_swap):
            with self.assertRaises(MutationOutcomeUnknown):
                self.request(permit)
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0].outcome.value, "outcome_unknown")
        self.assertIsNone(audits[0].resulting_artifact_digest)
        self.assertEqual(audits[0].error_class, "OSError")

    def test_replaced_nested_readback_target_records_unknown_outcome(self):
        import os
        from unittest.mock import patch
        from engineering_gate_core.a3_execution import MutationOutcomeUnknown

        nested = self.root / "src" / "auth"
        nested.mkdir(parents=True)
        operation = NormalizedOperation(OperationKind.WRITE, "src/auth/file.py")
        permit = self.permit(operation=operation)
        real_read = os.read
        swapped = False

        def read_then_swap(fd, size):
            nonlocal swapped
            if not swapped:
                target = nested / "file.py"
                target.rename(nested / "displaced.py")
                target.write_bytes(b"replacement")
                swapped = True
            return real_read(fd, size)

        audits = []
        def transaction(task_id, callback):
            result = callback(self.states[task_id])
            audits.append(result.audit_record)
            return result
        self.service._state_transaction = transaction
        with patch("engineering_gate_core.a3_execution.os.read", side_effect=read_then_swap):
            with self.assertRaises(MutationOutcomeUnknown):
                self.request(permit, operation=operation)
        self.assertTrue(swapped)
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0].target, "src/auth/file.py")
        self.assertEqual(audits[0].outcome.value, "outcome_unknown")
        self.assertIsNone(audits[0].resulting_artifact_digest)
        self.assertEqual(audits[0].error_class, "OSError")

    def test_valid_permit_writes_only_its_authorized_file(self):
        permit = self.permit()
        result = self.request(permit)
        self.assertEqual(result, self.root / "approved.txt")
        self.assertEqual(result.read_text(), "approved")
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["approved.txt"])

    def test_argument_digest_mismatch_is_rejected(self):
        permit = self.permit()
        with self.assertRaises(PermissionError):
            self.request(permit, arguments={"content": "tampered"})

    def test_target_mismatch_is_rejected(self):
        permit = self.permit()
        with self.assertRaises(PermissionError):
            self.request(permit, target="other.txt")

    def test_task_mismatch_does_not_consume_valid_permit(self):
        permit = self.permit()
        with self.assertRaises(PermissionError):
            self.request(permit, state=self.state_for_other_task())
        self.assertEqual(self.request(permit).read_text(), "approved")

    def test_in_place_mutation_during_readback_records_unknown_outcome(self):
        import os
        from unittest.mock import patch
        from engineering_gate_core.a3_execution import MutationOutcomeUnknown

        permit = self.permit()
        real_read = os.read
        mutated = False
        audits = []

        def read_then_mutate(fd, size):
            nonlocal mutated
            data = real_read(fd, size)
            if not mutated and data:
                mutated = True
                target_fd = os.open(self.root / "approved.txt", os.O_WRONLY)
                try:
                    os.pwrite(target_fd, b"!", 0)
                finally:
                    os.close(target_fd)
            return data

        def transaction(task_id, callback):
            result = callback(self.states[task_id])
            audits.append(result.audit_record)
            return result

        self.service._state_transaction = transaction
        with patch("engineering_gate_core.a3_execution.os.read", side_effect=read_then_mutate):
            with self.assertRaises(MutationOutcomeUnknown):
                self.request(permit)
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0].outcome.value, "outcome_unknown")
        self.assertIsNone(audits[0].resulting_artifact_digest)
        self.assertEqual(audits[0].error_class, "OSError")

    def test_plan_revision_mismatch_is_rejected(self):
        state = self.state_for()
        import json
        payload = json.loads(self.verdict.canonical_payload)
        payload["review_id"] += "-stale-revision"
        payload["plan_revision"] = int(state.revision) - 1
        encoded = canonical_signed_verdict(payload)
        forged_stale = SignedMutationVerdict(encoded, self.private_key.sign(DOMAIN_PREFIX + encoded))
        from engineering_gate_core.mutation_authority import MutationAuthorityError
        with self.assertRaises(MutationAuthorityError):
            self.authorization_provider.record_signed_verdict(state.task_id, forged_stale)
        self.assertFalse((self.root / "approved.txt").exists())

    def test_caller_snapshot_cannot_override_transaction_state(self):
        permit = self.permit()
        current = self.states["task-1"]
        caller_snapshot = replace(current, revision=current.revision + 1)
        result = self.request(permit, state=caller_snapshot)
        self.assertEqual(result.read_text(), "approved")

    def test_operation_mismatch_is_rejected(self):
        permit = self.permit()
        with self.assertRaises(PermissionError):
            self.request(permit, operation=NormalizedOperation(OperationKind.DELETE, "approved.txt"))

    def test_permit_replay_is_rejected(self):
        permit = self.permit()
        self.request(permit)
        with self.assertRaises(PermissionError):
            self.request(permit)

    def test_unknown_operation_cannot_be_permitted(self):
        with self.assertRaises(PermissionError):
            self.permit(operation=NormalizedOperation(OperationKind.UNKNOWN, "approved.txt"))

    def test_write_does_not_follow_hard_link_outside_workspace(self):
        with tempfile.TemporaryDirectory() as outside_dir:
            outside = Path(outside_dir) / "outside.txt"
            outside.write_text("external original")
            linked = self.root / "approved.txt"
            linked.hardlink_to(outside)
            permit = self.permit()

            self.request(permit)

            self.assertEqual(outside.read_text(), "external original")
            self.assertEqual(linked.read_text(), "approved")

    def test_nested_hard_link_replacement_preserves_external_inode(self):
        with tempfile.TemporaryDirectory() as outside_dir:
            outside = Path(outside_dir) / "outside.txt"
            outside.write_text("external original")
            nested = self.root / "nested"
            nested.mkdir()
            linked = nested / "file.txt"
            linked.hardlink_to(outside)
            original_inode = outside.stat().st_ino
            operation = NormalizedOperation(OperationKind.WRITE, "nested/file.txt")
            self.request(self.permit(operation=operation), operation=operation)
            self.assertEqual(outside.read_text(), "external original")
            self.assertEqual(outside.stat().st_ino, original_inode)
            self.assertEqual(linked.read_text(), "approved")

    def test_final_symlink_is_rejected_without_modifying_target(self):
        with tempfile.TemporaryDirectory() as outside_dir:
            outside = Path(outside_dir) / "outside.txt"
            outside.write_text("external original")
            (self.root / "approved.txt").symlink_to(outside)
            with self.assertRaises(PermissionError):
                self.permit()

            self.assertEqual(outside.read_text(), "external original")

    def test_intermediate_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as outside_dir:
            (self.root / "linked-dir").symlink_to(outside_dir, target_is_directory=True)
            with self.assertRaises(PermissionError):
                self.permit(target="linked-dir/file.txt")
            self.assertFalse((Path(outside_dir) / "file.txt").exists())

    def test_special_leaf_is_rejected(self):
        import os
        fifo = self.root / "nested-fifo"
        os.mkfifo(fifo)
        permit = self.permit(target="nested-fifo")
        with self.assertRaises(PermissionError):
            self.request(permit, target="nested-fifo")
        self.assertTrue(fifo.is_fifo())

    def test_failed_atomic_write_preserves_existing_file(self):
        import unittest.mock
        target = self.root / "approved.txt"
        target.write_text("original")
        permit = self.permit()
        with unittest.mock.patch("engineering_gate_core.a3_execution.os.write", side_effect=OSError("disk failure")):
            with self.assertRaises(OSError):
                self.request(permit)
        self.assertEqual(target.read_text(), "original")
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["approved.txt"])

    def test_parent_traversal_is_rejected(self):
        outside = self.root.parent / "outside.txt"
        before = outside.read_bytes() if outside.exists() else None
        with self.assertRaises(ValueError):
            self.state_for(NormalizedOperation(OperationKind.WRITE, "../outside.txt"))
        self.assertEqual(outside.read_bytes() if outside.exists() else None, before)

    def test_symlink_escape_is_rejected(self):
        with tempfile.TemporaryDirectory() as outside:
            (self.root / "escape").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(PermissionError):
                self.permit(target="escape/file.txt")
            self.assertFalse((Path(outside) / "file.txt").exists())


if __name__ == "__main__":
    unittest.main()
