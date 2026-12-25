"""Phase 3 deterministic daemon with versioned Unix-socket IPC and approval operations."""
from __future__ import annotations

from dataclasses import fields, is_dataclass
from datetime import datetime, timezone
from enum import Enum
import json
import os
from pathlib import Path
import re
import signal
import time

try:
    from engineering_gate_core.models import ApprovalConsumption, ApprovalReceipt, TaskState
except ImportError:
    from ..engineering_gate_core.models import ApprovalConsumption, ApprovalReceipt, TaskState
try:
    from engineering_gate_core.governance_policy import RiskLevel, normalize_plan_risk
except ImportError:
    from ..engineering_gate_core.governance_policy import RiskLevel, normalize_plan_risk
try:
    from engineering_gate_core.workflow import canonical_plan_digest
except ImportError:
    from ..engineering_gate_core.workflow import canonical_plan_digest
try:
    from engineering_gate_core.state_store import _record_from_json
except ImportError:
    from ..engineering_gate_core.state_store import _record_from_json

from .approval_store import ApprovalStore, _receipt_digest
from .config import load_config
from .identity import configured_service_identity, configured_service_ids, require_service_identity
from .ipc import IpcServer, PROTOCOL_VERSION, ROLE_PERMISSIONS
from .keys import ensure_daemon_key, daemon_fingerprint
from .locking import daemon_lock
from .paths import current_identity, current_uid, current_gid, validate_owned_dir, validate_owned_file
from .state import open_state, schema_version
from .permit_ledger import PermitLedger, PermitLedgerError
from .keys import _read_owned
try:
    from engineering_gate_core.execution_permit import sign_execution_permit, canonical_operation_digest
except ImportError:
    from ..engineering_gate_core.execution_permit import sign_execution_permit, canonical_operation_digest
try:
    from engineering_gate_core.models import OperationKind
except ImportError:
    from ..engineering_gate_core.models import OperationKind
try:
    from engineering_gate_core.workflow import capture_workspace_identity
except ImportError:
    from ..engineering_gate_core.workflow import capture_workspace_identity
import hashlib, socket, struct
from uuid import uuid4


def _jsonable(value):
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value) and not isinstance(value, type):
        return {field.name: _jsonable(getattr(value, field.name)) for field in fields(value)}
    if isinstance(value, tuple):
        return [_jsonable(item) for item in value]
    if isinstance(value, list):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if value is None or type(value) in (str, int, bool, float):
        return value
    raise TypeError(f"unsupported JSON value: {type(value).__name__}")


def _utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _host_platform():
    try:
        from engineering_gate_platform import current_platform
    except ImportError:
        from ..engineering_gate_platform import current_platform
    return current_platform()


def _process_start_ticks(pid):
    try:
        from engineering_gate_platform import current_platform
    except ImportError:
        from ..engineering_gate_platform import current_platform
    return current_platform().process_start_token(pid)


def _pid_matches(pid, start_ticks):
    try:
        from engineering_gate_platform import current_platform
    except ImportError:
        from ..engineering_gate_platform import current_platform
    return current_platform().process_is_alive(pid, start_ticks)


def _write_runtime(path, payload):
    if path.exists() or path.is_symlink():
        validate_owned_file(path, uid=current_uid(), gid=current_gid(), mode=0o600,
                            label="runtime metadata file")
    try:
        from engineering_gate_platform import current_platform
    except ImportError:
        from ..engineering_gate_platform import current_platform
    current_platform().replace_private_file(
        path, (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8"),
        identity=current_identity(), mode=0o600,
    )


def _unlink_runtime(path):
    if path.exists() or path.is_symlink():
        validate_owned_file(path, uid=current_uid(), gid=current_gid(), mode=0o600,
                            label="runtime metadata file")
        path.unlink()


class Daemon:
    def __init__(self, paths, *, reviewer_provider=None):
        self.paths = paths
        self._stop = False
        self.config = None
        self.store = None
        self.approvals = None
        self._report = None
        self.permits = None
        self.verification = None
        self.reviewer_provider = reviewer_provider
        self._reviewer_provider_injected = reviewer_provider is not None
        self.review_store = None
        self.operations = None

    def _ensure_protected_dirs(self):
        if os.name == "nt":
            try:
                from engineering_gate_platform import current_platform
            except ImportError:
                from ..engineering_gate_platform import current_platform
            platform = current_platform(); identity = current_identity()
            for directory, mode in ((self.paths.keys, 0o700), (self.paths.runtime, 0o700),
                                    (self.paths.backups, 0o700), (self.paths.socket_dir, 0o710)):
                platform.ensure_private_dir(directory, identity=identity, mode=mode)
            return
        for directory, label in (
            (self.paths.keys, "daemon key directory"),
            (self.paths.runtime, "daemon runtime directory"),
            (self.paths.backups, "daemon backup directory"),
        ):
            if directory.exists() or directory.is_symlink():
                validate_owned_dir(directory, uid=current_uid(), gid=current_gid(), mode=0o700, label=label)
            else:
                directory.mkdir(mode=0o700)
                validate_owned_dir(directory, uid=current_uid(), gid=current_gid(), mode=0o700, label=label)
        if self.paths.socket_dir.exists() or self.paths.socket_dir.is_symlink():
            validate_owned_dir(self.paths.socket_dir, uid=current_uid(), gid=current_gid(), mode=0o710,
                               label="daemon socket directory")
        else:
            self.paths.socket_dir.mkdir(mode=0o710)
            validate_owned_dir(self.paths.socket_dir, uid=current_uid(), gid=current_gid(), mode=0o710,
                               label="daemon socket directory")

    def _initialize_unlocked(self):
        self._ensure_protected_dirs()
        self.config = load_config(self.paths)
        if not self._reviewer_provider_injected:
            self.reviewer_provider = self._load_reviewer_provider()
        store, report = open_state(self.paths)
        self.approvals = ApprovalStore(self.paths)
        self.permits = PermitLedger(self.paths.permits)
        try:
            from engineering_gate_verification.frozen import FrozenStore
        except ImportError:
            from ..engineering_gate_verification.frozen import FrozenStore
        from .paths import ensure_private_file
        ensure_private_file(self.paths.verification, mode=0o600)
        self.verification = FrozenStore(self.paths.verification)
        from .review_store import ReviewStore
        self.review_store = ReviewStore(self.paths.reviews)
        from .operations_store import OperationsStore
        self.operations = OperationsStore(self.paths.operations)
        self.operations.reconcile_restart()
        public = ensure_daemon_key(self.paths)
        self.store = store
        self._report = {**report, "daemon_key_fingerprint": daemon_fingerprint(public),
                        "release_version": os.environ.get("EG_RELEASE_VERSION", "unknown")}
        self._reconcile_approval_artifacts()
        self._reconcile_verification_artifacts()
        return store, self._report

    def _load_reviewer_provider(self):
        path=self.paths.reviewer_config
        if not path.exists() and not path.is_symlink(): return None
        validate_owned_file(path,uid=current_uid(),gid=current_gid(),mode=0o600,label="reviewer config file")
        try:
            def pairs(items):
                out={}
                for k,v in items:
                    if k in out: raise ValueError("duplicate reviewer config field")
                    out[k]=v
                return out
            raw=json.loads(path.read_text(encoding="utf-8"),object_pairs_hook=pairs)
            fields={"version","socket","expected_uid","key_id","reviewer_id","reviewer_provider","timeout_seconds"}
            if type(raw) is not dict or set(raw)!=fields or raw["version"]!=1: raise ValueError("invalid reviewer config schema")
            try:
                from engineering_gate_core.review_provider import ReviewerProviderIdentity
            except ImportError:
                from ..engineering_gate_core.review_provider import ReviewerProviderIdentity
            from .review_provider import SocketReviewProvider
            from .actor_identity import is_valid_sid
            ident=ReviewerProviderIdentity(raw["key_id"],raw["reviewer_id"],raw["reviewer_provider"])
            socket_path=raw["socket"]; expected=raw["expected_uid"]
            valid_socket=(type(socket_path) is str and
                (socket_path.startswith("/") or socket_path.startswith("\\\\.\\pipe\\")
                 or Path(socket_path).is_absolute()))
            valid_expected=((type(expected) is int and expected>=0)
                            or (os.name=="nt" and is_valid_sid(expected)))
            if not valid_socket or not valid_expected or type(raw["timeout_seconds"]) not in (int,float):
                raise ValueError("invalid reviewer config values")
            return SocketReviewProvider(socket_path,ident,expected_uid=expected,timeout_seconds=raw["timeout_seconds"])
        except Exception as exc: raise ValueError("reviewer config is malformed") from exc

    def _reconcile_verification_artifacts(self):
        """Fail closed on a journal/lifecycle mismatch; finish accepted crash windows."""
        try:
            from engineering_gate_core.models import _issue_observed_evidence, _ISSUER
        except ImportError:
            from ..engineering_gate_core.models import _issue_observed_evidence, _ISSUER
        try:
            from engineering_gate_core.models import TaskState
        except ImportError:
            from ..engineering_gate_core.models import TaskState
        connection=self.verification.connect()
        try: rows=connection.execute('SELECT task_id,revision,plan_digest,snapshot,manifest,accepted,payload FROM evidence ORDER BY id').fetchall()
        finally: connection.close()
        accepted={}
        for task_id,revision,digest,snapshot,manifest,ok,payload in rows:
            if not ok: continue
            accepted[(task_id,revision,digest)]=(snapshot,manifest,json.loads(payload))
        state_conn=self.store._connect()
        try: tasks=state_conn.execute('SELECT task_id,payload FROM task_state').fetchall()
        finally: state_conn.close()
        for task_id,payload in tasks:
            task=_record_from_json(payload)
            binding=(str(task.task_id),int(task.revision),str(task.plan_digest))
            row=accepted.get(binding)
            if task.state is TaskState.VERIFYING:
                if row is None: raise RuntimeError('verifying task has no accepted verification journal evidence')
                snap,manifest,stored=row
                frozen,snapshot,bound=self.verification.get(*binding)
                if snapshot is None or snapshot.get('snapshot_id')!=snap or not bound or bound.get('digest')!=manifest or _host_platform().verify_snapshot(snapshot)!=bound.get('snapshot_tree_digest'):
                    raise RuntimeError('verification lifecycle/journal binding mismatch')
                expected={c[0] for c in frozen['acceptance_criteria']}
                matched=[result for result in (task.verification or ()) if any(getattr(x,'execution_id',None)==manifest for x in result.evidence)]
                if (stored.get('reason')!='accepted' or type(stored.get('criteria')) is not dict
                        or set(stored['criteria'])!=expected or any(x is not True for x in stored['criteria'].values())
                        or {getattr(x,'criterion_id',None) for x in matched}!=expected or len(matched)!=len(expected)):
                    raise RuntimeError('verification lifecycle/journal evidence mismatch')
            elif task.state is TaskState.IMPLEMENTING and row is not None:
                snap,manifest,stored=row
                frozen,snapshot,bound=self.verification.get(*binding)
                if snapshot is None or snapshot.get('snapshot_id')!=snap or not bound or bound.get('digest')!=manifest: raise RuntimeError('accepted verification binding mismatch')
                if _host_platform().verify_snapshot(snapshot)!=bound.get('snapshot_tree_digest'): raise RuntimeError('accepted verification snapshot mismatch')
                observations=stored.get('observations',[])
                if (stored.get('reason')!='accepted' or type(stored.get('criteria')) is not dict
                        or any(value is not True for value in stored['criteria'].values())
                        or type(observations) is not list
                        or len({item.get('test_id') for item in observations if type(item) is dict})!=len(observations)
                        or any(type(item) is not dict or item.get('exit_code')!=0 or item.get('timed_out') is not False
                               or item.get('skipped') or item.get('output_over_cap')
                               or not (item.get('adapter_evidence') or {}).get('passed') for item in observations)):
                    raise RuntimeError('accepted journal observations are invalid')
                evidence=[]
                for item in observations:
                    t=next((t for t in frozen['required_tests'] if t['test_id']==item.get('test_id')),None)
                    if t is None: raise RuntimeError('accepted journal observations malformed')
                    for criterion in t['criterion_ids']:
                        evidence.append(_issue_observed_evidence(_ISSUER,task_id=task.task_id,plan_revision=task.revision,plan_digest=task.plan_digest,criterion_id=criterion,argv=tuple(t['argv']),workspace_identity=task.plan.workspace_identity,started_at=item.get('started_at'),completed_at=item.get('completed_at'),exit_code=item.get('exit_code'),stdout_digest=item.get('stdout_digest'),stderr_digest=item.get('stderr_digest'),output_summary=item.get('summary','')[:512],timed_out=bool(item.get('timed_out')),execution_id=manifest))
                if len(evidence)!=sum(len(t['criterion_ids']) for t in frozen['required_tests']): raise RuntimeError('accepted journal evidence incomplete')
                self.store._record_gate_verification(task.task_id,expected_revision=task.revision,expected_plan_digest=task.plan_digest,observations=tuple(evidence))

    def _reconcile_approval_artifacts(self):
        """Complete only live, intact, unexpired artifacts matching the current request."""
        now = _utcnow()
        connection = self.store._connect()
        try:
            rows = connection.execute("SELECT task_id,payload FROM task_state ORDER BY task_id").fetchall()
        finally:
            connection.close()
        for task_id, payload in rows:
            try:
                task = _record_from_json(payload)
                request = task.approval_request
                if (task.state is TaskState.AWAITING_APPROVAL and request is not None and task.plan is not None
                        and request.task_id == task.task_id and request.revision == task.revision
                        and request.digest == task.plan_digest == canonical_plan_digest(task.plan)):
                    expected = (str(task.task_id), int(task.revision), str(task.plan_digest), request.request_id)
                    receipts = self.approvals.list_receipts(str(task.task_id))
                    for item in receipts:
                        if (item["task_id"], item["plan_revision"], item["plan_digest"], item["approval_request_id"]) != expected:
                            continue
                        if (item["receipt_digest"] != _receipt_digest(item)
                                or item["policy_version"] != self.config.policy.policy_version
                                or datetime.strptime(item["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) <= now):
                            continue
                        decision = item["decision"]
                        risk = self._current_risk(task)
                        if decision == "approve" and (item["policy_version"] != self.config.policy.policy_version
                                or not self.config.policy.requires_human(risk)):
                            continue
                        if decision not in ("approve", "deny"):
                            continue
                        self.store.record_approval(task.task_id, ApprovalReceipt(
                            request.request_id, task.task_id, request.revision, request.digest,
                            task.task.requester, decision == "approve"))
                        task = self.store.load(task_id)
                        break
                    if task.state is TaskState.AWAITING_APPROVAL:
                        risk = self._current_risk(task)
                        for item in self.approvals.list_waivers(str(task.task_id)):
                            if ((item["task_id"], item["plan_revision"], item["plan_digest"], item["approval_request_id"]) == expected
                                    and item["integrity_digest"] == self.approvals._waiver_digest(item)
                                    and item["decision"] == "waived" and item["consumed_at"] is None
                                    and item["policy_version"] == self.config.policy.policy_version
                                    and item["risk_level"] == risk.value
                                    and datetime.strptime(item["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) > now
                                    and not self.config.policy.requires_human(risk)):
                                self.store.record_approval(task.task_id, ApprovalReceipt(
                                    request.request_id, task.task_id, request.revision, request.digest,
                                    task.task.requester, True))
                                task = self.store.load(task_id)
                                break
                if task.state is TaskState.APPROVED and task.approval is not None and task.approval_consumption is not None:
                    binding = task.approval_consumption
                    candidates = self.approvals.list_receipts(str(task.task_id)) if binding.kind == "receipt" else self.approvals.list_waivers(str(task.task_id)) if binding.kind == "waiver" else []
                    found = False
                    for item in candidates:
                        expected_id = "receipt_id" if binding.kind == "receipt" else "waiver_id"
                        if item.get(expected_id) != binding.artifact_id:
                            continue
                        expected = (str(task.task_id), int(task.revision), str(task.plan_digest), task.approval.request_id)
                        actual = (item["task_id"], item["plan_revision"], item["plan_digest"], item["approval_request_id"])
                        if (actual == expected and item["consumed_at"] is not None
                                and (self.approvals.receipt_consumption_audited(binding.artifact_id, str(task.task_id)) if binding.kind == "receipt" else self.approvals.waiver_consumption_audited(binding.artifact_id, str(task.task_id)))
                                and item["policy_version"] == self.config.policy.policy_version
                                and item["integrity_digest" if binding.kind == "waiver" else "receipt_digest"] ==
                                    (self.approvals._waiver_digest(item) if binding.kind == "waiver" else _receipt_digest(item))):
                            found = True
                            break
                    if not found:
                        self.store.clear_approval_consumption(task.task_id)
                        task = self.store.load(task_id)
                if task.state is TaskState.APPROVED and task.approval is not None and task.approval_consumption is None:
                    expected = (str(task.task_id), int(task.revision), str(task.plan_digest), task.approval.request_id)
                    for item in self.approvals.list_receipts(str(task.task_id)):
                        risk = self._current_risk(task)
                        if (item["consumed_at"] is not None and item["decision"] == "approve"
                                and self.approvals.receipt_consumption_audited(item["receipt_id"], str(task.task_id))
                                and (item["task_id"], item["plan_revision"], item["plan_digest"], item["approval_request_id"]) == expected
                                and item["policy_version"] == self.config.policy.policy_version
                                and self.config.policy.requires_human(risk)
                                and item["receipt_digest"] == _receipt_digest(item)
                                and datetime.strptime(item["issued_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                                    <= datetime.strptime(item["consumed_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                                    < datetime.strptime(item["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)):
                            self._record_consumption(task, "receipt", item["receipt_id"])
                    for item in self.approvals.list_waivers(str(task.task_id)):
                        risk = self._current_risk(task)
                        if (item["consumed_at"] is not None and (item["task_id"], item["plan_revision"], item["plan_digest"], item["approval_request_id"]) == expected
                                and self.approvals.waiver_consumption_audited(item["waiver_id"], str(task.task_id))
                                and item["policy_version"] == self.config.policy.policy_version and item["risk_level"] == risk.value
                                and item["integrity_digest"] == self.approvals._waiver_digest(item)
                                and datetime.strptime(item["issued_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                                    <= datetime.strptime(item["consumed_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                                    < datetime.strptime(item["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)):
                            self._record_consumption(task, "waiver", item["waiver_id"])
            except Exception:
                # Invalid, stale, or malformed artifacts are inert; startup remains fail-closed.
                continue

    def _record_consumption(self, task, kind, artifact_id):
        self.store.record_approval_consumption(task.task_id, ApprovalConsumption(
            kind, artifact_id, task.task_id, task.revision, task.plan_digest,
            task.approval_request.request_id if task.approval_request else task.approval.request_id))

    def initialize(self):
        with daemon_lock(self.paths):
            return self._initialize_unlocked()

    def status(self):
        try:
            from engineering_gate_platform import current_platform
        except ImportError:
            from ..engineering_gate_platform import current_platform
        try:
            from engineering_gate_platform.authority import PlatformUnavailable
        except ImportError:
            from ..engineering_gate_platform.authority import PlatformUnavailable
        platform = current_platform()
        if os.name == "nt":
            try:
                expected = configured_service_identity()
            except PlatformUnavailable:
                expected = platform.current_identity()
            def check_dir(path, mode, label="daemon data directory"):
                platform.validate_private_dir(path, identity=expected, mode=mode)
            def check_file(path, mode, label="daemon file"):
                platform.validate_private_file(path, identity=expected, mode=mode)
        else:
            uid, gid = configured_service_ids()
            def check_dir(path, mode, label="daemon data directory"):
                validate_owned_dir(path, uid=uid, gid=gid, mode=mode, label=label)
            def check_file(path, mode, label="daemon file"):
                validate_owned_file(path, uid=uid, gid=gid, mode=mode, label=label)
        check_dir(self.paths.data_dir, 0o700)
        if self.paths.state.exists() or self.paths.state.is_symlink():
            check_file(self.paths.state, 0o600, "daemon state file")
        result = {
            "initialized": self.paths.state.exists(),
            "schema_version": schema_version(self.paths.state) if self.paths.state.exists() else None,
            "running": False,
            "stale_runtime": False,
            "runtime": None,
            "runtime_error": None,
            "pid": None,
        }
        runtime_path = self.paths.runtime_json
        if runtime_path.exists() or runtime_path.is_symlink():
            try:
                check_file(runtime_path, 0o600, "runtime metadata file")
                data = json.loads(runtime_path.read_text(encoding="utf-8"))
                if type(data) is not dict or set(data) != {
                        "pid", "pid_start_ticks", "started_at", "schema_version", "daemon_key_fingerprint"}:
                    raise ValueError("runtime metadata schema is invalid")
                if (type(data["pid"]) is not int or type(data["pid_start_ticks"]) is not int
                        or type(data["started_at"]) not in (int, float)
                        or type(data["schema_version"]) is not int
                        or type(data["daemon_key_fingerprint"]) is not str):
                    raise ValueError("runtime metadata fields are invalid")
                running = _pid_matches(data["pid"], data["pid_start_ticks"])
                result.update({
                    "running": running,
                    "stale_runtime": not running,
                    "runtime": data,
                    "pid": data["pid"],
                })
            except Exception as exc:
                result.update({
                    "running": False,
                    "stale_runtime": True,
                    "runtime_error": repr(exc),
                })
        return result

    def _pending_approvals(self):
        connection = self.store._connect()
        try:
            rows = connection.execute("SELECT task_id,payload FROM task_state ORDER BY task_id").fetchall()
        finally:
            connection.close()
        pending = []
        for task_id, payload in rows:
            task = _record_from_json(payload)
            if task.state is not TaskState.AWAITING_APPROVAL or task.approval_request is None or task.plan is None:
                continue
            try:
                if canonical_plan_digest(task.plan) != task.plan_digest:
                    raise ValueError("canonical plan digest mismatch")
                risk = normalize_plan_risk(task.plan).value
                requires_human = self.config.policy.requires_human(RiskLevel(risk))
            except Exception:
                risk = "unknown"
                requires_human = True
            request = task.approval_request
            pending.append({
                "task_id": str(task.task_id),
                "objective": task.task.objective,
                "state": task.state.value,
                "revision": int(task.revision),
                "plan_digest": str(task.plan_digest),
                "approval_request_id": request.request_id,
                "plan": _jsonable(task.plan),
                "blast_radius": _jsonable(task.blast_radius),
                "plan_review": _jsonable(task.plan_review),
                "risk": risk,
                "requires_human": requires_human,
                "policy_version": self.config.policy.policy_version,
                "approval_ttl_seconds": self.config.policy.approval_ttl_seconds,
            })
        return pending

    def _decide_approval(self, peer, payload):
        task = self.store.load(payload["task_id"])
        request = task.approval_request
        if (task.state is not TaskState.AWAITING_APPROVAL or request is None or task.plan is None
                or request.task_id != task.task_id or int(request.revision) != payload["plan_revision"]
                or str(request.digest) != payload["plan_digest"] or request.request_id != payload["approval_request_id"]
                or int(task.revision) != payload["plan_revision"] or str(task.plan_digest) != payload["plan_digest"]
                or canonical_plan_digest(task.plan) != task.plan_digest):
            raise PermissionError("task is not awaiting this exact approval request")
        approved = payload["decision"] == "approve"
        if approved:
            self._require_semantic_plan_review(task)
            risk = self._current_risk(task)
            if not self.config.policy.requires_human(risk):
                raise PermissionError("current policy does not authorize human approval for this risk")
        receipt = self.approvals.create_receipt(
            task_id=str(task.task_id), plan_revision=int(task.revision), plan_digest=str(task.plan_digest),
            approval_request_id=request.request_id, approver_uid=peer.actor_id, approver_gid=peer.gid if peer.gid is not None else 0,
            policy_version=self.config.policy.policy_version, decision=payload["decision"],
            ttl_seconds=self.config.policy.approval_ttl_seconds,
        )
        try:
            self.store.record_approval(
                task.task_id,
                ApprovalReceipt(request.request_id, task.task_id, request.revision, request.digest,
                                task.task.requester, approved),
            )
        except Exception:
            raise
        return receipt

    def _current_risk(self, task):
        if task.plan is None or canonical_plan_digest(task.plan) != task.plan_digest:
            raise PermissionError("current canonical plan digest is invalid")
        try:
            return normalize_plan_risk(task.plan)
        except Exception as exc:
            raise PermissionError("current plan risk cannot be classified") from exc

    def _require_semantic_plan_review(self, task):
        try:
            from engineering_gate_core.governance_policy import ReviewMilestone
        except ImportError:
            from ..engineering_gate_core.governance_policy import ReviewMilestone
        risk=self._current_risk(task)
        if self.config.review_policy.semantic_review_required(ReviewMilestone.PLAN_REVIEW,risk):
            reviewed=self.review_store.has_binding(str(task.task_id),int(task.revision),str(task.plan_digest),'plan_review',key_lookup=self.store.get_reviewer_key,policy_version=self.config.review_policy.policy_version,now=_utcnow(),return_snapshot=True)
            if type(reviewed) is not str or len(reviewed)!=64: raise PermissionError('current plan lacks accepted semantic review snapshot evidence')
            # Workspace freshness protects the interval before the first write.
            # Once this task is implementing, the planned writes legitimately
            # change that workspace while the same review binding remains valid.
            if task.state is not TaskState.IMPLEMENTING:
                try: current=_host_platform().material_workspace_digest(task.plan.workspace_root)
                except Exception as exc: raise PermissionError('stale plan review: workspace cannot be verified') from exc
                if current!=reviewed: raise PermissionError('stale plan review: workspace material changed after review')

    def _milestone_review(self, operation, payload):
        try:
            from engineering_gate_core.governance_policy import ReviewMilestone
        except ImportError:
            from ..engineering_gate_core.governance_policy import ReviewMilestone
        try:
            from engineering_gate_core.review_producers import produce_plan_review, produce_result_review
        except ImportError:
            from ..engineering_gate_core.review_producers import produce_plan_review, produce_result_review
        try:
            from engineering_gate_core.review_tools import SnapshotInspector
        except ImportError:
            from ..engineering_gate_core.review_tools import SnapshotInspector
        try:
            from engineering_gate_core.workflow import Event
        except ImportError:
            from ..engineering_gate_core.workflow import Event
        task=self.store.load(payload['task_id'])
        expected=TaskState.PLAN_REVIEW if operation=='review.plan' else TaskState.VERIFYING
        if task.state is not expected or int(task.revision)!=payload['plan_revision'] or str(task.plan_digest)!=payload['plan_digest'] or task.plan is None or canonical_plan_digest(task.plan)!=task.plan_digest:
            raise PermissionError('review binding is stale or task is at the wrong milestone')
        inspector=None
        usage_reservation=None
        ops_state=self.operations.state(str(task.task_id))
        if ops_state['escalation_required'] and (not ops_state['escalation_verified'] or not ops_state.get('escalation_target_provider') or not ops_state.get('escalation_target_model')):
            self.operations.suspend(str(task.task_id),'verified escalation target missing'); raise PermissionError('verified escalation target missing')
        risk_for_usage=self._current_risk(task)
        # The reviewer sees only planned targets and files resolved by the
        # authoritative frozen acceptance bundle at this plan revision.
        frozen_files=()
        if task.plan.verification_commands and task.plan.acceptance_criteria:
            frozen_files=tuple(str(item[0]) for item in self.verification.freeze(task)['bundle_files'])
        review_paths=tuple(sorted({str(op.target) for op in task.plan.operations} | set(frozen_files)))
        semantic_expected=self.config.review_policy.semantic_review_required(__import__('engineering_gate_core.governance_policy',fromlist=['ReviewMilestone']).ReviewMilestone.PLAN_REVIEW if operation=='review.plan' else __import__('engineering_gate_core.governance_policy',fromlist=['ReviewMilestone']).ReviewMilestone.RESULT_REVIEW,risk_for_usage)
        budget=ops_state['budget']
        usage_limits={'max_requests':max(0,int(budget['max_model_calls'])-int(ops_state['model_calls'])),'max_tokens':max(0,int(budget['max_tokens'])-int(ops_state['tokens'])),'max_cost_usd':max(0.0,float(budget['max_cost_usd'])-float(ops_state['cost']))}
        if semantic_expected:
            import uuid
            provider=getattr(self.reviewer_provider,'identity',None)
            usage_reservation=self.operations.reserve_model_call(str(task.task_id),binding=(int(task.revision),str(task.plan_digest)),request_id=uuid.uuid4().hex,provider_id=getattr(provider,'reviewer_provider',None),model_id=None)
        def reconcile(result=None):
            if usage_reservation is None: return
            called=result is None or (result.semantic_required and not result.cached)
            if not called:
                self.operations.reconcile_model_call(usage_reservation,model_calls=0,provider_id=getattr(getattr(self.reviewer_provider,'identity',None),'reviewer_provider',None),model_id=None)
                return
            raw=getattr(self.reviewer_provider,'last_usage',None)
            if raw:
                try:
                    from engineering_gate_core.usage_evidence import SignedUsageReport,verify_signed_usage_report
                    try:
                        from engineering_gate_core.review_evidence import _pairs
                    except ImportError:
                        from ..engineering_gate_core.review_evidence import _pairs
                    report=SignedUsageReport(raw['payload'],raw['signature']); rp=__import__('json').loads(raw['payload'].decode(),object_pairs_hook=_pairs)
                    verified=verify_signed_usage_report(report,self.store.get_reviewer_key(rp['key_id']),now=_utcnow(),task_id=str(task.task_id),plan_revision=int(task.revision),plan_digest=str(task.plan_digest),review_id=result.verified_evidence.review_id if result and result.verified_evidence else None)
                    if ops_state['escalation_required'] and (verified['provider_id'],verified['model_id'])!=(ops_state['escalation_target_provider'],ops_state['escalation_target_model']): raise ValueError('escalation target mismatch')
                    self.operations.reconcile_model_call(usage_reservation,tokens=verified['tokens'],cost_usd=verified['cost_usd'],token_measurement=verified['token_measurement'],cost_measurement=verified['cost_measurement'],provider_id=verified['provider_id'],model_id=verified['model_id'],request_count=verified['request_count'])
                    if (verified['token_measurement']=='unavailable' or verified['cost_measurement']=='unavailable') and risk_for_usage.value in ('high','critical'):
                        self.operations.suspend(str(task.task_id),'mandatory usage measurement unavailable'); raise PermissionError('mandatory usage measurement unavailable')
                    return
                except Exception as e:
                    status=self.operations.db.execute('SELECT status FROM reservations WHERE request_id=?',(usage_reservation,)).fetchone()
                    if status and status[0]!='reserved': raise
                    if ops_state['escalation_required']:
                        self.operations.reconcile_model_call(usage_reservation,model_calls=getattr(self.reviewer_provider,'request_count',1),token_measurement='unavailable',cost_measurement='unavailable',provider_id=getattr(getattr(self.reviewer_provider,'identity',None),'reviewer_provider',None),model_id=None)
                        self.operations.suspend(str(task.task_id),'escalation usage report missing, invalid or mismatched'); raise PermissionError('escalation usage report invalid') from e
            if ops_state['escalation_required']:
                self.operations.reconcile_model_call(usage_reservation,model_calls=getattr(self.reviewer_provider,'request_count',1),token_measurement='unavailable',cost_measurement='unavailable',provider_id=getattr(getattr(self.reviewer_provider,'identity',None),'reviewer_provider',None),model_id=None)
                self.operations.suspend(str(task.task_id),'escalation usage report missing'); raise PermissionError('escalation usage report required')
            self.operations.reconcile_model_call(usage_reservation,model_calls=getattr(self.reviewer_provider,'request_count',1),provider_id=getattr(getattr(self.reviewer_provider,'identity',None),'reviewer_provider',None),model_id=None)
        if operation=='review.plan':
            # Freeze an immutable content snapshot before semantic inspection.
            snap=_host_platform().create_snapshot(task.plan.workspace_root,self.paths.snapshots)
            tree=_host_platform().verify_snapshot(snap)
            inspector=SnapshotInspector(snap['path'],expected_digest=tree,allowed_paths=review_paths)
            try: result=produce_plan_review(task,policy=self.config.review_policy,provider=self.reviewer_provider,cache=self.review_store,key_lookup=self.store.get_reviewer_key,inspector=inspector,usage_limits=usage_limits)
            except Exception:
                reconcile(); raise
            reconcile(result)
            artifact=result.artifact
            self.review_store.record(result.evidence_digest,result.signed_evidence,result.verified_evidence,deterministic=result.deterministic)
            if artifact.verdict.value!='approved':
                try:
                    from engineering_gate_core.operations_policy import plan_review_failure_fingerprint
                except ImportError:
                    from ..engineering_gate_core.operations_policy import plan_review_failure_fingerprint
                fp=plan_review_failure_fingerprint((str(task.task_id),int(task.revision),str(task.plan_digest)),_jsonable(artifact.findings))
                if not self.operations.record_correction(str(task.task_id),fp,'review_failure'): raise PermissionError('operational review failure limit reached; task suspended')
                if self.operations.state(str(task.task_id))['review_failures'] >= self.config.escalation_policy.failure_threshold:
                    self.operations.require_escalation(str(task.task_id),'plan review failure threshold reached')
                    self.operations.suspend(str(task.task_id),'required model escalation unavailable')
                    raise PermissionError('required model escalation unavailable; task suspended')
            self.store.transition(task.task_id,Event.PLAN_REVIEW_PASSED if artifact.verdict.value=='approved' else Event.PLAN_REVIEW_FAILED,artifact)
        else:
            frozen,snapshot,bound=self.verification.get(str(task.task_id),int(task.revision),str(task.plan_digest))
            if snapshot is None or bound is None: raise PermissionError('daemon-owned verification snapshot is missing')
            tree=_host_platform().verify_snapshot(snapshot)
            if tree!=bound.get('snapshot_tree_digest'): raise PermissionError('verification snapshot tree digest is invalid')
            inspector=SnapshotInspector(snapshot['path'],expected_digest=tree,allowed_paths=review_paths)
            try: result=produce_result_review(task,policy=self.config.review_policy,provider=self.reviewer_provider,cache=self.review_store,key_lookup=self.store.get_reviewer_key,inspector=inspector,usage_limits=usage_limits)
            except Exception:
                reconcile(); raise
            reconcile(result)
            artifact=result.artifact
            self.review_store.record(result.evidence_digest,result.signed_evidence,result.verified_evidence,deterministic=result.deterministic)
            try:
                from engineering_gate_core.models import ReviewVerdict
            except ImportError:
                from ..engineering_gate_core.models import ReviewVerdict
            event={ReviewVerdict.PASS:Event.RESULT_REVIEW_PASSED,ReviewVerdict.IMPLEMENT_FIX:Event.IMPLEMENTATION_FIX_REQUIRED,ReviewVerdict.REPLAN:Event.REPLAN_REQUIRED}[artifact.verdict]
            if artifact.verdict is not ReviewVerdict.PASS:
                try:
                    from engineering_gate_core.operations_policy import result_review_correction_fingerprint
                except ImportError:
                    from ..engineering_gate_core.operations_policy import result_review_correction_fingerprint
                fp=result_review_correction_fingerprint((str(task.task_id),int(task.revision),str(task.plan_digest)),artifact.verdict.value,_jsonable(artifact.findings),_jsonable(task.verification))
                if not self.operations.record_correction(str(task.task_id),fp,'correction'): raise PermissionError('operational correction limit reached; task suspended')
                if self.operations.state(str(task.task_id))['corrections'] >= self.config.escalation_policy.failure_threshold:
                    self.operations.require_escalation(str(task.task_id),'result review correction threshold reached')
                    self.operations.suspend(str(task.task_id),'required model escalation unavailable')
                    raise PermissionError('required model escalation unavailable; task suspended')
            else:
                self.operations.db.execute('UPDATE tasks SET no_progress=0 WHERE task_id=?',(str(task.task_id),))
            self.store.transition(task.task_id,event,artifact)
        return {'task_id':str(task.task_id),'state':self.store.load(str(task.task_id)).state.value,'verdict':artifact.verdict.value,'semantic_required':result.semantic_required,'cached':result.cached}

    def _match_current_approval(self, task, payload, expected_state):
        request = task.approval_request
        if (task.state is not expected_state or request is None or task.plan is None
                or request.task_id != task.task_id or int(request.revision) != payload["plan_revision"]
                or str(request.digest) != payload["plan_digest"] or request.request_id != payload["approval_request_id"]
                or int(task.revision) != payload["plan_revision"] or str(task.plan_digest) != payload["plan_digest"]
                or canonical_plan_digest(task.plan) != task.plan_digest):
            raise PermissionError("task does not match this exact current approval binding")
        return request

    def _create_waiver(self, peer, payload):
        task = self.store.load(payload["task_id"])
        self._match_current_approval(task, payload, TaskState.AWAITING_APPROVAL)
        risk = self._current_risk(task)
        policy = self.config.policy
        if policy.requires_human(risk):
            raise PermissionError("current policy requires human approval for this risk")
        waiver = self.approvals.create_waiver(
            task_id=str(task.task_id), plan_revision=int(task.revision), plan_digest=str(task.plan_digest),
            approval_request_id=task.approval_request.request_id, policy_version=policy.policy_version,
            risk_level=risk.value, ttl_seconds=policy.approval_ttl_seconds)
        self.store.record_approval(task.task_id, ApprovalReceipt(
            task.approval_request.request_id, task.task_id, task.approval_request.revision,
            task.approval_request.digest, task.task.requester, True))
        return waiver

    def _consume_waiver(self, peer, payload):
        task = self.store.load(payload["task_id"])
        self._match_current_approval(task, payload, TaskState.APPROVED)
        if task.approval is None or not task.approval.approved:
            raise PermissionError("task has no approved lifecycle binding")
        risk = self._current_risk(task)
        policy = self.config.policy
        if policy.requires_human(risk):
            raise PermissionError("current policy requires human approval for this risk")
        consumed = self.approvals.consume_waiver(
            waiver_id=payload["waiver_id"], task_id=payload["task_id"],
            plan_revision=payload["plan_revision"], plan_digest=payload["plan_digest"],
            approval_request_id=payload["approval_request_id"], policy_version=policy.policy_version,
            risk_level=risk.value, actor_uid=peer.actor_id)
        self._record_consumption(task, "waiver", payload["waiver_id"])
        return {"consumed": True, "waiver": consumed}

    def _consume_approval(self, peer, payload):
        task = self.store.load(payload["task_id"])
        if (task.state is not TaskState.APPROVED or task.approval is None
                or int(task.revision) != payload["plan_revision"] or str(task.plan_digest) != payload["plan_digest"]
                or task.approval.request_id != payload["approval_request_id"]):
            raise PermissionError("receipt does not match current approved task revision")
        # Policy is re-evaluated at use time. A receipt minted under an older
        # policy cannot silently outlive a policy change.
        if task.plan is None:
            raise PermissionError("approved task has no current plan")
        try:
            risk = normalize_plan_risk(task.plan)
        except Exception as exc:
            raise PermissionError("current plan risk cannot be classified") from exc
        if not self.config.policy.requires_human(risk):
            raise PermissionError("human receipt is no longer required by current policy")
        self._require_semantic_plan_review(task)
        stored = self.approvals.get_receipt(payload["receipt_id"])
        if stored["policy_version"] != self.config.policy.policy_version:
            raise PermissionError("approval receipt policy version is stale")
        receipt = self.approvals.consume_receipt(
            receipt_id=payload["receipt_id"], task_id=payload["task_id"],
            plan_revision=payload["plan_revision"], plan_digest=payload["plan_digest"],
            approval_request_id=payload["approval_request_id"], actor_uid=peer.actor_id,
        )
        self._record_consumption(task, "receipt", payload["receipt_id"])
        return {"consumed": True, "receipt": receipt}

    def _require_execution_binding(self, payload):
        task = self.store.load(payload["task_id"])
        request = task.approval_request
        if (task.state not in (TaskState.APPROVED, TaskState.IMPLEMENTING) or task.approval is None or not task.approval.approved
                or task.approval_consumption is None or task.plan is None or request is None
                or int(task.revision) != payload["plan_revision"] or str(task.plan_digest) != payload["plan_digest"]
                or request.request_id != payload["approval_request_id"] or task.approval.request_id != request.request_id
                or canonical_plan_digest(task.plan) != task.plan_digest
                or task.plan.workspace_identity is None
                or capture_workspace_identity(task.plan.workspace_root) != task.plan.workspace_identity):
            raise PermissionError("current approved task and consumed approval binding required")
        self._require_semantic_plan_review(task)
        binding = task.approval_consumption
        records = self.approvals.list_receipts(str(task.task_id)) if binding.kind == "receipt" else self.approvals.list_waivers(str(task.task_id)) if binding.kind == "waiver" else []
        key = "receipt_id" if binding.kind == "receipt" else "waiver_id"
        matched = any(item.get(key) == binding.artifact_id and item.get("consumed_at") is not None
            and item.get("task_id") == str(task.task_id) and item.get("plan_revision") == int(task.revision)
            and item.get("plan_digest") == str(task.plan_digest) and item.get("approval_request_id") == request.request_id
            and item.get("policy_version") == self.config.policy.policy_version
            and item.get("integrity_digest" if binding.kind == "waiver" else "receipt_digest") ==
                (self.approvals._waiver_digest(item) if binding.kind == "waiver" else _receipt_digest(item))
            and (self.approvals.receipt_consumption_audited(binding.artifact_id, str(task.task_id)) if binding.kind == "receipt" else self.approvals.waiver_consumption_audited(binding.artifact_id, str(task.task_id))) for item in records)
        if not matched: raise PermissionError("durable approval consumption is invalid")
        return task, binding

    def _execution_apply(self, payload):
        with _host_platform().workspace_lock(self.paths):
            return self._execution_apply_locked(payload)

    def _execution_apply_locked(self, payload):
        task, binding = self._require_execution_binding(payload)
        if payload["operation_kind"] != "write": raise PermissionError("only local WRITE is supported")
        planned_ops=tuple(task.plan.operations)
        if any(op.kind is not OperationKind.WRITE for op in planned_ops):
            raise PermissionError("plan contains an unsupported operation kind")
        planned_targets=tuple(op.target for op in planned_ops)
        if not planned_targets or len(planned_targets)!=len(set(planned_targets)):
            raise PermissionError("plan contains duplicate or ambiguous WRITE targets")
        from pathlib import PureWindowsPath
        for planned_target in planned_targets:
            if (type(planned_target) is not str or "\\" in planned_target or "\x00" in planned_target
                    or planned_target.startswith("/") or PureWindowsPath(planned_target).drive
                    or any(x in ("", ".", "..") for x in planned_target.split("/"))):
                raise PermissionError("plan contains a non-canonical WRITE target")
        # Legacy approved plans without structured commands remain executable for
        # Phase 4 compatibility; they cannot enter daemon verification lifecycle.
        frozen_ready=bool(task.plan.verification_commands and task.plan.acceptance_criteria)
        if frozen_ready:
            frozen=self.verification.freeze(task)
            try:
                from engineering_gate_verification.frozen import digest_file
            except ImportError:
                from ..engineering_gate_verification.frozen import digest_file
            for test in frozen["required_tests"]:
                for name, expected in test["test_file_digests"]:
                    test_path=Path(task.plan.workspace_root)/name
                    if not test_path.is_file() or digest_file(test_path)!=expected:
                        raise PermissionError("acceptance test changed since freeze")
        if payload["target"] not in set(planned_targets):
            raise PermissionError("target is not present in current plan")
        target=payload["target"]
        if "\\" in target or "\x00" in target or target.startswith("/") or PureWindowsPath(target).drive or any(x in ("", ".", "..") for x in target.split("/")):
            raise PermissionError("target is not canonical relative path")
        digest=canonical_operation_digest("write",target,payload["content"])
        now=_utcnow(); expires=now.replace(microsecond=0)+__import__("datetime").timedelta(seconds=30)
        budget=len(planned_targets)
        operation=json.dumps({"kind":"write","target":target},sort_keys=True,separators=(",",":"))
        try: permit_id=self.permits.reserve(task_id=str(task.task_id),plan_revision=int(task.revision),plan_digest=str(task.plan_digest),workspace=task.plan.workspace_identity.canonical_path,operation=operation,digest=digest,budget=budget,expires_at=expires.strftime("%Y-%m-%dT%H:%M:%SZ"),now=now.strftime("%Y-%m-%dT%H:%M:%SZ"))
        except PermitLedgerError as exc: raise PermissionError(str(exc)) from exc
        try:
            secret=_read_owned(self.paths.daemon_private_key, owner=current_uid(), group=current_gid(), mode=0o600, length=32)
            fields={"schema_version":1,"signature_algorithm":"Ed25519","permit_id":permit_id,"authorization_id":permit_id,
                "task_id":str(task.task_id),"plan_revision":int(task.revision),"plan_digest":str(task.plan_digest),
                "operation_kind":"write","target":target,"argument_digest":digest,
                "workspace_identity":{"canonical_path":task.plan.workspace_identity.canonical_path,"device":task.plan.workspace_identity.device,"inode":task.plan.workspace_identity.inode},
                "approval_consumption_kind":binding.kind,"approval_consumption_artifact_id":binding.artifact_id,
                "policy_version":self.config.policy.policy_version,"issued_at":now.strftime("%Y-%m-%dT%H:%M:%SZ"),"expires_at":expires.strftime("%Y-%m-%dT%H:%M:%SZ"),"nonce":uuid4().hex}
            signed=sign_execution_permit(fields,secret)
            marker=self.paths.worker_socket_dir/('cancel-'+str(task.task_id))
            self.operations.mark_in_flight(str(task.task_id),'execution.apply')
            # Durable worker work includes directory fsync and replay-ledger
            # commit; under I/O contention that exceeded the old 2s deadline.
            # Keep the bound below the 15s IPC client deadline so callers get a
            # definitive result instead of an abandoned committed write.
            result=_host_platform().dispatch_execution(
                self.paths, permit_id=permit_id, permit=signed.canonical_payload.hex(),
                signature=signed.signature.hex(), target=target, content=payload["content"],
                cancellation_marker=str(marker), authority_private_key=secret, timeout=10.0)
            if type(result) is not dict or set(result)!={"ok","digest","uncertain"} or type(result["uncertain"]) is not bool:
                self.permits.finish(permit_id,"CONSUMED_UNCERTAIN",at=_utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),detail="malformed worker response")
                raise PermissionError("worker response malformed; outcome uncertain")
            self.operations.finish(str(task.task_id),'uncertain' if result['uncertain'] else 'definitive')
            if result["uncertain"]:
                self.permits.finish(permit_id,"CONSUMED_UNCERTAIN",at=_utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),detail="worker reported uncertain outcome")
                raise PermissionError("worker outcome uncertain; operation cannot be retried")
            if result["ok"] is not True or type(result["digest"]) is not str or re.fullmatch(r"[0-9a-f]{64}", result["digest"]) is None:
                self.permits.finish(permit_id,"CONSUMED",at=_utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),detail="worker definitive denial")
                raise PermissionError("worker denied execution")
            expected_artifact_digest = hashlib.sha256(payload["content"].encode("utf-8")).hexdigest()
            if result["digest"] != expected_artifact_digest:
                self.permits.finish(permit_id,"CONSUMED_UNCERTAIN",at=_utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),detail="worker artifact digest mismatch")
                raise PermissionError("worker artifact digest mismatch; outcome uncertain")
            self.permits.finish(permit_id,"CONSUMED",at=_utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),detail="write completed")
            try:
                from engineering_gate_core.models import ExecutionPermit, MutationScope, NormalizedOperation
            except ImportError:
                from ..engineering_gate_core.models import ExecutionPermit, MutationScope, NormalizedOperation
            try:
                from engineering_gate_core.models import OperationKind as CoreOperationKind
            except ImportError:
                from ..engineering_gate_core.models import OperationKind as CoreOperationKind
            try:
                from engineering_gate_core.workflow import Event
            except ImportError:
                from ..engineering_gate_core.workflow import Event
            all_writes_done=self.permits.consumed_count(task_id=str(task.task_id),plan_revision=int(task.revision),plan_digest=str(task.plan_digest),workspace=task.plan.workspace_identity.canonical_path)==budget
            if frozen_ready and all_writes_done:
                frozen, old_snapshot, _ = self.verification.get(str(task.task_id), int(task.revision), str(task.plan_digest))
                if old_snapshot is None:
                    try:
                        from engineering_gate_verification.frozen import digest_file
                    except ImportError:
                        from ..engineering_gate_verification.frozen import digest_file
                    for test in frozen["required_tests"]:
                        for name, expected in test["test_file_digests"]:
                            test_path = Path(task.plan.workspace_root) / name
                            if not test_path.is_file() or digest_file(test_path) != expected:
                                raise PermissionError("acceptance test changed since freeze")
                    snapshot=_host_platform().create_verification_snapshot(self.paths, task.plan.workspace_root)
                    try:
                        from engineering_gate_verification.manifest import RequiredTest, VerificationManifest, _hash
                    except ImportError:
                        from ..engineering_gate_verification.manifest import RequiredTest, VerificationManifest, _hash
                    tests=tuple(RequiredTest(t['test_id'],tuple(t['criterion_ids']),tuple(t['argv']),t['timeout_seconds'],t['output_cap_bytes'],tuple(tuple(x) for x in t['test_file_digests']),t['adapter'],tuple(t['required_test_ids'])) for t in frozen['required_tests'])
                    tree=_host_platform().verify_snapshot(snapshot)
                    body={'task_id':str(task.task_id),'plan_revision':int(task.revision),'plan_digest':str(task.plan_digest),'snapshot_id':snapshot['snapshot_id'],'snapshot_tree_digest':tree,'acceptance_criteria':tuple(tuple(x) for x in frozen['acceptance_criteria']),'required_tests':tests,'bundle_files':tuple(tuple(x) for x in frozen['bundle_files']),'bundle_digest':frozen['bundle_digest']}
                    manifest=VerificationManifest(**body,digest=_hash({'task_id':body['task_id'],'plan_revision':body['plan_revision'],'plan_digest':body['plan_digest'],'snapshot_id':body['snapshot_id'],'snapshot_tree_digest':tree,'acceptance_criteria':[list(x) for x in body['acceptance_criteria']],'required_tests':[{'test_id':t.test_id,'criterion_ids':list(t.criterion_ids),'argv':list(t.argv),'timeout_seconds':t.timeout_seconds,'output_cap_bytes':t.output_cap_bytes,'test_file_digests':[list(x) for x in t.test_file_digests],'adapter':t.adapter,'required_test_ids':list(t.required_test_ids)} for t in tests],'bundle_files':[list(x) for x in body['bundle_files']],'bundle_digest':body['bundle_digest']}))
                    self.verification.bind_snapshot(str(task.task_id),int(task.revision),str(task.plan_digest),snapshot,manifest.payload() | {'digest':manifest.digest})
            if task.state is TaskState.APPROVED:
                scope=tuple(NormalizedOperation(CoreOperationKind.WRITE,op.target,op.rationale) for op in planned_ops)
                self.store.transition(task.task_id,Event.IMPLEMENTATION_STARTED,ExecutionPermit(task.task_id,task.revision,task.plan_digest,MutationScope(scope)))
            return {"permit_id":permit_id,"artifact_digest":result["digest"]}
        except PermissionError as exc:
            uncertain="uncertain" in str(exc).lower() or "malformed" in str(exc).lower()
            try: self.permits.finish(permit_id,"CONSUMED",at=_utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),detail="definitive dispatch denial")
            except Exception: pass
            if uncertain:
                try: self.permits.finish(permit_id,"CONSUMED_UNCERTAIN",at=_utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),detail="worker outcome ambiguous")
                except Exception: pass
            raise
        except Exception as exc:
            try: self.permits.finish(permit_id,"CONSUMED_UNCERTAIN",at=_utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),detail=type(exc).__name__)
            except Exception: pass
            raise PermissionError("worker outcome uncertain; operation cannot be retried") from exc

    def _execution_apply_remote(self, payload):
        self._require_execution_binding(payload)
        from .remote import RemoteOperation, RemoteDenied
        operation = RemoteOperation(payload["connector_id"], payload["resource"], payload["action"],
                                    payload["parameters_digest"], payload["credential_ref"])
        registry = getattr(self, "remote_connectors", None)
        if registry is None:
            raise PermissionError("remote connectors are not configured; operation denied")
        try:
            return registry.dispatch(operation)
        except RemoteDenied as exc:
            raise PermissionError(str(exc)) from exc

    def _dispatch_request(self, peer, request_id, operation, payload):
        actor_id = getattr(peer, "actor_id", peer.uid)
        role = self.config.role_for_actor(actor_id)
        if role is None:
            raise PermissionError("peer UID is not an authorized daemon role")
        if operation not in ROLE_PERMISSIONS.get(role, frozenset()):
            raise PermissionError("role is not permitted to invoke this operation")
        if operation == "oversight.read":
            if role != "oversight": raise PermissionError("only oversight role may read projections")
            try:
                from engineering_gate_oversight.projection import OversightProjection
            except ImportError:
                from ..engineering_gate_oversight.projection import OversightProjection
            return OversightProjection(self.paths).read(payload["view"], task_id=payload.get("task_id"), limit=payload.get("limit",50), offset=payload.get("offset",0), filter=payload.get("filter"))
        if operation == 'task.assign_owner':
            if role != 'approver': raise PermissionError('only an approver may assign task ownership')
            task=self.store.load(payload['task_id'])
            if payload['owner_uid'] not in self.config.builder_uids:
                raise PermissionError('owner UID is not a configured builder')
            self.operations.assign_builder_owner(str(task.task_id),payload['owner_uid'],authority_uid=actor_id)
            return {'task_id':str(task.task_id),'owner_uid':payload['owner_uid'],'authority_uid':actor_id}
        # Ownership comes from a trusted approver assignment, never from payload
        # or first-builder use. Approvers retain independent permissions.
        if role == 'builder' and operation not in ('health', 'approval.pending'):
            task_id=payload.get('task_id')
            if task_id:
                task=self.store.load(task_id)
                self.operations.require_builder_owner(str(task.task_id),actor_id)
        if operation not in ("health", "approval.pending", "task.status", "operations.status", "operations.cancel", "operations.attest_escalation"):
            task_id=payload.get('task_id')
            if task_id:
                task=self.store.load(task_id)
                if task.plan is None or canonical_plan_digest(task.plan)!=task.plan_digest: raise PermissionError('operational task binding is invalid')
                risk=self._current_risk(task)
                self.operations.ensure_task(str(task.task_id),int(task.revision),str(task.plan_digest),risk,self.config.operations_policy.budget_for(risk))
                self.operations.check_or_deny(str(task.task_id),operation,(int(payload.get('plan_revision',task.revision)),str(payload.get('plan_digest',task.plan_digest))))
                self.operations.record_telemetry(str(task.task_id),operation,{'actor_uid':actor_id})
        if operation == 'operations.status': return self.operations.state(payload['task_id']) | {'telemetry':self.operations.telemetry(payload['task_id']),'billing_reconciliation':self.operations.billing_reconciliation(payload['task_id'])}
        if operation == 'operations.cancel':
            task=self.store.load(payload['task_id']);
            if int(task.revision)!=payload['plan_revision'] or str(task.plan_digest)!=payload['plan_digest']: raise PermissionError('cancellation binding is stale')
            self.operations.ensure_task(str(task.task_id),int(task.revision),str(task.plan_digest),self._current_risk(task),self.config.operations_policy.budget_for(self._current_risk(task)))
            self.operations.request_cancel(str(task.task_id),f'actor:{actor_id}',payload['reason'])
            try:
                from engineering_gate_core.cancellation import build_cancellation_payload, write_cancellation_marker
            except ImportError:
                from ..engineering_gate_core.cancellation import build_cancellation_payload, write_cancellation_marker
            marker=self.paths.worker_socket_dir/('cancel-'+str(task.task_id))
            payload=build_cancellation_payload(str(task.task_id),int(task.revision),str(task.plan_digest),actor_id,payload['reason'])
            secret=_read_owned(self.paths.daemon_private_key,owner=current_uid(),group=current_gid(),mode=0o600,length=32)
            try:
                write_cancellation_marker(marker,payload,secret)
            except FileExistsError:
                pass
            return {'cancelled':True,'status':self.operations.state(str(task.task_id))['status']}
        if operation == 'operations.attest_escalation':
            task=self.store.load(payload['task_id']);self.operations.ensure_task(str(task.task_id),int(task.revision),str(task.plan_digest),self._current_risk(task),self.config.operations_policy.budget_for(self._current_risk(task)))
            try:
                from engineering_gate_core.operations_policy import verify_model_attestation
            except ImportError:
                from ..engineering_gate_core.operations_policy import verify_model_attestation
            if not verify_model_attestation(payload['attestation'],payload['signature'],self.store.get_reviewer_key,task_id=str(task.task_id),plan_revision=int(task.revision),plan_digest=str(task.plan_digest),required_capability=self.config.escalation_policy.required_capability):
                self.operations.suspend(str(task.task_id),'model escalation attestation invalid or unverifiable');raise PermissionError('model escalation attestation is invalid or unverifiable')
            self.operations.accept_verified_escalation(str(task.task_id),payload['attestation']);return {'verified':True}
        if operation == "health":
            return {"protocol_version": PROTOCOL_VERSION, "schema_version": self._report["schema_version"],
                    "daemon_key_fingerprint": self._report["daemon_key_fingerprint"],
                    "release_version": self._report.get("release_version", "unknown")}
        if operation == "task.status":
            task = self.store.load(payload["task_id"])
            return {
                "task_id": str(task.task_id), "state": task.state.value, "revision": int(task.revision),
                "plan_digest": str(task.plan_digest),
                "approval_request_id": None if task.approval_request is None else task.approval_request.request_id,
                "approved": bool(task.approval.approved) if task.approval is not None else None,
            }
        if operation == "approval.pending":
            return {"tasks": self._pending_approvals()}
        if operation == "approval.request":
            task = self.store.load(payload["task_id"])
            if (task.state is not TaskState.AWAITING_APPROVAL or task.plan is None
                    or int(task.revision) != payload["plan_revision"]
                    or str(task.plan_digest) != payload["plan_digest"]
                    or canonical_plan_digest(task.plan) != task.plan_digest):
                raise PermissionError("task is not awaiting this exact current plan")
            try:
                from engineering_gate_core.models import ApprovalRequest
            except ImportError:
                from ..engineering_gate_core.models import ApprovalRequest
            try:
                from engineering_gate_core.workflow import Event
            except ImportError:
                from ..engineering_gate_core.workflow import Event
            if task.approval_request is not None:
                return {"request_id": task.approval_request.request_id}
            request = ApprovalRequest(task.task_id, task.revision, task.plan_digest, uuid4().hex)
            updated = self.store.transition(task.task_id, Event.APPROVAL_REQUESTED, request)
            return {"request_id": updated.approval_request.request_id}
        if operation == "approval.decide":
            return self._decide_approval(peer, payload)
        if operation == "approval.consume":
            return self._consume_approval(peer, payload)
        if operation == "approval.waiver":
            return self._create_waiver(peer, payload)
        if operation == "approval.consume_waiver":
            return self._consume_waiver(peer, payload)
        if operation == "execution.apply":
            return self._execution_apply(payload)
        if operation == "execution.apply_remote":
            return self._execution_apply_remote(payload)
        if operation == "verification.freeze":
            task=self.store.load(payload['task_id'])
            if task.revision!=payload['plan_revision'] or task.plan_digest!=payload['plan_digest'] or task.state is not TaskState.APPROVED: raise PermissionError('verification freeze binding is stale')
            return {'frozen':True,'task_id':str(task.task_id),'plan_revision':int(task.revision),'plan_digest':str(task.plan_digest)} | {'spec_digest':hashlib.sha256(json.dumps(self.verification.freeze(task),sort_keys=True,separators=(',',':')).encode()).hexdigest()}
        if operation == "verification.run":
            return self._verification_run(payload)
        if operation in ("review.plan","review.result"):
            return self._milestone_review(operation,payload)
        if operation == "handoff.record": return self._record_handoff(payload)
        raise PermissionError("operation is not permitted")

    def _record_handoff(self,payload):
        try:
            from engineering_gate_core.models import Evidence,Handoff,TaskState
        except ImportError:
            from ..engineering_gate_core.models import Evidence,Handoff,TaskState
        try:
            from engineering_gate_core.workflow import Event
        except ImportError:
            from ..engineering_gate_core.workflow import Event
        task=self.store.load(payload['task_id'])
        if task.state is not TaskState.HANDOFF or task.plan is None or task.revision!=payload['plan_revision'] or task.plan_digest!=payload['plan_digest'] or canonical_plan_digest(task.plan)!=task.plan_digest:
            raise PermissionError('handoff binding is stale or task is not awaiting handoff')
        if task.result_review is None or task.result_review.verdict.value!='pass' or not task.verification:
            raise PermissionError('passed result review and verification are required for handoff')
        verification_digest=hashlib.sha256(json.dumps(_jsonable(task.verification),sort_keys=True,separators=(',',':')).encode()).hexdigest()
        evidence=(Evidence('plan:'+str(task.plan_digest),'authoritative approved plan'),Evidence('verification:'+verification_digest,'daemon accepted verification evidence'),Evidence('result-review:'+str(task.plan_digest),'passed semantic result review'))
        artifact=Handoff('Completed verified task '+str(task.task_id),evidence)
        updated=self.store.transition(task.task_id,Event.HANDOFF_RECORDED,artifact)
        self.operations.mark_completed(str(task.task_id))
        target=self.paths.data_dir/'handoffs'/str(task.task_id)
        target.parent.mkdir(mode=0o700,parents=True,exist_ok=True); raw=json.dumps({'task_id':str(task.task_id),'plan_revision':int(task.revision),'plan_digest':str(task.plan_digest),'summary':artifact.summary,'evidence':[{'evidence_id':x.evidence_id,'description':x.description} for x in evidence]},sort_keys=True,separators=(',',':')).encode()
        fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
        with os.fdopen(fd,'wb') as f: f.write(raw)
        return {'state':updated.state.value,'handoff_artifact':str(target)}

    def _verification_run(self,payload):
        task=self.store.load(payload['task_id'])
        if task.state is not TaskState.IMPLEMENTING or task.revision!=payload['plan_revision'] or task.plan_digest!=payload['plan_digest']: raise PermissionError('verification task binding is stale')
        frozen,snapshot,bound=self.verification.get(payload['task_id'],payload['plan_revision'],payload['plan_digest'])
        if snapshot is None: raise PermissionError('daemon snapshot missing')
        try:
            from engineering_gate_verification.manifest import RequiredTest, VerificationManifest, _hash
        except ImportError:
            from ..engineering_gate_verification.manifest import RequiredTest, VerificationManifest, _hash
        tests=tuple(RequiredTest(t['test_id'],tuple(t['criterion_ids']),tuple(t['argv']),t['timeout_seconds'],t['output_cap_bytes'],tuple(tuple(x) for x in t['test_file_digests']),t['adapter'],tuple(t['required_test_ids'])) for t in frozen['required_tests'])
        for t in tests:
            for name,digest in t.test_file_digests:
                p=Path(snapshot['path'])/name
                try:
                    from engineering_gate_verification.frozen import digest_file
                except ImportError:
                    from ..engineering_gate_verification.frozen import digest_file
                if not p.is_file() or digest_file(p)!=digest: raise PermissionError('acceptance test changed since freeze')
        tree=_host_platform().verify_snapshot(snapshot)
        base={'task_id':frozen['task_id'],'plan_revision':frozen['plan_revision'],'plan_digest':frozen['plan_digest'],'snapshot_id':snapshot['snapshot_id'],'snapshot_tree_digest':tree,'acceptance_criteria':tuple(tuple(x) for x in frozen['acceptance_criteria']),'required_tests':tests,'bundle_files':tuple(tuple(x) for x in frozen['bundle_files']),'bundle_digest':frozen['bundle_digest']}
        manifest=VerificationManifest(**base,digest=_hash({'task_id':base['task_id'],'plan_revision':base['plan_revision'],'plan_digest':base['plan_digest'],'snapshot_id':base['snapshot_id'],'snapshot_tree_digest':tree,'acceptance_criteria':[list(x) for x in base['acceptance_criteria']],'required_tests':[{'test_id':t.test_id,'criterion_ids':list(t.criterion_ids),'argv':list(t.argv),'timeout_seconds':t.timeout_seconds,'output_cap_bytes':t.output_cap_bytes,'test_file_digests':[list(x) for x in t.test_file_digests],'adapter':t.adapter,'required_test_ids':list(t.required_test_ids)} for t in tests],'bundle_files':[list(x) for x in base['bundle_files']],'bundle_digest':base['bundle_digest']}))
        if bound and bound.get('digest') != manifest.digest: raise PermissionError('stale manifest binding')
        try:
            output=self.paths.runtime/'verification-result.json'
            report=_host_platform().dispatch_verification(
                self.paths, manifest, snapshot['path'], output, timeout=120,
                cancellation_marker=str(self.paths.worker_socket_dir/('cancel-'+str(task.task_id))),
                cancellation_public_key=str(self.paths.worker_socket_dir/'daemon-authorization.pub'))
            evidence=[]
            try:
                from engineering_gate_core.models import _issue_observed_evidence, _ISSUER as _OBSERVED_EVIDENCE_ISSUER
            except ImportError:
                from ..engineering_gate_core.models import _issue_observed_evidence, _ISSUER as _OBSERVED_EVIDENCE_ISSUER
            for result in report['observations']:
                test=next((t for t in tests if t.test_id==result.get('test_id')),None)
                if test is None: continue
                for criterion in test.criterion_ids:
                    now=_utcnow().isoformat()
                    evidence.append(_issue_observed_evidence(_OBSERVED_EVIDENCE_ISSUER,task_id=task.task_id,plan_revision=int(task.revision),plan_digest=str(task.plan_digest),criterion_id=criterion,argv=test.argv,workspace_identity=task.plan.workspace_identity,started_at=result.get('started_at',now),completed_at=result.get('completed_at',now),exit_code=result.get('exit_code') if type(result.get('exit_code')) is int else 125,stdout_digest=result.get('stdout_digest','0'*64),stderr_digest=result.get('stderr_digest','0'*64),output_summary=result.get('summary','')[:512],timed_out=bool(result.get('timed_out')),execution_id=manifest.digest))
            accepted=report['accepted'] and len(evidence)==sum(len(t.criterion_ids) for t in tests)
            payload=json.dumps({'reason':report['reason'],'criteria':report['criteria'],'observations':report['observations']},default=str,sort_keys=True)
            self.verification.record(str(task.task_id),int(task.revision),str(task.plan_digest),snapshot['snapshot_id'],manifest.digest,int(accepted),payload)
            if accepted: self.store._record_gate_verification(task.task_id,expected_revision=int(task.revision),expected_plan_digest=str(task.plan_digest),observations=tuple(evidence))
            return {'accepted':accepted,'manifest_digest':manifest.digest,'snapshot_id':snapshot['snapshot_id'],'reason':report['reason']}
        except Exception as exc:
            self.verification.record(str(task.task_id),int(task.revision),str(task.plan_digest),snapshot['snapshot_id'],'',0,json.dumps({'reason':type(exc).__name__},sort_keys=True))
            raise

    def run(self, *, stop_event=None, ready_callback=None):
        require_service_identity()
        with daemon_lock(self.paths):
            # Lock acquired before any initialization, migration, recovery or state mutation.
            store, report = self._initialize_unlocked()
            runtime = {
                "pid": os.getpid(),
                "pid_start_ticks": _process_start_ticks(os.getpid()),
                "started_at": time.time(),
                "schema_version": schema_version(self.paths.state),
                "daemon_key_fingerprint": report["daemon_key_fingerprint"],
            }
            if runtime["pid_start_ticks"] is None:
                raise RuntimeError("unable to determine daemon process start time")
            try:
                from engineering_gate_platform import current_platform
            except ImportError:
                from ..engineering_gate_platform import current_platform
            try:
                from engineering_gate_platform.authority import PlatformUnavailable
            except ImportError:
                from ..engineering_gate_platform.authority import PlatformUnavailable
            platform = current_platform()
            allowed_identities = [platform.current_identity()]
            for actor_id in (self.config.approver_uids | self.config.builder_uids | self.config.oversight_uids):
                try:
                    mapped = platform.identity_from_actor(actor_id)
                except (TypeError, ValueError, PlatformUnavailable) as exc:
                    raise RuntimeError("configured daemon actor cannot be mapped to a platform identity") from exc
                if mapped not in allowed_identities:
                    allowed_identities.append(mapped)
            server = IpcServer(self.paths, self._dispatch_request, platform=platform,
                               allowed_identities=tuple(allowed_identities))
            server.start()
            _write_runtime(self.paths.runtime_json, runtime)
            if ready_callback is not None:
                ready_callback()
            previous = {}
            if stop_event is None:
                for sig in (getattr(signal, "SIGTERM", None), getattr(signal, "SIGINT", None)):
                    if sig is None:
                        continue
                    if os.name == "nt":
                        try:
                            previous[sig] = signal.signal(sig, lambda *_: setattr(self, "_stop", True))
                        except (AttributeError, ValueError):
                            continue
                    else:
                        previous[sig] = signal.signal(sig, lambda *_: setattr(self, "_stop", True))
            try:
                while not self._stop and not (stop_event is not None and stop_event.is_set()):
                    server.poll(0.1)
            finally:
                for sig, handler in previous.items():
                    signal.signal(sig, handler)
                server.close()
                _unlink_runtime(self.paths.runtime_json)
        return 0


__all__ = ["Daemon"]
