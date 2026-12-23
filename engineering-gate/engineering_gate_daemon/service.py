"""Phase 3 deterministic daemon with versioned Unix-socket IPC and approval operations."""
from __future__ import annotations

from dataclasses import fields, is_dataclass
from datetime import datetime, timezone
from enum import Enum
import json
import os
from pathlib import Path
import signal
import tempfile
import time

from engineering_gate_core.models import ApprovalConsumption, ApprovalReceipt, TaskState
from engineering_gate_core.governance_policy import RiskLevel, normalize_plan_risk
from engineering_gate_core.workflow import canonical_plan_digest
from engineering_gate_core.state_store import _record_from_json

from .approval_store import ApprovalStore, _receipt_digest
from .config import load_config
from .identity import configured_service_ids, require_service_identity
from .ipc import IpcServer, PROTOCOL_VERSION, ROLE_PERMISSIONS
from .keys import ensure_daemon_key, daemon_fingerprint
from .locking import daemon_lock
from .paths import validate_owned_dir, validate_owned_file
from .state import open_state, schema_version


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


def _process_start_ticks(pid):
    try:
        raw = Path(f"/proc/{int(pid)}/stat").read_text(encoding="utf-8", errors="strict")
        rest = raw.rsplit(")", 1)[1].split()
        return int(rest[19])
    except (OSError, ValueError, IndexError):
        return None


def _pid_matches(pid, start_ticks):
    if type(pid) is not int or pid <= 0 or type(start_ticks) is not int or start_ticks < 0:
        return False
    current = _process_start_ticks(pid)
    if current is None or current != start_ticks:
        return False
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, PermissionError):
        return False
    return True


def _write_runtime(path, payload):
    parent = path.parent
    if path.exists() or path.is_symlink():
        validate_owned_file(path, uid=os.geteuid(), gid=os.getegid(), mode=0o600,
                            label="runtime metadata file")
    fd, temporary = tempfile.mkstemp(prefix=".runtime-", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(payload, sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _unlink_runtime(path):
    if path.exists() or path.is_symlink():
        validate_owned_file(path, uid=os.geteuid(), gid=os.getegid(), mode=0o600,
                            label="runtime metadata file")
        path.unlink()


class Daemon:
    def __init__(self, paths):
        self.paths = paths
        self._stop = False
        self.config = None
        self.store = None
        self.approvals = None
        self._report = None

    def _ensure_protected_dirs(self):
        for directory, label in (
            (self.paths.keys, "daemon key directory"),
            (self.paths.runtime, "daemon runtime directory"),
            (self.paths.backups, "daemon backup directory"),
        ):
            if directory.exists() or directory.is_symlink():
                validate_owned_dir(directory, uid=os.geteuid(), gid=os.getegid(), mode=0o700, label=label)
            else:
                directory.mkdir(mode=0o700)
                validate_owned_dir(directory, uid=os.geteuid(), gid=os.getegid(), mode=0o700, label=label)
        if self.paths.socket_dir.exists() or self.paths.socket_dir.is_symlink():
            validate_owned_dir(self.paths.socket_dir, uid=os.geteuid(), gid=os.getegid(), mode=0o710,
                               label="daemon socket directory")
        else:
            self.paths.socket_dir.mkdir(mode=0o710)
            validate_owned_dir(self.paths.socket_dir, uid=os.geteuid(), gid=os.getegid(), mode=0o710,
                               label="daemon socket directory")

    def _initialize_unlocked(self):
        self._ensure_protected_dirs()
        self.config = load_config(self.paths)
        store, report = open_state(self.paths)
        self.approvals = ApprovalStore(self.paths)
        public = ensure_daemon_key(self.paths)
        self.store = store
        self._report = {**report, "daemon_key_fingerprint": daemon_fingerprint(public)}
        self._reconcile_approval_artifacts()
        return store, self._report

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
        uid, gid = configured_service_ids()
        validate_owned_dir(self.paths.data_dir, uid=uid, gid=gid, mode=0o700,
                           label="daemon data directory")
        if self.paths.state.exists() or self.paths.state.is_symlink():
            validate_owned_file(self.paths.state, uid=uid, gid=gid, mode=0o600,
                                label="daemon state file")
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
                validate_owned_file(runtime_path, uid=uid, gid=gid, mode=0o600,
                                    label="runtime metadata file")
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
            risk = self._current_risk(task)
            if not self.config.policy.requires_human(risk):
                raise PermissionError("current policy does not authorize human approval for this risk")
        receipt = self.approvals.create_receipt(
            task_id=str(task.task_id), plan_revision=int(task.revision), plan_digest=str(task.plan_digest),
            approval_request_id=request.request_id, approver_uid=peer.uid, approver_gid=peer.gid,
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
            risk_level=risk.value, actor_uid=peer.uid)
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
        stored = self.approvals.get_receipt(payload["receipt_id"])
        if stored["policy_version"] != self.config.policy.policy_version:
            raise PermissionError("approval receipt policy version is stale")
        receipt = self.approvals.consume_receipt(
            receipt_id=payload["receipt_id"], task_id=payload["task_id"],
            plan_revision=payload["plan_revision"], plan_digest=payload["plan_digest"],
            approval_request_id=payload["approval_request_id"], actor_uid=peer.uid,
        )
        self._record_consumption(task, "receipt", payload["receipt_id"])
        return {"consumed": True, "receipt": receipt}

    def _dispatch_request(self, peer, request_id, operation, payload):
        role = self.config.role_for_uid(peer.uid)
        if role is None:
            raise PermissionError("peer UID is not an authorized daemon role")
        if operation not in ROLE_PERMISSIONS.get(role, frozenset()):
            raise PermissionError("role is not permitted to invoke this operation")
        if operation == "health":
            return {"protocol_version": PROTOCOL_VERSION, "schema_version": self._report["schema_version"],
                    "daemon_key_fingerprint": self._report["daemon_key_fingerprint"]}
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
        if operation == "approval.decide":
            return self._decide_approval(peer, payload)
        if operation == "approval.consume":
            return self._consume_approval(peer, payload)
        if operation == "approval.waiver":
            return self._create_waiver(peer, payload)
        if operation == "approval.consume_waiver":
            return self._consume_waiver(peer, payload)
        raise PermissionError("operation is not permitted")

    def run(self):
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
            server = IpcServer(self.paths, self._dispatch_request)
            server.start()
            _write_runtime(self.paths.runtime_json, runtime)
            previous = {}
            for sig in (signal.SIGTERM, signal.SIGINT):
                previous[sig] = signal.signal(sig, lambda *_: setattr(self, "_stop", True))
            try:
                while not self._stop:
                    server.poll(0.1)
            finally:
                for sig, handler in previous.items():
                    signal.signal(sig, handler)
                server.close()
                _unlink_runtime(self.paths.runtime_json)
        return 0


__all__ = ["Daemon"]
