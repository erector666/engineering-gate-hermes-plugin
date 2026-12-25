"""Versioned, bounded Unix-socket IPC with SO_PEERCRED and explicit role permissions."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import time

from .paths import validate_owned_dir
from .actor_identity import is_valid_sid

PROTOCOL_VERSION = 1
MAX_FRAME_BYTES = 65536
MAX_REQUEST_ID_LEN = 128
REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
RECEIPT_ID_RE = re.compile(r"^[0-9a-f]{32}$")
ALLOWED_OPERATIONS = frozenset({"health", "oversight.read", "task.status", "task.assign_owner", "operations.status", "operations.cancel", "operations.attest_escalation", "approval.pending", "approval.request", "approval.decide", "approval.consume", "approval.waiver", "approval.consume_waiver", "execution.apply", "execution.apply_remote", "verification.freeze", "verification.run", "review.plan", "review.result", "handoff.record"})
ROLE_PERMISSIONS = {
    "approver": frozenset({"health", "task.status", "task.assign_owner", "operations.status", "operations.attest_escalation", "approval.pending", "approval.decide"}),
    "oversight": frozenset({"health", "oversight.read"}),
    "builder": frozenset({"health", "task.status", "operations.status", "operations.cancel", "operations.attest_escalation", "approval.request", "approval.consume", "approval.waiver", "approval.consume_waiver", "execution.apply", "execution.apply_remote", "verification.freeze", "verification.run", "review.plan", "review.result", "handoff.record"}),
}


class ProtocolError(ValueError):
    """The IPC frame or request schema is invalid."""


class IpcUnavailableError(OSError):
    """The daemon socket is unavailable or refuses the connection."""


class PeerIdentity:
    __slots__ = ("pid", "uid", "gid", "sid")

    def __init__(self, pid, uid, gid, sid=None):
        self.pid = pid
        self.uid = uid
        self.gid = gid
        self.sid = sid

    @property
    def actor_id(self):
        return self.sid if self.sid is not None else self.uid


def _strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError("duplicate JSON field")
        result[key] = value
    return result


def canonical_json(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ProtocolError("response/request is not canonicalizable JSON") from exc


def encode_frame(value):
    payload = canonical_json(value)
    if not payload or len(payload) > MAX_FRAME_BYTES:
        raise ProtocolError("frame exceeds maximum size")
    return struct.pack("!I", len(payload)) + payload


def recv_exact(connection, size, *, deadline=None):
    chunks = []
    remaining = size
    while remaining:
        if deadline is not None:
            left = deadline - time.monotonic()
            if left <= 0: raise ProtocolError("frame deadline exceeded")
            connection.settimeout(left)
        chunk = connection.recv(remaining)
        if not chunk:
            raise ProtocolError("connection closed before frame completed")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def send_frame(connection, value):
    connection.sendall(encode_frame(value))


def recv_frame(connection, *, deadline=None, max_frame_bytes=MAX_FRAME_BYTES):
    length = struct.unpack("!I", recv_exact(connection, 4, deadline=deadline))[0]
    if length < 2 or length > max_frame_bytes:
        raise ProtocolError("frame length is invalid or exceeds maximum size")
    raw = recv_exact(connection, length, deadline=deadline)
    try:
        text = raw.decode("utf-8", errors="strict")
        value = json.loads(text, object_pairs_hook=_strict_object,
                           parse_constant=lambda token: (_ for _ in ()).throw(ProtocolError("invalid JSON number")))
    except ProtocolError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ProtocolError("frame is not strict UTF-8 JSON") from exc
    if type(value) is not dict:
        raise ProtocolError("frame must be a JSON object")
    return value


def read_peer(connection):
    authenticated = getattr(connection, "peer_identity", None)
    if callable(authenticated):
        try:
            pid, uid, gid, sid = authenticated()
        except Exception as exc:
            raise ProtocolError("authenticated peer credentials unavailable") from exc
        if pid is None or pid <= 0 or (uid is not None and uid < 0) or (gid is not None and gid < 0) or not sid:
            raise ProtocolError("invalid peer credentials")
        return PeerIdentity(pid, uid, gid, sid)
    try:
        raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", raw)
    except (OSError, AttributeError, struct.error) as exc:
        raise ProtocolError("SO_PEERCRED unavailable") from exc
    if pid <= 0 or uid < 0 or gid < 0:
        raise ProtocolError("invalid peer credentials")
    return PeerIdentity(pid, uid, gid)


def validate_request(value):
    if type(value) is not dict or set(value) != {"version", "request_id", "operation", "payload"}:
        raise ProtocolError("request envelope schema is invalid")
    if type(value["version"]) is not int or value["version"] != PROTOCOL_VERSION:
        raise ProtocolError("unsupported protocol version")
    request_id = value["request_id"]
    if type(request_id) is not str or not REQUEST_ID_RE.fullmatch(request_id) or len(request_id) > MAX_REQUEST_ID_LEN:
        raise ProtocolError("request_id is invalid")
    operation = value["operation"]
    if type(operation) is not str or operation not in ALLOWED_OPERATIONS:
        raise ProtocolError("operation is unsupported")
    payload = value["payload"]
    if type(payload) is not dict:
        raise ProtocolError("payload must be an object")
    validate_payload(operation, payload)
    return operation, payload


def validate_payload(operation, payload):
    if operation == "oversight.read":
        try:
            from engineering_gate_oversight.contract import VIEW_FIELDS, validate_filter
        except ImportError:
            from ..engineering_gate_oversight.contract import VIEW_FIELDS, validate_filter
        allowed={"view","task_id","limit","offset","filter"}
        if not {"view"} <= set(payload) or set(payload)-allowed: raise ProtocolError("oversight.read payload schema is invalid")
        if type(payload["view"]) is not str or payload["view"] not in VIEW_FIELDS: raise ProtocolError("oversight.read view is invalid")
        if "task_id" in payload and (type(payload["task_id"]) is not str or not payload["task_id"] or len(payload["task_id"])>256): raise ProtocolError("oversight.read task_id is invalid")
        if "limit" in payload and (type(payload["limit"]) is not int or not 1<=payload["limit"]<=100): raise ProtocolError("oversight.read limit is invalid")
        if "offset" in payload and (type(payload["offset"]) is not int or not 0<=payload["offset"]<=100000): raise ProtocolError("oversight.read offset is invalid")
        try: validate_filter(payload["view"],payload.get("filter"))
        except ValueError as exc: raise ProtocolError("oversight.read filter is invalid") from exc
        return
    if operation=='task.assign_owner':
        owner = payload.get('owner_uid')
        if set(payload)!={'task_id','owner_uid'} or type(payload.get('task_id')) is not str or not payload['task_id'] or len(payload['task_id'])>256 or not ((type(owner) is int and 0 <= owner <= 2**32-2) or is_valid_sid(owner)): raise ProtocolError('task.assign_owner payload is invalid')
        return
    if operation=='operations.status':
        if set(payload)!={'task_id'} or type(payload['task_id']) is not str or not payload['task_id'] or len(payload['task_id'])>256: raise ProtocolError('operations.status payload is invalid')
        return
    if operation=='operations.cancel':
        if set(payload)!={'task_id','plan_revision','plan_digest','reason'} or type(payload.get('task_id')) is not str or not payload['task_id'] or len(payload['task_id'])>256 or type(payload.get('plan_revision')) is not int or isinstance(payload['plan_revision'],bool) or payload['plan_revision']<0 or type(payload.get('plan_digest')) is not str or not DIGEST_RE.fullmatch(payload['plan_digest']) or type(payload.get('reason')) is not str or not payload['reason'].strip() or len(payload['reason'])>512: raise ProtocolError('operations.cancel payload is invalid')
        return
    if operation=='operations.attest_escalation':
        if set(payload)!={'task_id','attestation','signature'} or type(payload.get('task_id')) is not str or not payload['task_id'] or type(payload.get('attestation')) is not dict or type(payload.get('signature')) is not str or len(payload['signature'])>512: raise ProtocolError('operations.attest_escalation payload is invalid')
        return
    if operation in ("verification.freeze", "verification.run", "review.plan", "review.result"):
        if set(payload) != {"task_id", "plan_revision", "plan_digest"} or type(payload["task_id"]) is not str or not payload["task_id"] or len(payload["task_id"])>256 or type(payload["plan_revision"]) is not int or isinstance(payload["plan_revision"],bool) or payload["plan_revision"]<0 or type(payload["plan_digest"]) is not str or not DIGEST_RE.fullmatch(payload["plan_digest"]): raise ProtocolError("verification payload is invalid")
        return
    if operation == "approval.request":
        if set(payload) != {"task_id", "plan_revision", "plan_digest"} or type(payload["task_id"]) is not str or not payload["task_id"] or len(payload["task_id"]) > 256 or type(payload["plan_revision"]) is not int or isinstance(payload["plan_revision"], bool) or payload["plan_revision"] < 0 or type(payload["plan_digest"]) is not str or not DIGEST_RE.fullmatch(payload["plan_digest"]):
            raise ProtocolError("approval.request payload is invalid")
        return
    if operation == "execution.apply":
        if set(payload) != {"task_id", "plan_revision", "plan_digest", "approval_request_id", "operation_kind", "target", "content"}:
            raise ProtocolError("execution.apply payload schema is invalid")
        if any(type(payload[k]) is not str or not payload[k] or len(payload[k]) > limit for k, limit in (("task_id",256),("approval_request_id",256),("operation_kind",32),("target",4096))):
            raise ProtocolError("execution.apply text field is invalid")
        if type(payload["plan_revision"]) is not int or isinstance(payload["plan_revision"], bool) or payload["plan_revision"] < 0:
            raise ProtocolError("execution.apply revision is invalid")
        if type(payload["plan_digest"]) is not str or not DIGEST_RE.fullmatch(payload["plan_digest"]):
            raise ProtocolError("execution.apply digest is invalid")
        if type(payload["content"]) is not str or len(payload["content"].encode("utf-8")) > 900000:
            raise ProtocolError("execution.apply content is invalid or too large")
        return
    if operation == "execution.apply_remote":
        expected = {"task_id", "plan_revision", "plan_digest", "approval_request_id", "connector_id", "resource", "action", "parameters_digest", "credential_ref"}
        if set(payload) != expected:
            raise ProtocolError("execution.apply_remote payload schema is invalid")
        for key, limit in (("task_id",256),("approval_request_id",256),("connector_id",128),("resource",512),("action",128)):
            if type(payload[key]) is not str or not payload[key] or len(payload[key]) > limit:
                raise ProtocolError("execution.apply_remote text field is invalid")
        if type(payload["plan_revision"]) is not int or isinstance(payload["plan_revision"], bool) or payload["plan_revision"] < 0:
            raise ProtocolError("execution.apply_remote revision is invalid")
        if type(payload["plan_digest"]) is not str or not DIGEST_RE.fullmatch(payload["plan_digest"]):
            raise ProtocolError("execution.apply_remote digest is invalid")
        if type(payload["parameters_digest"]) is not str or not DIGEST_RE.fullmatch(payload["parameters_digest"]):
            raise ProtocolError("execution.apply_remote parameters_digest is invalid")
        ref = payload["credential_ref"]
        if ref is not None and (type(ref) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", ref)):
            raise ProtocolError("execution.apply_remote credential_ref is invalid")
        if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", payload[k]) for k in ("connector_id", "action")) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*(?:/[A-Za-z0-9][A-Za-z0-9._:-]*){0,15}", payload["resource"]):
            raise ProtocolError("execution.apply_remote identifier is invalid")
        return
    if operation in ("health", "approval.pending"):
        if set(payload) != set():
            raise ProtocolError("operation takes an empty payload")
        return
    if operation == "task.status":
        if set(payload) != {"task_id"} or type(payload["task_id"]) is not str or not payload["task_id"] \
                or len(payload["task_id"]) > 256:
            raise ProtocolError("task.status payload is invalid")
        return
    if operation == "approval.decide":
        if set(payload) != {"task_id", "plan_revision", "plan_digest", "approval_request_id", "decision"}:
            raise ProtocolError("approval.decide payload schema is invalid")
        if type(payload["task_id"]) is not str or not payload["task_id"] or len(payload["task_id"]) > 256:
            raise ProtocolError("task_id is invalid")
        if type(payload["plan_revision"]) is not int or isinstance(payload["plan_revision"], bool) \
                or payload["plan_revision"] < 0:
            raise ProtocolError("plan_revision is invalid")
        if type(payload["plan_digest"]) is not str or not DIGEST_RE.fullmatch(payload["plan_digest"]):
            raise ProtocolError("plan_digest is invalid")
        if type(payload["approval_request_id"]) is not str or not payload["approval_request_id"] \
                or len(payload["approval_request_id"]) > 256:
            raise ProtocolError("approval_request_id is invalid")
        if payload["decision"] not in ("approve", "deny"):
            raise ProtocolError("decision is invalid")
        return
    if operation == "approval.consume":
        if set(payload) != {"receipt_id", "task_id", "plan_revision", "plan_digest", "approval_request_id"}:
            raise ProtocolError("approval.consume payload schema is invalid")
        if type(payload["receipt_id"]) is not str or not RECEIPT_ID_RE.fullmatch(payload["receipt_id"]):
            raise ProtocolError("receipt_id is invalid")
        if type(payload["task_id"]) is not str or not payload["task_id"] or len(payload["task_id"]) > 256:
            raise ProtocolError("task_id is invalid")
        if type(payload["plan_revision"]) is not int or isinstance(payload["plan_revision"], bool) \
                or payload["plan_revision"] < 0:
            raise ProtocolError("plan_revision is invalid")
        if type(payload["plan_digest"]) is not str or not DIGEST_RE.fullmatch(payload["plan_digest"]):
            raise ProtocolError("plan_digest is invalid")
        if type(payload["approval_request_id"]) is not str or not payload["approval_request_id"] \
                or len(payload["approval_request_id"]) > 256:
            raise ProtocolError("approval_request_id is invalid")
        return
    if operation == "handoff.record":
        if set(payload)!={"task_id","plan_revision","plan_digest"} or type(payload.get('task_id')) is not str or not payload['task_id'] or len(payload['task_id'])>256 or type(payload.get('plan_revision')) is not int or isinstance(payload.get('plan_revision'),bool) or payload['plan_revision']<0 or type(payload.get('plan_digest')) is not str or not DIGEST_RE.fullmatch(payload['plan_digest']): raise ProtocolError('handoff.record payload schema is invalid')
        return
    if operation in ("approval.waiver", "approval.consume_waiver"):
        expected = {"task_id", "plan_revision", "plan_digest", "approval_request_id"}
        if operation == "approval.consume_waiver": expected.add("waiver_id")
        if set(payload) != expected:
            raise ProtocolError("policy waiver payload schema is invalid")
        if type(payload["task_id"]) is not str or not payload["task_id"] or len(payload["task_id"]) > 256:
            raise ProtocolError("task_id is invalid")
        if type(payload["plan_revision"]) is not int or isinstance(payload["plan_revision"], bool) or payload["plan_revision"] < 0:
            raise ProtocolError("plan_revision is invalid")
        if type(payload["plan_digest"]) is not str or not DIGEST_RE.fullmatch(payload["plan_digest"]):
            raise ProtocolError("plan_digest is invalid")
        if type(payload["approval_request_id"]) is not str or not payload["approval_request_id"] or len(payload["approval_request_id"]) > 256:
            raise ProtocolError("approval_request_id is invalid")
        if operation == "approval.consume_waiver" and (type(payload["waiver_id"]) is not str or not RECEIPT_ID_RE.fullmatch(payload["waiver_id"])):
            raise ProtocolError("waiver_id is invalid")
        return
    raise ProtocolError("unsupported operation")


def success_response(request_id, data):
    return {"version": PROTOCOL_VERSION, "request_id": request_id, "ok": True,
            "code": "ok", "data": data, "error": None}


def error_response(request_id, code, error):
    if type(code) is not str or not code:
        code = "error"
    if type(error) is not str:
        error = str(error)
    return {"version": PROTOCOL_VERSION, "request_id": request_id if type(request_id) is str else "",
            "ok": False, "code": code[:64], "data": None, "error": error[:512]}


def request(socket_path, *, operation, payload, request_id, platform=None):
    """Send one versioned request to a running daemon and return its response frame."""
    if platform is None:
        try:
            from engineering_gate_platform import current_platform
        except ImportError:
            from ..engineering_gate_platform import current_platform
        platform = current_platform()
    endpoint = (socket_path if isinstance(socket_path, str) and socket_path.startswith("\\\\.\\pipe\\")
                else Path(socket_path))
    endpoint = platform.endpoint(endpoint)
    deadline = time.monotonic() + 15.0
    try:
        try:
            connection = platform.connect(endpoint, timeout=15.0)
        except OSError as exc:
            raise IpcUnavailableError("daemon socket is unavailable") from exc
        try:
            send_frame(connection, {"version": PROTOCOL_VERSION, "request_id": request_id,
                                    "operation": operation, "payload": payload})
            if time.monotonic() >= deadline: raise ProtocolError("request deadline exceeded")
            response = recv_frame(connection, deadline=deadline)
        except (OSError, ProtocolError) as exc:
            raise IpcUnavailableError("daemon IPC failed") from exc
        if type(response) is not dict or response.get("version") != PROTOCOL_VERSION \
                or response.get("request_id") != request_id or type(response.get("ok")) is not bool:
            raise ProtocolError("daemon response envelope is invalid")
        return response
    finally:
        if "connection" in locals():
            connection.close()


class IpcServer:
    def __init__(self, paths, dispatch, *, read_timeout=2.0, request_deadline=None, max_frame_bytes=MAX_FRAME_BYTES,
                 platform=None, allowed_identities=None):
        self.paths = paths
        self.dispatch = dispatch
        self.read_timeout = float(read_timeout)
        self.request_deadline = float(read_timeout if request_deadline is None else request_deadline)
        if self.read_timeout <= 0 or self.request_deadline <= 0 or type(max_frame_bytes) is not int or not 2 <= max_frame_bytes <= MAX_FRAME_BYTES:
            raise ValueError("invalid IPC read/deadline/frame configuration")
        self.max_frame_bytes = max_frame_bytes
        self._socket = None
        if platform is None:
            try:
                from engineering_gate_platform import current_platform
            except ImportError:
                from ..engineering_gate_platform import current_platform
            platform = current_platform()
        self.platform = platform
        self.allowed_identities = tuple(allowed_identities if allowed_identities is not None else (platform.current_identity(),))

    @property
    def endpoint(self):
        return self.platform.endpoint(self.paths.socket)

    def start(self):
        self._socket = self.platform.open_listener(self.paths.socket, allowed_identities=self.allowed_identities)
        self._socket.settimeout(0.1)

    def close(self):
        server, self._socket = self._socket, None
        if server is not None:
            server.close()

    def poll(self, timeout=0.1):
        if self._socket is None:
            raise ProtocolError("IPC server is not started")
        self._socket.settimeout(timeout)
        try:
            connection, _ = self._socket.accept()
        except (socket.timeout, TimeoutError):
            return False
        except OSError:
            return False
        with connection:
            deadline = time.monotonic() + self.request_deadline
            connection.settimeout(min(self.read_timeout, self.request_deadline))
            request_id = ""
            try:
                try:
                    raw = recv_frame(connection, deadline=deadline, max_frame_bytes=self.max_frame_bytes)
                except ProtocolError as exc:
                    send_frame(connection, error_response("", "malformed_request", str(exc)))
                    return True
                try:
                    peer = read_peer(connection)
                except ProtocolError as exc:
                    send_frame(connection, error_response("", "peer_auth_failed", str(exc)))
                    return True
                request_id = raw.get("request_id") if type(raw.get("request_id")) is str else ""
                try:
                    operation, payload = validate_request(raw)
                except ProtocolError as exc:
                    send_frame(connection, error_response(request_id, "malformed_request", str(exc)))
                    return True
                try:
                    result = self.dispatch(peer, request_id, operation, payload)
                except PermissionError as exc:
                    response = error_response(request_id, "forbidden", str(exc))
                except Exception as exc:
                    response = error_response(request_id, "daemon_error", str(exc))
                else:
                    response = success_response(request_id, result)
                send_frame(connection, response)
            except (OSError, ProtocolError):
                return True
            return True

    def serve_until(self, stop):
        try:
            while not stop():
                self.poll()
        finally:
            self.close()


__all__ = [
    "PROTOCOL_VERSION", "MAX_FRAME_BYTES", "ALLOWED_OPERATIONS", "ROLE_PERMISSIONS",
    "ProtocolError", "IpcUnavailableError", "PeerIdentity", "IpcServer", "request",
    "validate_request", "validate_payload", "success_response", "error_response",
]
