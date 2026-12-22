"""Engineering Gate v5-A1 — fail-closed WRITE_FILE bridge.

This module is the narrow, pure-Python bridge between the Hermes plugin's
``pre_tool_call`` hook and the injected mutation authorizer (the Engineering
Gate shim / daemon). It is deliberately minimal and fail-closed:

  * It supports exactly one mutation tool — ``write_file`` — mapped onto the
    enumerated operation ``WRITE_FILE``. ``patch`` is explicitly blocked.
  * Every mutation request is structurally validated (non-empty, bounded,
    typed, shell-meta-free) *before* the injected adapter is consulted. There
    is no caller-supplied authority field: the caller is never trusted to
    assert its own authorization.
  * Any validation failure, missing adapter, adapter exception, or adapter
    denial returns ``{"action": "block", "message": ...}``. A clean adapter
    authorization returns ``None`` (allow).
  * Read-only and unrelated tools are always allowed (``None``).

The module uses only the Python standard library, never spawns a child process,
never opens files or persists state, and never shells out. The production
adapter uses one bounded Unix-socket request to the daemon.

The per-field bounds mirror the Go shim (``shim/spec.go``, ``shim/operation.go``,
``shim/request.go``) so the bridge and shim agree on what a well-formed
mutation request is.
"""

from __future__ import annotations

import hashlib
import json
import socket
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Protocol

# ── Bounded constants (mirror shim/spec.go and shim/operation.go) ────────────
SHIM_VERSION = "1.0"

MAX_ID_LEN = 256                 # request/session/task/turn IDs and capability nonces
MAX_CONTENT_BYTES = 1 << 20      # 1 MiB write/patch content
MAX_SPEC_ITEMS = 256             # max items in a spec list
MAX_SPEC_STRING = 4096           # 4 KiB per path/scope/hunk line
MAX_ENVELOPE_BYTES = 1 << 20     # 1 MiB serialized request envelope

# ── Supported mutation tools / operations (a closed set) ────────────────────
OP_WRITE_FILE = "WRITE_FILE"
MUTATION_TOOLS = frozenset({"write_file"})
DISABLED_MUTATION_TOOLS = frozenset({"patch"})

_TOOL_OPERATION = {
    "write_file": OP_WRITE_FILE,
}

# Allowed argument keys per tool. Any other key is an unknown argument and is
# rejected — this is also how a smuggled ``operation`` / ``command`` / ``shell``
# key is rejected.
_WRITE_FILE_ARGS = frozenset(
    {"path", "file_path", "content", "scope", "capability", "version", "plan_hash", "lease_nonce", "risk", "repository_realpath", "working_directory", "content_hash"}
)
_ALLOWED_ARGS = {
    "write_file": _WRITE_FILE_ARGS,
}

# Control bytes rejected in identifiers/opaque tokens (mirror shim requireID).
_CONTROL_BYTES = "\x00\n\r"
# Shell metacharacters / control bytes rejected in paths and scopes.
_SHELL_META = frozenset(";&|<>$`\n\r\t\x00")


class ValidationError(ValueError):
    """A mutation request failed structural validation (always fails closed)."""


def _require_id(field: str, value: Any) -> str:
    """Validate a bounded opaque token (IDs and capability nonces)."""
    if not isinstance(value, str) or value == "":
        raise ValidationError(f"missing {field}")
    if len(value) > MAX_ID_LEN:
        raise ValidationError(f"{field} exceeds {MAX_ID_LEN} bytes")
    if any(c in value for c in _CONTROL_BYTES):
        raise ValidationError(f"{field} contains a control byte")
    return value


def _require_scoped_string(field: str, value: Any) -> str:
    """Validate a bounded path/scope string free of shell metacharacters."""
    if not isinstance(value, str) or value == "":
        raise ValidationError(f"missing {field}")
    if len(value) > MAX_SPEC_STRING:
        raise ValidationError(f"{field} exceeds {MAX_SPEC_STRING} bytes")
    if any(c in _SHELL_META for c in value):
        raise ValidationError(f"{field} contains a shell metacharacter or control byte")
    return value


def _require_version(value: Any) -> str:
    if not isinstance(value, str) or value == "":
        raise ValidationError("missing version")
    if value != SHIM_VERSION:
        raise ValidationError(
            f"unsupported shim version {value!r} (want {SHIM_VERSION!r})"
        )
    return SHIM_VERSION


def _build_spec(tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    """Build the bounded operation-specific payload for a validated tool."""
    if tool_name == "write_file":
        content = args.get("content")
        if not isinstance(content, str):
            raise ValidationError("write_file requires a string 'content'")
        if len(content.encode("utf-8", "replace")) > MAX_CONTENT_BYTES:
            raise ValidationError(f"write_file content exceeds {MAX_CONTENT_BYTES} bytes")
        content_hash = args.get("content_hash")
        if not isinstance(content_hash, str) or content_hash == "":
            raise ValidationError("write_file requires content_hash")
        actual = hashlib.sha256(content.encode("utf-8")).hexdigest()
        if content_hash != actual:
            raise ValidationError("content_hash does not match content")
        return {"content": content}

    raise ValidationError(f"unsupported mutation tool {tool_name!r}")


@dataclass(frozen=True)
class MutationRequest:
    """The versioned, bounded semantic mutation request handed to the adapter.

    It carries data fields only. There is deliberately no ``authorized`` /
    ``approved`` / ``verdict`` field: the caller is never trusted to assert its
    own authorization; authority comes solely from the adapter's decision.
    """

    version: str
    request_id: str
    session_id: str
    task_id: str
    turn_id: str
    operation: str
    capability: str
    plan_hash: str
    lease_nonce: str
    risk: str
    repository_realpath: str
    working_directory: str
    content_hash: str
    scope: str
    path: str
    spec: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "request_id": self.request_id,
            "session_id": self.session_id,
            "task_id": self.task_id,
            "turn_id": self.turn_id,
            "operation": self.operation,
            "capability": self.capability,
            "plan_hash": self.plan_hash,
            "lease_nonce": self.lease_nonce,
            "risk": self.risk,
            "repository_realpath": self.repository_realpath,
            "working_directory": self.working_directory,
            "content_hash": self.content_hash,
            "scope": self.scope,
            "path": self.path,
            "spec": self.spec,
        }


def map_request(
    tool_name: str,
    args: Dict[str, Any],
    kwargs: Dict[str, Any],
    id_factory: Callable[[], str],
) -> MutationRequest:
    """Map hook tool args + context kwargs onto a validated MutationRequest.

    Raises :class:`ValidationError` for any missing, malformed, oversized, or
    unknown field. Never touches the filesystem and never consults the adapter.
    """
    if tool_name not in _TOOL_OPERATION:
        raise ValidationError(f"unsupported mutation tool {tool_name!r}")

    # Unknown argument keys are rejected outright (this is also how an unknown
    # operation name or a smuggled 'command'/'shell' key is rejected).
    unknown = set(args) - _ALLOWED_ARGS[tool_name]
    if unknown:
        raise ValidationError(f"unknown argument(s): {', '.join(sorted(unknown))}")

    operation = _TOOL_OPERATION[tool_name]

    version_raw = args.get("version") or kwargs.get("version") or SHIM_VERSION
    version = _require_version(version_raw)

    # Stable, deterministic request ID: use the hook context's request_id when
    # present; otherwise fall back to the injected id_factory, called at most
    # once per mapping.
    request_id_raw = kwargs.get("request_id")
    if request_id_raw is None or request_id_raw == "":
        request_id_raw = id_factory()
    request_id = _require_id("request_id", request_id_raw)

    session_id = _require_id("session_id", kwargs.get("session_id"))
    task_id = _require_id("task_id", kwargs.get("task_id"))
    turn_id = _require_id("turn_id", kwargs.get("turn_id"))

    capability = _require_id("capability", args.get("capability"))
    plan_hash = _require_id("plan_hash", args.get("plan_hash"))
    lease_nonce = _require_id("lease_nonce", args.get("lease_nonce"))
    risk = _require_id("risk", args.get("risk"))
    repository_realpath = _require_scoped_string("repository_realpath", args.get("repository_realpath"))
    working_directory = _require_scoped_string("working_directory", args.get("working_directory"))
    content_hash = _require_id("content_hash", args.get("content_hash"))
    scope = _require_scoped_string("scope", args.get("scope") or kwargs.get("scope"))
    path = _require_scoped_string("path", args.get("path") or args.get("file_path"))

    spec = _build_spec(tool_name, args)

    return MutationRequest(
        version=version,
        request_id=request_id,
        session_id=session_id,
        task_id=task_id,
        turn_id=turn_id,
        operation=operation,
        capability=capability,
        plan_hash=plan_hash,
        lease_nonce=lease_nonce,
        risk=risk,
        repository_realpath=repository_realpath,
        working_directory=working_directory,
        content_hash=content_hash,
        scope=scope,
        path=path,
        spec=spec,
    )


class ShimAdapter(Protocol):
    """The injected mutation authorizer (the Go shim / daemon client).

    ``mutate`` receives an already-validated :class:`MutationRequest` and must
    return a daemon-issued :class:`DaemonGrant`. Boolean or null shortcuts are
    never authorization.
    """

    def mutate(self, request: MutationRequest) -> Any: ...


@dataclass(frozen=True)
class DaemonGrant:
    """Structured grant returned by the real daemon socket adapter."""

    authorized: bool
    revoked: bool
    expires_at: int
    version: str
    request_id: str
    session_id: str
    task_id: str
    turn_id: str
    operation: str
    capability: str
    plan_hash: str
    lease_nonce: str
    risk: str
    repository_realpath: str
    working_directory: str
    scope: str
    path: str
    content_hash: str
    reason: str = ""


class UnixSocketAdapter:
    """Fail-closed client for the daemon's one-request Unix socket."""

    def __init__(self, socket_path: str, timeout: float = 5.0) -> None:
        self.socket_path = socket_path
        self.timeout = timeout

    def mutate(self, request: MutationRequest) -> DaemonGrant:
        envelope = {
            "version": "1.0", "request_id": request.request_id,
            "session_id": request.session_id, "task_id": request.task_id,
            "turn_id": request.turn_id, "op": "mutation.authorize",
            "payload": {
                "plan_hash": request.plan_hash, "session_id": request.session_id,
                "task_id": request.task_id, "turn_id": request.turn_id,
                "repository_realpath": request.repository_realpath,
                "working_directory": request.working_directory,
                "scope": request.scope, "target_path": request.path,
                "operation": request.operation, "risk_ceiling": request.risk,
                "capability_token": request.capability, "lease_nonce": request.lease_nonce,
                "content_hash": request.content_hash, "content": request.spec["content"],
            },
        }
        raw = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
        if len(raw) > MAX_ENVELOPE_BYTES:
            raise ValidationError("daemon request exceeds envelope limit")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(self.timeout)
            conn.connect(self.socket_path)
            conn.sendall(raw)
            conn.shutdown(socket.SHUT_WR)
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_ENVELOPE_BYTES:
                    raise ValidationError("daemon response exceeds envelope limit")
                chunks.append(chunk)
        try:
            response = json.loads(b"".join(chunks).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError("malformed daemon response") from exc
        if not isinstance(response, dict) or response.get("version") != "1.0":
            raise ValidationError("daemon response version mismatch")
        if response.get("request_id") != request.request_id or response.get("op") != "mutation.authorize":
            raise ValidationError("daemon response binding mismatch")
        if response.get("ok") is not True:
            raise ValidationError(f"daemon denied mutation: {response.get('error')}")
        grant = response.get("payload")
        if not isinstance(grant, dict):
            raise ValidationError("daemon returned no grant")
        try:
            return DaemonGrant(
                authorized=grant["authorized"], revoked=grant.get("revoked", False),
                expires_at=grant["expires_at"], version="1.0", request_id=request.request_id,
                session_id=grant["session_id"], task_id=grant["task_id"], turn_id=grant["turn_id"],
                operation=grant["operation"], capability=grant["capability_token"],
                plan_hash=grant["plan_hash"], lease_nonce=grant["lease_nonce"],
                risk=grant["risk_ceiling"], repository_realpath=grant["repository_realpath"],
                working_directory=grant["working_directory"], scope=grant["scope"],
                path=grant["target_path"], content_hash=grant["content_hash"],
                reason=grant.get("reason", ""),
            )
        except (KeyError, TypeError) as exc:
            raise ValidationError("daemon returned an incomplete grant") from exc


class MutationBridge:
    """Fail-closed bridge from ``pre_tool_call`` to the injected adapter."""

    def __init__(
        self,
        adapter: Optional[ShimAdapter] = None,
        id_factory: Optional[Callable[[], str]] = None,
    ) -> None:
        self.adapter = adapter
        self._id_factory = id_factory if id_factory is not None else (lambda: uuid.uuid4().hex)

    def handle_pre_tool_call(
        self,
        tool_name: str = "",
        args: Any = None,
        **kwargs: Any,
    ) -> Optional[Dict[str, str]]:
        """Return ``None`` to allow, or ``{"action": "block", "message": ...}``.

        The injected adapter is called only after full validation; any failure
        — missing/malformed fields, absent adapter, adapter exception, or
        denial — returns a block dict. Read-only and unrelated tools return
        ``None``.
        """
        if tool_name in DISABLED_MUTATION_TOOLS:
            return _block("PATCH_FILE is not enabled in V5-A1")

        # Read-only and unrelated tools pass through unchanged.
        if tool_name not in MUTATION_TOOLS:
            return None

        if not isinstance(args, dict):
            return _block("mutation tool arguments must be a mapping")

        try:
            request = map_request(tool_name, args, kwargs, self._id_factory)
        except ValidationError as exc:
            return _block(str(exc))

        if self.adapter is None:
            return _block("no authorizer configured")

        try:
            result = self.adapter.mutate(request)
        except Exception as exc:  # noqa: BLE001 — fail closed on any adapter error
            return _block(f"authorization failed: {exc}")

        validation_error = _validate_grant(result, request)
        if validation_error is None:
            return None
        return _block(validation_error)


def _validate_grant(grant: Any, request: MutationRequest) -> Optional[str]:
    if grant is None or isinstance(grant, bool):
        return "authorizer returned no validated daemon grant"
    if getattr(grant, "revoked", True) is not False:
        return "grant is revoked"
    expires_at = getattr(grant, "expires_at", 0)
    if isinstance(expires_at, bool) or not isinstance(expires_at, int) or expires_at <= int(time.time() * 1000):
        return "grant has expired or has no valid expiry"
    if getattr(grant, "authorized", False) is not True:
        return getattr(grant, "reason", "") or "denied by authorizer"
    fields = {"version": request.version, "request_id": request.request_id, "session_id": request.session_id, "task_id": request.task_id, "turn_id": request.turn_id, "operation": request.operation, "capability": request.capability, "plan_hash": request.plan_hash, "lease_nonce": request.lease_nonce, "risk": request.risk, "repository_realpath": request.repository_realpath, "working_directory": request.working_directory, "scope": request.scope, "path": request.path, "content_hash": request.content_hash}
    for field, expected in fields.items():
        if getattr(grant, field, None) != expected:
            return f"grant {field} does not echo the request binding"
    return None


def _block(message: str) -> Dict[str, str]:
    return {"action": "block", "message": message}


__all__ = [
    "SHIM_VERSION",
    "MAX_ID_LEN",
    "MAX_CONTENT_BYTES",

    "MAX_SPEC_ITEMS",
    "MAX_SPEC_STRING",
    "MAX_ENVELOPE_BYTES",
    "OP_WRITE_FILE",
    "MUTATION_TOOLS",
    "ValidationError",
    "MutationRequest",
    "ShimAdapter",
    "DaemonGrant",
    "UnixSocketAdapter",
    "MutationBridge",
    "map_request",
]
