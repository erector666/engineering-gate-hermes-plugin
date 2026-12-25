"""Small untrusted harness bridge; the daemon remains the governance authority."""
from __future__ import annotations

import re
from pathlib import PurePosixPath, PureWindowsPath
from uuid import uuid4

try:
    from engineering_gate_daemon.ipc import request as ipc_request
except ImportError:
    # Hermes imports plugins under hermes_plugins.<plugin>; resolve its packaged daemon sibling.
    if __package__ and __package__.startswith("hermes_plugins."):
        from ...engineering_gate_daemon.ipc import request as ipc_request
    else:
        raise

CAPABILITY_MANIFEST = {
    "version": 1,
    "tools": {"write_file": {"arguments": {"path": "relative_posix_path", "content": "str"}, "operation_kind": "write"}},
    "supported_operation_kinds": ["write"],
    "remote_operations": [],
    "human_approval": False,
    "model_escalation": False,
}


class AdapterDenied(PermissionError):
    pass


def _path(value):
    if type(value) is not str or not value:
        raise AdapterDenied("path must be bounded UTF-8 text")
    try:
        if len(value.encode("utf-8", errors="strict")) > 4096:
            raise AdapterDenied("path must be bounded UTF-8 text")
    except UnicodeEncodeError as exc:
        raise AdapterDenied("path must be valid UTF-8 text") from exc
    if "\\" in value or "\x00" in value or value.startswith("/") or PureWindowsPath(value).drive:
        raise AdapterDenied("path must be relative POSIX syntax")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise AdapterDenied("path must be canonical and contained")
    return value


class ThinHarnessAdapter:
    def __init__(self, socket_path, *, expected_fingerprint, request_fn=ipc_request):
        if type(expected_fingerprint) is not str or re.fullmatch(r"[0-9a-f]{64}", expected_fingerprint) is None:
            raise ValueError("expected daemon fingerprint must be SHA-256 hex")
        self.socket_path = socket_path
        self.expected_fingerprint = expected_fingerprint
        self._request = request_fn

    def write_file(self, arguments, *, task_id, plan_revision, plan_digest, approval_request_id):
        # Complete all tool validation before any socket request.
        if type(arguments) is not dict or set(arguments) != {"path", "content"}:
            raise AdapterDenied("write_file requires exactly path and content")
        target = _path(arguments["path"])
        content = arguments["content"]
        if type(content) is not str:
            raise AdapterDenied("content must be bounded UTF-8 text")
        try:
            if len(content.encode("utf-8", errors="strict")) > 900000:
                raise AdapterDenied("content must be bounded UTF-8 text")
        except UnicodeEncodeError as exc:
            raise AdapterDenied("content must be valid UTF-8 text") from exc
        payload = {"task_id": task_id, "plan_revision": plan_revision, "plan_digest": plan_digest,
                   "approval_request_id": approval_request_id, "operation_kind": "write",
                   "target": target, "content": content}
        health = self._request(self.socket_path, operation="health", payload={}, request_id=uuid4().hex)
        if not health.get("ok") or health.get("data", {}).get("daemon_key_fingerprint") != self.expected_fingerprint:
            raise AdapterDenied("daemon endpoint fingerprint mismatch")
        return self._request(self.socket_path, operation="execution.apply", payload=payload, request_id=uuid4().hex)

    def call(self, tool_name, arguments, **binding):
        if tool_name != "write_file":
            raise AdapterDenied("tool is not supported")
        return self.write_file(arguments, **binding)


__all__ = ["CAPABILITY_MANIFEST", "AdapterDenied", "ThinHarnessAdapter"]
