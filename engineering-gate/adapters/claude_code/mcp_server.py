#!/usr/bin/env python3
"""Minimal stdio MCP server exposing daemon-backed gate_write_file for Claude Code.

The server is a thin adapter: it contains no lifecycle/policy logic and calls the
daemon's existing `execution.apply` IPC operation through adapters.thin. The
daemon remains the sole authority for approval, permits, writes and verification.
"""
from __future__ import annotations
import argparse, json, os, sys
try:
    from adapters.thin import ThinHarnessAdapter
except ImportError:
    from ...adapters.thin import ThinHarnessAdapter
try:
    from engineering_gate_daemon.ipc import request as ipc_request
except ImportError:
    from ...engineering_gate_daemon.ipc import request as ipc_request


def _send(value):
    sys.stdout.write(json.dumps(value, separators=(",", ":"), ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _recv():
    line = sys.stdin.readline()
    if not line:
        return None
    return json.loads(line)


def serve(*, socket_path, fingerprint, task_id, plan_revision, plan_digest, approval_request_id,
          fallback_command=None):
    adapter = ThinHarnessAdapter(socket_path, expected_fingerprint=fingerprint, request_fn=ipc_request)
    binding = {"task_id": task_id, "plan_revision": plan_revision,
               "plan_digest": plan_digest, "approval_request_id": approval_request_id}
    while True:
        try:
            msg = _recv()
        except Exception:
            break
        if msg is None:
            break
        if type(msg) is not dict:
            continue
        method = msg.get("method")
        ident = msg.get("id")
        params = msg.get("params") or {}
        if method == "initialize":
            version = params.get("protocolVersion", "2024-11-05") if type(params) is dict else "2024-11-05"
            _send({"jsonrpc": "2.0", "id": ident, "result": {
                "protocolVersion": version, "capabilities": {"tools": {}},
                "serverInfo": {"name": "engineering_gate", "version": "1.0.0"}}})
        elif method == "notifications/initialized" or method == "initialized":
            continue
        elif method == "ping":
            _send({"jsonrpc": "2.0", "id": ident, "result": {}})
        elif method == "tools/list":
            _send({"jsonrpc": "2.0", "id": ident, "result": {"tools": [{
                "name": "gate_write_file",
                "description": "Write exact approved file content through the Engineering Gate daemon (requires daemon-issued plan approval and permit).",
                "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}}, "required": ["path", "content"], "additionalProperties": False}
            }]}})
        elif method == "tools/call":
            name = params.get("name") if type(params) is dict else None
            arguments = params.get("arguments") if type(params) is dict else None
            if name != "gate_write_file":
                _send({"jsonrpc": "2.0", "id": ident, "result": {"content": [{"type": "text", "text": json.dumps({"error": "unsupported tool"})}], "isError": True}})
                continue
            try:
                response = adapter.write_file(arguments, **binding)
                if not response.get("ok"):
                    error = {"error": response.get("error", "daemon denied")}
                    if fallback_command is not None:
                        error["fallback_command"] = fallback_command
                    _send({"jsonrpc": "2.0", "id": ident, "result": {"content": [{"type": "text", "text": json.dumps(error)}], "isError": True}})
                else:
                    _send({"jsonrpc": "2.0", "id": ident, "result": {"content": [{"type": "text", "text": json.dumps(response.get("data", {}))}], "isError": False}})
            except Exception as exc:
                error = {"error": str(exc)}
                if fallback_command is not None:
                    error["fallback_command"] = fallback_command
                _send({"jsonrpc": "2.0", "id": ident, "result": {"content": [{"type": "text", "text": json.dumps(error)}], "isError": True}})
        elif method in ("resources/list", "prompts/list"):
            _send({"jsonrpc": "2.0", "id": ident, "result": {"resources": []} if method == "resources/list" else {"prompts": []}})
        elif ident is not None:
            _send({"jsonrpc": "2.0", "id": ident, "error": {"code": -32601, "message": "method not found"}})


def main(argv=None):
    import re
    p = argparse.ArgumentParser()
    p.add_argument("--socket", required=True)
    p.add_argument("--fingerprint", required=True)
    p.add_argument("--task-id", required=True)
    p.add_argument("--plan-revision", type=int, required=True)
    p.add_argument("--plan-digest", required=True)
    p.add_argument("--approval-request-id", required=True)
    p.add_argument("--fallback-command", type=_fallback_command_arg)
    p.add_argument("--run-as-uid", type=int)
    a = p.parse_args(argv)
    if a.run_as_uid is not None:
        if a.run_as_uid < 0:
            raise SystemExit("--run-as-uid must be a non-negative integer")
        if os.geteuid() != a.run_as_uid:
            raise SystemExit(f"--run-as-uid mismatch: process effective UID is {os.geteuid()}")
    fingerprint = a.fingerprint.lower()
    if not re.fullmatch(r"[0-9a-f]{64}", fingerprint): raise SystemExit("invalid fingerprint")
    serve(socket_path=a.socket, fingerprint=fingerprint, task_id=a.task_id,
          plan_revision=a.plan_revision, plan_digest=a.plan_digest,
          approval_request_id=a.approval_request_id, fallback_command=a.fallback_command)


def _fallback_command_arg(value):
    if not value or len(value) > 8000 or "\x00" in value:
        raise argparse.ArgumentTypeError("fallback command must be non-empty, at most 8000 characters, and contain no NUL")
    return value


if __name__ == "__main__":
    main()
