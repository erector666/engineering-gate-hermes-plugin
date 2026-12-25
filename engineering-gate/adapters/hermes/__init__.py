"""Hermes plugin that delegates every protected mutation to the Gate daemon."""
from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from .hooks import _fallback, register_hooks

import logging
logger = logging.getLogger(__name__)

_CONFIG = "engineering-gate-daemon.json"
_KEYS = {"socket_path", "daemon_key_fingerprint", "task_id", "plan_revision",
         "plan_digest", "approval_request_id"}
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate configuration field")
        result[key] = value
    return result


def _profile_home(ctx):
    home = Path(ctx._manager.home_path).expanduser().resolve(strict=True)
    if not home.is_dir():
        raise PermissionError("invalid Hermes profile home")
    return home


def _load_config(home):
    path = home / _CONFIG
    if path.is_symlink() or not path.is_file():
        raise PermissionError("daemon task config is missing or unsafe")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise PermissionError("daemon task config is missing or unsafe") from exc
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 16384):
            raise PermissionError("daemon task config has unsafe ownership or mode")
        raw = os.read(fd, 16385).decode("utf-8", errors="strict")
    finally:
        os.close(fd)
    if len(raw.encode("utf-8")) > 16384:
        raise PermissionError("daemon task config is too large")
    data = json.loads(raw, object_pairs_hook=_pairs)
    if type(data) is not dict or set(data) != _KEYS:
        raise PermissionError("daemon task config has invalid fields")
    socket = data["socket_path"]
    if type(socket) is not str or not socket.startswith("/") or "\x00" in socket or len(socket) > 4096:
        raise PermissionError("invalid daemon endpoint")
    if type(data["daemon_key_fingerprint"]) is not str or not _DIGEST.fullmatch(data["daemon_key_fingerprint"]):
        raise PermissionError("invalid daemon fingerprint")
    for key in ("task_id", "approval_request_id"):
        if type(data[key]) is not str or not _ID.fullmatch(data[key]):
            raise PermissionError("invalid task binding")
    if type(data["plan_revision"]) is not int or data["plan_revision"] < 0:
        raise PermissionError("invalid plan revision")
    if type(data["plan_digest"]) is not str or not _DIGEST.fullmatch(data["plan_digest"]):
        raise PermissionError("invalid plan digest")
    return data


def _adapter(home):
    config = _load_config(home)
    from ..thin import ThinHarnessAdapter
    adapter = ThinHarnessAdapter(config["socket_path"], expected_fingerprint=config["daemon_key_fingerprint"])
    binding = {key: config[key] for key in ("task_id", "plan_revision", "plan_digest", "approval_request_id")}
    return adapter, binding


def _write(ctx, args, **kwargs):
    try:
        _fallback()
        adapter, binding = _adapter(_profile_home(ctx))
        result = adapter.write_file(args, **binding)
        if not isinstance(result, dict) or not result.get("ok"):
            failure = result if isinstance(result, dict) else {
                "error": "Engineering Gate daemon authorization unavailable."}
            try:
                command = _fallback()
                if command is not None:
                    failure = {**failure, "fallback_command": command}
            except Exception:
                failure = {"error": "Engineering Gate fallback configuration is invalid."}
            return json.dumps(failure, sort_keys=True, separators=(",", ":"))
        return json.dumps(result, sort_keys=True, separators=(",", ":"))
    except Exception as exc:
        logger.warning("Engineering Gate adapter request failed: %s: %s", type(exc).__name__, exc)
        result = {"error": "Engineering Gate daemon authorization unavailable."}
        try:
            command = _fallback()
            if command is not None:
                result["fallback_command"] = command
        except Exception:
            result["error"] = "Engineering Gate fallback configuration is invalid."
        return json.dumps(result, sort_keys=True, separators=(",", ":"))


def register(ctx) -> None:
    """Register exact Gate write tool, pre-tool gate, and terminal middleware."""
    register_hooks(ctx)
    schema = {
        "name": "gate_write_file",
        "description": "Write a file inside the approved workspace through the Engineering Gate daemon.",
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"], "additionalProperties": False},
    }
    ctx.register_tool(name="gate_write_file", toolset="engineering_gate", schema=schema,
                      description=schema["description"],
                      handler=lambda args, **kw: _write(ctx, args, **kw), is_async=False)

    def middleware(tool_name, args, next_call, **kwargs):
        if tool_name == "gate_write_file":
            # Never delegate a Gate-owned mutation to Hermes' native tool executor.
            return _write(ctx, args, **kwargs)
        if tool_name == "read_file" and type(args) is dict and set(args) == {"path"} and type(args["path"]) is str and args["path"]:
            return next_call(args)
        return json.dumps({"error": "Engineering Gate blocked this tool."})

    ctx.register_middleware("tool_execution", middleware)


__all__ = ["register"]
