"""Fail-closed Hermes tool gate for the daemon-backed adapter."""
from __future__ import annotations

import os


def _block():
    try:
        command = _fallback()
    except Exception:
        return {"action": "block", "message": "Engineering Gate fallback configuration is invalid."}
    message = "Engineering Gate allows only read_file and gate_write_file."
    if command is not None:
        message += " Use the trusted approval fallback command: " + command
    return {"action": "block", "message": message}


def _fallback():
    value = os.environ.get("ENGINEERING_GATE_FALLBACK_COMMAND")
    if value is None:
        return None
    if not value or len(value) > 8000 or "\x00" in value:
        raise ValueError("invalid fallback command")
    return value


def _allowed(tool_name, args):
    _fallback()
    return ((tool_name == "read_file" and type(args) is dict and set(args) == {"path"}
             and type(args["path"]) is str and bool(args["path"]))
            or (tool_name == "gate_write_file" and type(args) is dict
                and set(args) == {"path", "content"}
                and type(args["path"]) is str and bool(args["path"])
                and type(args["content"]) is str))


def pre_tool_call(tool_name: str = "", args=None, **kwargs):
    try:
        return None if _allowed(tool_name, args) else _block()
    except Exception:
        return {"action": "block", "message": "Engineering Gate fallback configuration is invalid."}


def register_hooks(ctx):
    def callback(tool_name: str = "", args=None, **kwargs):
        try:
            return None if _allowed(tool_name, args) else _block()
        except Exception:
            return {"action": "block", "message": "Engineering Gate fallback configuration is invalid."}
    ctx.register_hook("pre_tool_call", callback)
    return callback


__all__ = ["pre_tool_call", "register_hooks"]
