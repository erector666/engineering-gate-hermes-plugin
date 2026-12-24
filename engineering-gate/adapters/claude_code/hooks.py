"""Fail-closed Claude Code PreToolUse hook for Engineering Gate.

Native mutating/shell tools and unknown tools are denied. The only mutation
path is the MCP tool `mcp__engineering_gate__gate_write_file`, whose server
forwards the exact arguments to daemon `execution.apply` over IPC. Read-only
`Read` is allowed. The hook never performs writes or grants authorization.
"""
from __future__ import annotations
import json, sys

GATE_WRITE_TOOL = "mcp__engineering_gate__gate_write_file"
DENY_REASON = "Engineering Gate permits only exact read-only Read and the daemon-backed gate_write_file MCP tool."


def decide_pre_tool(tool_name, args):
    """Return None when allowed, or a deny reason string."""
    if tool_name == "Read" and isinstance(args, dict) and set(args) == {"file_path"} and isinstance(args.get("file_path"), str) and args["file_path"]:
        return None
    if (tool_name == GATE_WRITE_TOOL and isinstance(args, dict) and set(args) == {"path", "content"}
            and isinstance(args.get("path"), str) and args["path"] and isinstance(args.get("content"), str)):
        return None
    return DENY_REASON


def hook_response(tool_name, args):
    reason = decide_pre_tool(tool_name, args)
    if reason is None:
        return None
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": reason}}


def main():
    try:
        raw = sys.stdin.read(1_000_000)
        event = json.loads(raw)
        if type(event) is not dict or event.get("hook_event_name") != "PreToolUse":
            return 0
        response = hook_response(event.get("tool_name", ""), event.get("tool_input"))
        if response is not None:
            sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
    except Exception:
        # Fail closed on malformed hook input.
        sys.stdout.write(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
            "permissionDecision": "deny", "permissionDecisionReason": "Engineering Gate hook input invalid"}}) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
