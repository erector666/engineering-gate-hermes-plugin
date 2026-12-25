"""Fail-closed Claude Code PreToolUse hook for Engineering Gate.

Native mutating/shell tools and unknown tools are denied. The only mutation
path is the MCP tool `mcp__engineering_gate__gate_write_file`, whose server
forwards the exact arguments to daemon `execution.apply` over IPC. Read-only
`Read` is allowed. The hook never performs writes or grants authorization.
"""
from __future__ import annotations
import json, os, sys
from pathlib import Path

GATE_WRITE_TOOL = "mcp__engineering_gate__gate_write_file"
DENY_REASON = "Engineering Gate permits only scoped read-only Read and the daemon-backed gate_write_file MCP tool."
INVALID_FALLBACK_DENY_REASON = "Engineering Gate denied this tool because its fallback configuration is invalid."
_SENSITIVE_PARTS = frozenset({"secrets", "credentials", ".ssh", ".aws", ".gnupg", ".netrc"})


def _sensitive(rel):
    for part in rel.parts:
        lower = part.lower()
        if lower in _SENSITIVE_PARTS or lower == ".env" or lower.startswith(".env."):
            return True
        if lower.endswith((".pem", ".key")) or lower in {"id_rsa", "id_ed25519", "id_ecdsa"}:
            return True
    return False


def _read_allowed(file_path):
    if not isinstance(file_path, str) or not file_path or "\x00" in file_path:
        return False
    try:
        root = Path(os.environ.get("ENGINEERING_GATE_READ_ROOT") or os.getcwd()).resolve(strict=True)
        candidate = Path(file_path)
        if not candidate.is_absolute():
            candidate = root / candidate
        resolved = candidate.resolve(strict=False)
        rel = resolved.relative_to(root)
    except (OSError, ValueError):
        return False
    return not _sensitive(rel)


def decide_pre_tool(tool_name, args):
    """Return None when allowed, or a deny reason string."""
    if tool_name == "Read" and isinstance(args, dict) and set(args) == {"file_path"} and _read_allowed(args.get("file_path")):
        return None
    if (tool_name == GATE_WRITE_TOOL and isinstance(args, dict) and set(args) == {"path", "content"}
            and isinstance(args.get("path"), str) and args["path"] and isinstance(args.get("content"), str)):
        return None
    fallback = os.environ.get("ENGINEERING_GATE_FALLBACK_COMMAND")
    if fallback is None:
        return DENY_REASON
    if not fallback or len(fallback) > 8000 or "\x00" in fallback:
        return INVALID_FALLBACK_DENY_REASON
    return DENY_REASON + " If you need to continue, run this fallback command: " + fallback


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
