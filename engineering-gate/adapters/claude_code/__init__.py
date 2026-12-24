"""Thin Claude Code adapter for Engineering Gate.

Claude Code is the second harness. Governance authority remains in the
Engineering Gate daemon; this package only maps Claude Code hook/tool events to
the existing daemon IPC protocol via the generic thin adapter boundary.
"""
from .hooks import decide_pre_tool, main as hook_main

HARNESS_ID = "claude-code"
CAPABILITIES = {
    "version": 1,
    "mutation_surfaces": ["write_file"],
    "supported_tools": {
        "gate_write_file": {"arguments": {"path": "relative_posix_path", "content": "str"}, "operation_kind": "write"},
    },
    "read_only_tools": ["Read"],
    "human_approval": "daemon-cli/external",
    "model_escalation": "unsupported",
    "inference_cancellation": "unsupported",
    "unsupported_tools": ["Write", "Edit", "MultiEdit", "NotebookEdit", "Bash", "WebFetch", "WebSearch", "unknown"],
}

__all__ = ["HARNESS_ID", "CAPABILITIES", "decide_pre_tool", "hook_main"]
