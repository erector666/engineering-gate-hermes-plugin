"""Engineering Gate v5-A1 — minimal fail-closed pre-tool-call bridge plugin.

This replaces the legacy v3 stateful plugin. The plugin registers a
single hook — ``pre_tool_call`` — and delegates every call to the pure-Python
bridge (``engineering_gate.bridge``). It carries no on-disk state, spawns no
child process, invokes no judge, and manages no lock/stuck/evidence machinery.

Mutation tools (``write_file``, ``patch``) are validated and authorized by the
injected adapter; anything invalid or unauthorized fails closed (block).
Read-only and unrelated tools are always allowed.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

# Import the bridge module robustly: prefer the package-relative import (the
# normal plugin load path), and fall back to absolute/bare imports when the
# module is loaded flat rather than as part of a package.
try:
    from . import bridge
except ImportError:  # pragma: no cover - flat/standalone loading fallback
    try:
        from engineering_gate import bridge
    except ImportError:  # pragma: no cover - plugin dir on sys.path fallback
        import bridge  # type: ignore[no-redef]

def _daemon_socket_path() -> str:
    explicit = os.environ.get("ENGINEERING_GATE_SOCKET")
    if explicit:
        return explicit
    home = os.environ.get("HERMES_HOME", os.path.expanduser("~/.hermes"))
    return os.path.join(home, "run", "engineering-gate.sock")


_bridge = bridge.MutationBridge(
    adapter=bridge.UnixSocketAdapter(_daemon_socket_path())
)


def pre_tool_call(
    tool_name: str = "",
    args: Any = None,
    **kwargs: Any,
) -> Optional[Dict[str, str]]:
    """Return ``None`` (allow) or ``{"action": "block", "message": ...}`` (block)."""
    return _bridge.handle_pre_tool_call(tool_name, args, **kwargs)


def register(ctx) -> None:
    """Register only the ``pre_tool_call`` hook."""
    ctx.register_hook("pre_tool_call", pre_tool_call)
    logger.info("Engineering Gate v4: registered pre_tool_call bridge")
