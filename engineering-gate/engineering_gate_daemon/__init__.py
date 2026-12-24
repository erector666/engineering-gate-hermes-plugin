"""Protected standalone daemon foundation for Engineering Gate (Phase 2)."""

from .paths import DaemonPaths
from .service import Daemon

__all__ = ["Daemon", "DaemonPaths"]
