"""Select the host platform implementation for the shared authority."""
from __future__ import annotations

import os


def current_platform():
    if os.name == "nt":
        from .windows import WindowsAuthorityPlatform
        return WindowsAuthorityPlatform()
    from .posix import PosixAuthorityPlatform
    return PosixAuthorityPlatform()


__all__ = ["current_platform"]
