"""Platform-selected dedicated service identity helpers for the daemon."""
from __future__ import annotations

try:
    from engineering_gate_platform import current_platform
except ImportError:
    from ..engineering_gate_platform import current_platform

SERVICE = "engineering-gate"


def configured_service_identity():
    return current_platform().configured_service_identity(SERVICE)


def configured_service_ids():
    """Return the configured POSIX UID/GID, failing closed if not provisioned."""
    identity = configured_service_identity()
    if identity.uid is None or identity.gid is None:
        raise RuntimeError("configured service identity has no POSIX UID/GID")
    return identity.uid, identity.gid


def require_service_identity():
    """Require the current process to match the configured service identity."""
    return current_platform().require_service_identity(SERVICE)


__all__ = [
    "SERVICE", "configured_service_identity", "configured_service_ids",
    "require_service_identity",
]
