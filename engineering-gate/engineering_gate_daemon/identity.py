"""Dedicated Linux service identity helpers for the Phase 2 daemon."""
from __future__ import annotations

import grp
import os
import pwd

SERVICE = "engineering-gate"


def configured_service_ids():
    """Return the configured system UID/GID, failing closed if not provisioned."""
    try:
        user = pwd.getpwnam(SERVICE)
        group = grp.getgrnam(SERVICE)
    except KeyError as exc:
        raise PermissionError(f"configured service identity {SERVICE!r} is not provisioned") from exc
    return user.pw_uid, group.gr_gid


def require_service_identity():
    """Require exact configured UID and GID, not merely a non-root UID."""
    uid, gid = configured_service_ids()
    if os.geteuid() != uid or os.getegid() != gid:
        raise PermissionError(
            f"daemon must run with configured service UID/GID {uid}:{gid}, "
            f"current identity is {os.geteuid()}:{os.getegid()}"
        )
    return uid, gid


__all__ = ["SERVICE", "configured_service_ids", "require_service_identity"]
