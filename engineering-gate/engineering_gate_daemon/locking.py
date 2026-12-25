"""Exclusive single-writer daemon lock covering initialization and admin operations."""
from __future__ import annotations

import contextlib
import os
import stat

from .paths import current_uid, current_gid, validate_owned_dir, validate_owned_file


class DaemonLockError(RuntimeError):
    """The daemon lock is already held by another process."""


@contextlib.contextmanager
def daemon_lock(paths):
    """Hold the exclusive daemon lock for the protected state directory.

    The lock is acquired *before* any state open, migration, recovery or
    administrative mutation. It is non-blocking so a second daemon or an
    offline administrative operation fails closed while a daemon is active.
    """
    if os.name == "nt":
        try:
            from engineering_gate_platform import current_platform
        except ImportError:
            from ..engineering_gate_platform import current_platform
        platform = current_platform()
        identity = platform.current_identity()
        if not paths.data_dir.exists():
            raise PermissionError("daemon data directory is missing")
        platform.validate_private_dir(paths.data_dir, identity=identity, mode=0o700)
        platform.ensure_private_dir(paths.runtime, identity=identity, mode=0o700)
        handle = platform.acquire_lock(paths.lock, identity=identity)
        try:
            yield handle
        finally:
            platform.release_lock(handle)
        return
    uid, gid = current_uid(), current_gid()
    validate_owned_dir(paths.data_dir, uid=uid, gid=gid, mode=0o700, label="daemon data directory")
    if not paths.runtime.exists():
        paths.runtime.mkdir(mode=0o700)
    validate_owned_dir(paths.runtime, uid=uid, gid=gid, mode=0o700, label="daemon runtime directory")
    fd = None
    try:
        try:
            fd = os.open(paths.lock, os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.fchmod(fd, 0o600)
                info = os.fstat(fd)
                if info.st_uid != uid or info.st_gid != gid or not stat.S_ISREG(info.st_mode):
                    raise PermissionError("new daemon lock file is not service-owned regular file")
            except BaseException:
                os.close(fd)
                raise
        except FileExistsError:
            validate_owned_file(paths.lock, uid=uid, gid=gid, mode=0o600, label="daemon lock file")
            fd = os.open(paths.lock, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_gid != gid
                    or stat.S_IMODE(info.st_mode) != 0o600):
                raise PermissionError("daemon lock file changed while opening")
        try:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise DaemonLockError("daemon lock is already held") from exc
        try:
            yield fd
        finally:
            try:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
                fd = None
    finally:
        if fd is not None:
            os.close(fd)


__all__ = ["DaemonLockError", "daemon_lock"]
