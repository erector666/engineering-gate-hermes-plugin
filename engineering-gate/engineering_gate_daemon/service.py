"""Deterministic Phase 2 daemon skeleton with crash-aware runtime state."""
from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import tempfile
import time

from .identity import configured_service_ids, require_service_identity
from .keys import ensure_daemon_key, daemon_fingerprint
from .locking import daemon_lock
from .paths import validate_owned_dir, validate_owned_file
from .state import open_state, schema_version


def _process_start_ticks(pid):
    try:
        raw = Path(f"/proc/{int(pid)}/stat").read_text(encoding="utf-8", errors="strict")
        rest = raw.rsplit(")", 1)[1].split()
        return int(rest[19])
    except (OSError, ValueError, IndexError):
        return None


def _pid_matches(pid, start_ticks):
    if type(pid) is not int or pid <= 0 or type(start_ticks) is not int or start_ticks < 0:
        return False
    current = _process_start_ticks(pid)
    if current is None or current != start_ticks:
        return False
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, PermissionError):
        return False
    return True


def _write_runtime(path, payload):
    parent = path.parent
    if path.exists() or path.is_symlink():
        validate_owned_file(path, uid=os.geteuid(), gid=os.getegid(), mode=0o600,
                            label="runtime metadata file")
    fd, temporary = tempfile.mkstemp(prefix=".runtime-", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(payload, sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _unlink_runtime(path):
    if path.exists() or path.is_symlink():
        validate_owned_file(path, uid=os.geteuid(), gid=os.getegid(), mode=0o600,
                            label="runtime metadata file")
        path.unlink()


class Daemon:
    def __init__(self, paths):
        self.paths = paths
        self._stop = False

    def _ensure_protected_dirs(self):
        for directory, label in (
            (self.paths.keys, "daemon key directory"),
            (self.paths.runtime, "daemon runtime directory"),
            (self.paths.backups, "daemon backup directory"),
        ):
            if directory.exists() or directory.is_symlink():
                validate_owned_dir(directory, uid=os.geteuid(), gid=os.getegid(), mode=0o700, label=label)
            else:
                directory.mkdir(mode=0o700)
                validate_owned_dir(directory, uid=os.geteuid(), gid=os.getegid(), mode=0o700, label=label)

    def _initialize_unlocked(self):
        self._ensure_protected_dirs()
        store, report = open_state(self.paths)
        public = ensure_daemon_key(self.paths)
        return store, {**report, "daemon_key_fingerprint": daemon_fingerprint(public)}

    def initialize(self):
        with daemon_lock(self.paths):
            return self._initialize_unlocked()

    def status(self):
        uid, gid = configured_service_ids()
        validate_owned_dir(self.paths.data_dir, uid=uid, gid=gid, mode=0o700,
                           label="daemon data directory")
        if self.paths.state.exists() or self.paths.state.is_symlink():
            validate_owned_file(self.paths.state, uid=uid, gid=gid, mode=0o600,
                                label="daemon state file")
        result = {
            "initialized": self.paths.state.exists(),
            "schema_version": schema_version(self.paths.state) if self.paths.state.exists() else None,
            "running": False,
            "stale_runtime": False,
            "runtime": None,
            "runtime_error": None,
            "pid": None,
        }
        runtime_path = self.paths.runtime_json
        if runtime_path.exists() or runtime_path.is_symlink():
            try:
                validate_owned_file(runtime_path, uid=uid, gid=gid, mode=0o600,
                                    label="runtime metadata file")
                data = json.loads(runtime_path.read_text(encoding="utf-8"))
                if type(data) is not dict or set(data) != {
                        "pid", "pid_start_ticks", "started_at", "schema_version", "daemon_key_fingerprint"}:
                    raise ValueError("runtime metadata schema is invalid")
                if (type(data["pid"]) is not int or type(data["pid_start_ticks"]) is not int
                        or type(data["started_at"]) not in (int, float)
                        or type(data["schema_version"]) is not int
                        or type(data["daemon_key_fingerprint"]) is not str):
                    raise ValueError("runtime metadata fields are invalid")
                running = _pid_matches(data["pid"], data["pid_start_ticks"])
                result.update({
                    "running": running,
                    "stale_runtime": not running,
                    "runtime": data,
                    "pid": data["pid"],
                })
            except Exception as exc:
                result.update({
                    "running": False,
                    "stale_runtime": True,
                    "runtime_error": repr(exc),
                })
        return result

    def run(self):
        uid, gid = require_service_identity()
        with daemon_lock(self.paths):
            # Lock acquired before any initialization, migration, recovery or state mutation.
            store, report = self._initialize_unlocked()
            runtime = {
                "pid": os.getpid(),
                "pid_start_ticks": _process_start_ticks(os.getpid()),
                "started_at": time.time(),
                "schema_version": schema_version(self.paths.state),
                "daemon_key_fingerprint": report["daemon_key_fingerprint"],
            }
            if runtime["pid_start_ticks"] is None:
                raise RuntimeError("unable to determine daemon process start time")
            _write_runtime(self.paths.runtime_json, runtime)
            previous = {}
            for sig in (signal.SIGTERM, signal.SIGINT):
                previous[sig] = signal.signal(sig, lambda *_: setattr(self, "_stop", True))
            try:
                while not self._stop:
                    time.sleep(0.1)
            finally:
                for sig, handler in previous.items():
                    signal.signal(sig, handler)
                _unlink_runtime(self.paths.runtime_json)
        return 0


__all__ = ["Daemon"]
