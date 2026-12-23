import fcntl
import json
import os
from pathlib import Path
import signal
import time

from .keys import ensure_daemon_key, daemon_fingerprint
from .state import open_state, schema_version


class Daemon:
    def __init__(self, paths): self.paths = paths; self._stop = False

    def initialize(self):
        self.paths.runtime.mkdir(mode=0o700, exist_ok=True)
        self.paths.keys.mkdir(mode=0o700, exist_ok=True)
        store, report = open_state(self.paths)
        public = ensure_daemon_key(self.paths)
        return store, {**report, "daemon_key_fingerprint": daemon_fingerprint(public)}

    def status(self):
        return {"initialized": self.paths.state.exists(), "schema_version": schema_version(self.paths.state) if self.paths.state.exists() else None,
                "running": self.paths.runtime_json.exists()}

    def run(self):
        if os.geteuid() == 0: raise PermissionError("daemon run refuses root; use the engineering-gate service identity")
        self.initialize()
        fd = os.open(self.paths.lock, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            start = time.time()
            runtime = {"pid": os.getpid(), "started_at": start, "schema_version": schema_version(self.paths.state),
                       "daemon_key_fingerprint": daemon_fingerprint(self.paths.daemon_public_key.read_bytes())}
            self.paths.runtime_json.write_text(json.dumps(runtime, sort_keys=True) + "\n")
            os.chmod(self.paths.runtime_json, 0o600)
            previous = {}
            for sig in (signal.SIGTERM, signal.SIGINT):
                previous[sig] = signal.signal(sig, lambda *_: setattr(self, "_stop", True))
            try:
                while not self._stop: time.sleep(0.1)
            finally:
                for sig, handler in previous.items(): signal.signal(sig, handler)
                try: self.paths.runtime_json.unlink()
                except FileNotFoundError: pass
        finally:
            os.close(fd)
        return 0
