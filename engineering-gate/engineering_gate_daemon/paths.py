from dataclasses import dataclass
import os
from pathlib import Path
import stat


def validate_no_symlink_path(path: Path, *, allow_missing=True) -> Path:
    path = Path(os.path.abspath(path))
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        try:
            info = current.lstat()
        except FileNotFoundError:
            if not allow_missing:
                raise ValueError(f"path component is missing: {current}")
            continue
        if stat.S_ISLNK(info.st_mode):
            raise ValueError(f"symlink path component is not allowed: {current}")
    return path


@dataclass(frozen=True)
class DaemonPaths:
    data_dir: Path = Path("/var/lib/engineering-gate")

    def __post_init__(self):
        object.__setattr__(self, "data_dir", validate_no_symlink_path(Path(self.data_dir)))

    @property
    def state(self): return self.data_dir / "state.sqlite3"
    @property
    def keys(self): return self.data_dir / "keys"
    @property
    def daemon_private_key(self): return self.keys / "daemon-authorization.key"
    @property
    def daemon_public_key(self): return self.keys / "daemon-authorization.pub"
    @property
    def backups(self): return self.data_dir / "backups"
    @property
    def runtime(self): return self.data_dir / "runtime"
    @property
    def lock(self): return self.runtime / "daemon.lock"
    @property
    def runtime_json(self): return self.runtime / "runtime.json"
