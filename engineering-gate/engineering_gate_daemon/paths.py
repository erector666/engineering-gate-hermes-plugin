from dataclasses import dataclass
import os
from pathlib import Path
import stat
try:
    from engineering_gate_platform import current_platform
except ImportError:
    from ..engineering_gate_platform import current_platform


def current_identity():
    return current_platform().current_identity()


def current_uid():
    return current_identity().uid


def current_gid():
    return current_identity().gid


def ensure_private_file(path, *, mode=0o600):
    platform = current_platform()
    platform.ensure_private_file(Path(path), identity=current_identity(), mode=mode)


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
        if (current_platform().is_reparse(current) if os.name == "nt" else stat.S_ISLNK(info.st_mode)):
            raise ValueError(f"symlink path component is not allowed: {current}")
    return path


def validate_owned_dir(path: Path, *, uid=None, gid=None, mode=0o700,
                       allow_missing=False, label="directory") -> bool:
    """Validate an existing protected directory, rejecting symlinks and wrong modes."""
    path = Path(path)
    platform = current_platform()
    if os.name == "nt":
        try: path.lstat()
        except FileNotFoundError:
            if allow_missing: return False
            raise
        try:
            platform.validate_private_dir(path, identity=current_identity(), mode=mode)
        except FileNotFoundError:
            if allow_missing: return False
            raise
        return True
    owner = os.geteuid() if uid is None else uid
    group = os.getegid() if gid is None else gid
    try:
        info = path.lstat()
    except FileNotFoundError:
        if allow_missing:
            return False
        raise
    if not stat.S_ISDIR(info.st_mode):
        raise PermissionError(f"{label} must be a real directory, not a symlink or file")
    if info.st_uid != owner or info.st_gid != group:
        raise PermissionError(f"{label} must be owned by uid {owner} and gid {group}")
    if stat.S_IMODE(info.st_mode) != mode:
        raise PermissionError(f"{label} must have mode {mode:04o}")
    return True


def validate_owned_file(path: Path, *, uid=None, gid=None, mode=0o600,
                        allow_missing=False, label="file") -> bool:
    """Validate an existing protected file, rejecting symlinks and wrong modes."""
    path = Path(path)
    platform = current_platform()
    if os.name == "nt":
        try: path.lstat()
        except FileNotFoundError:
            if allow_missing: return False
            raise
        try:
            platform.validate_private_file(path, identity=current_identity(), mode=mode)
        except FileNotFoundError:
            if allow_missing: return False
            raise
        return True
    owner = os.geteuid() if uid is None else uid
    group = os.getegid() if gid is None else gid
    try:
        info = path.lstat()
    except FileNotFoundError:
        if allow_missing:
            return False
        raise
    if not stat.S_ISREG(info.st_mode):
        raise PermissionError(f"{label} must be a real regular file, not a symlink")
    if info.st_uid != owner or info.st_gid != group:
        raise PermissionError(f"{label} must be owned by uid {owner} and gid {group}")
    if stat.S_IMODE(info.st_mode) != mode:
        raise PermissionError(f"{label} must have mode {mode:04o}")
    return True


@dataclass(frozen=True)
class DaemonPaths:
    data_dir: Path = Path("/var/lib/engineering-gate")
    socket_dir: Path | None = None

    def __post_init__(self):
        object.__setattr__(self, "data_dir", validate_no_symlink_path(Path(self.data_dir)))
        if self.socket_dir is None:
            object.__setattr__(self, "socket_dir", validate_no_symlink_path(self.data_dir.parent / "engineering-gate-run"))
        else:
            object.__setattr__(self, "socket_dir", validate_no_symlink_path(Path(self.socket_dir)))

    @property
    def state(self): return self.data_dir / "state.sqlite3"
    @property
    def approvals(self): return self.data_dir / "approvals.sqlite3"
    @property
    def permits(self): return self.data_dir / "permits.sqlite3"
    @property
    def config(self): return self.data_dir / "daemon-config.json"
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
    @property
    def socket(self): return self.socket_dir / "gate.sock"
    @property
    def worker_socket_dir(self): return self.data_dir.parent / "engineering-gate-worker-run"
    @property
    def worker_socket(self): return self.worker_socket_dir / "worker.sock"
    @property
    def verifier_socket_dir(self): return self.data_dir.parent / "engineering-gate-verifier-run"
    @property
    def verifier_socket(self): return self.verifier_socket_dir / "verifier.sock"
    @property
    def snapshots(self): return self.data_dir.parent / "engineering-gate-snapshots"
    @property
    def verification(self): return self.data_dir / "verification.sqlite3"
    @property
    def reviews(self): return self.data_dir / "reviews.sqlite3"
    @property
    def operations(self): return self.data_dir / "operations.sqlite3"
    @property
    def reviewer_config(self): return self.data_dir / "reviewer-config.json"
    @property
    def workspace_lock(self): return self.runtime / "workspace.lock"
