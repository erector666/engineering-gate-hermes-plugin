import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
from datetime import datetime, timezone

from .state import schema_version
from .paths import validate_no_symlink_path


def backup_state(paths, destination=None):
    data_info = paths.data_dir.lstat()
    if not stat.S_ISDIR(data_info.st_mode) or data_info.st_uid != os.geteuid() or stat.S_IMODE(data_info.st_mode) != 0o700:
        raise PermissionError("daemon data directory must be service-owned mode 0700")
    state_info = paths.state.lstat()
    if not stat.S_ISREG(state_info.st_mode) or state_info.st_uid != os.geteuid() or stat.S_IMODE(state_info.st_mode) != 0o600:
        raise PermissionError("daemon state must be service-owned regular file mode 0600")
    paths.backups.mkdir(mode=0o700, exist_ok=True)
    info = paths.backups.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise PermissionError("backup directory must be service-owned mode 0700")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = Path(destination) if destination else paths.backups / f"state-{stamp}.sqlite3"
    target = validate_no_symlink_path(target)
    if target.exists(): raise FileExistsError(target)
    fd, temporary = tempfile.mkstemp(prefix=".backup-", dir=paths.backups)
    os.fchmod(fd, 0o600); os.close(fd)
    try:
        source = sqlite3.connect(f"file:{paths.state}?mode=ro", uri=True)
        dest = sqlite3.connect(temporary)
        try:
            source.backup(dest)
            result = dest.execute("PRAGMA integrity_check").fetchone()[0]
            if result != "ok": raise ValueError("SQLite backup integrity check failed")
        finally: dest.close(); source.close()
        os.replace(temporary, target)
        os.chmod(target, 0o600)
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        manifest = {"sha256": digest, "integrity_check": "ok", "schema_version": schema_version(target)}
        manifest_path = target.with_suffix(target.suffix + ".json")
        manifest_path.write_text(json.dumps(manifest, sort_keys=True) + "\n")
        os.chmod(manifest_path, 0o600)
        return target
    finally:
        try: os.unlink(temporary)
        except FileNotFoundError: pass


def restore_state(paths, source):
    data_info = paths.data_dir.lstat()
    if not stat.S_ISDIR(data_info.st_mode) or data_info.st_uid != os.geteuid() or stat.S_IMODE(data_info.st_mode) != 0o700:
        raise PermissionError("daemon data directory must be service-owned mode 0700")
    source = validate_no_symlink_path(Path(source), allow_missing=False)
    info = source.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise PermissionError("backup must be a service-owned regular file with mode 0600")
    db = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
    try:
        if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok": raise ValueError("backup integrity check failed")
        version = db.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
        if version is None or int(version[0]) != 5: raise ValueError("backup schema version is unsupported")
    finally: db.close()
    fd, temp = tempfile.mkstemp(prefix=".restore-", dir=paths.data_dir)
    os.close(fd)
    try:
        src, dst = sqlite3.connect(f"file:{source}?mode=ro", uri=True), sqlite3.connect(temp)
        try: src.backup(dst)
        finally: dst.close(); src.close()
        os.chmod(temp, 0o600)
        os.replace(temp, paths.state)
        return version[0]
    finally:
        try: os.unlink(temp)
        except FileNotFoundError: pass
