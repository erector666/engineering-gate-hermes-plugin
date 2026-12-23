import os
from pathlib import Path
import sqlite3
import stat

from engineering_gate_core.state_store import StateStore, StateStoreError


def schema_version(path):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    os.close(fd)
    try:
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            row = db.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
            return None if row is None else int(row[0])
        finally: db.close()
    except (sqlite3.Error, ValueError) as exc:
        raise StateStoreError("unable to read state schema version") from exc


def open_state(paths, *, expected_owner=None):
    owner = os.geteuid() if expected_owner is None else expected_owner
    info = paths.data_dir.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or stat.S_IMODE(info.st_mode) != 0o700:
        raise PermissionError("daemon data directory must be owned by service UID and mode 0700")
    if paths.state.exists() or paths.state.is_symlink():
        info = paths.state.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or stat.S_IMODE(info.st_mode) != 0o600:
            raise PermissionError("daemon state must be a service-owned regular file with mode 0600")
    before = schema_version(paths.state) if paths.state.exists() else None
    reserved_before = 0
    if paths.state.exists():
        db = sqlite3.connect(f"file:{paths.state}?mode=ro", uri=True)
        try:
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='mutation_leases'").fetchone():
                reserved_before = db.execute("SELECT COUNT(*) FROM mutation_leases WHERE status='RESERVED'").fetchone()[0]
        finally: db.close()
    store = StateStore(paths.state)
    return store, {"schema_version_before": before, "schema_version": schema_version(paths.state), "recovered_reserved_leases": reserved_before}
