import os
from pathlib import Path
import sqlite3

try:
    from engineering_gate_core.state_store import StateStore, StateStoreError
except ImportError:
    from ..engineering_gate_core.state_store import StateStore, StateStoreError

from .paths import current_uid, current_gid, validate_owned_dir, validate_owned_file, ensure_private_file


def schema_version(path):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    os.close(fd)
    try:
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            row = db.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
            return None if row is None else int(row[0])
        finally:
            db.close()
    except (sqlite3.Error, ValueError) as exc:
        raise StateStoreError("unable to read state schema version") from exc


def open_state(paths, *, expected_owner=None, expected_group=None):
    owner = current_uid() if expected_owner is None else expected_owner
    group = current_gid() if expected_group is None else expected_group
    validate_owned_dir(paths.data_dir, uid=owner, gid=group, mode=0o700,
                       label="daemon data directory")
    if paths.state.exists() or paths.state.is_symlink():
        validate_owned_file(paths.state, uid=owner, gid=group, mode=0o600,
                            label="daemon state file")
    before = schema_version(paths.state) if paths.state.exists() else None
    if before is None and not paths.state.is_symlink():
        ensure_private_file(paths.state, mode=0o600)
    reserved_before = 0
    if paths.state.exists():
        db = sqlite3.connect(f"file:{paths.state}?mode=ro", uri=True)
        try:
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='mutation_leases'").fetchone():
                reserved_before = db.execute("SELECT COUNT(*) FROM mutation_leases WHERE status='RESERVED'").fetchone()[0]
        finally:
            db.close()
    store = StateStore(paths.state)
    return store, {
        "schema_version_before": before,
        "schema_version": schema_version(paths.state),
        "recovered_reserved_leases": reserved_before,
    }
