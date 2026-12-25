"""Explicit daemon schema and legacy-profile migration entry points."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
from dataclasses import replace

try:
    from engineering_gate_core import models
except ImportError:
    from ..engineering_gate_core import models
try:
    from engineering_gate_core.state_store import StateStore, _record_from_json, _record_json
except ImportError:
    from ..engineering_gate_core.state_store import StateStore, _record_from_json, _record_json
try:
    from engineering_gate_core.workflow import canonical_plan_digest
except ImportError:
    from ..engineering_gate_core.workflow import canonical_plan_digest

from .backup import _backup_state_unlocked, _ensure_backup_dir
from .paths import current_uid, current_gid, validate_no_symlink_path, validate_owned_file
from .sanitize import ACTIVE_AUTHORITY_STATES, TERMINAL_STATES, sanitize_record
from .state import open_state, schema_version

CURRENT_SCHEMA = 5


def _migrate_schema_unlocked(paths, *, dry_run=False):
    if paths.state.exists() or paths.state.is_symlink():
        validate_owned_file(paths.state, uid=current_uid(), gid=current_gid(), mode=0o600,
                            label="daemon state file")
    before = schema_version(paths.state) if paths.state.exists() else None
    if dry_run:
        return {"dry_run": True, "before": before, "after": before, "backup": None, "recovered_reserved_leases": 0}
    backup = _backup_state_unlocked(paths) if paths.state.exists() else None
    store, report = open_state(paths)
    return {
        "dry_run": False,
        "before": before,
        "after": report["schema_version"],
        "backup": str(backup) if backup else None,
        "recovered_reserved_leases": report["recovered_reserved_leases"],
    }


def migrate_schema(paths, *, dry_run=False):
    from .locking import daemon_lock
    with daemon_lock(paths):
        return _migrate_schema_unlocked(paths, dry_run=dry_run)


def _read_legacy(path):
    path = validate_no_symlink_path(Path(path), allow_missing=False)
    validate_owned_file(path, uid=current_uid(), gid=current_gid(), mode=0o600,
                        label="legacy state file")
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "task_state" not in tables:
            raise ValueError("legacy state has no task_state table")
        return db.execute("SELECT task_id,payload FROM task_state ORDER BY task_id").fetchall()
    finally:
        db.close()


def _migrate_legacy_unlocked(paths, legacy_state, legacy_approvals=None, *, dry_run=False):
    rows = _read_legacy(legacy_state)
    sanitized, invalidated, terminal_count = [], 0, 0
    for key, payload in rows:
        record = _record_from_json(payload, allow_legacy_missing=True)
        terminal_count += int(record.state in TERMINAL_STATES)
        invalidated += sum(x is not None for x in (
            record.approval, record.approval_request, record.permit,
            record.mutation_proposal, record.mutation_authorization,
            record.plan_review, record.blast_radius,
        )) + len(record.child_leases)
        clean = sanitize_record(record)
        sanitized.append((str(key), _record_json(clean)))
    report = {
        "legacy_tasks": len(rows),
        "imported": len(sanitized),
        "invalidated_approvals_leases": invalidated,
        "terminal_imported": terminal_count,
        "nonterminal_imported": len(rows) - terminal_count,
        "dry_run": dry_run,
    }
    if dry_run:
        return report
    backup = _backup_state_unlocked(paths) if paths.state.exists() else None
    store, _ = open_state(paths)
    connection = store._connect()
    try:
        connection.execute("BEGIN IMMEDIATE")
        for key, payload in sanitized:
            connection.execute("INSERT INTO task_state(task_id,payload) VALUES(?,?)", (key, payload))
        connection.commit()
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()
    report["backup"] = str(backup) if backup else None
    report_path = paths.data_dir / "legacy-migration-report.json"
    fd = os.open(report_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, (json.dumps(report, sort_keys=True, indent=2) + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    return report


def migrate_legacy(paths, legacy_state, legacy_approvals=None, *, dry_run=False):
    from .locking import daemon_lock
    with daemon_lock(paths):
        return _migrate_legacy_unlocked(paths, legacy_state, legacy_approvals, dry_run=dry_run)


__all__ = ["migrate_schema", "migrate_legacy"]
