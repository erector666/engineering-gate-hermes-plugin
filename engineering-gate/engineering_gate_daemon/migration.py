import json
import os
from pathlib import Path
import sqlite3
from dataclasses import replace

from engineering_gate_core import models
from engineering_gate_core.state_store import StateStore, _record_from_json, _record_json
from engineering_gate_core.workflow import canonical_plan_digest
from .backup import backup_state
from .state import open_state, schema_version

CURRENT_SCHEMA = 5
ACTIVE_AUTHORITY_STATES = {models.TaskState.BLAST_RADIUS, models.TaskState.PLAN_REVIEW,
    models.TaskState.AWAITING_APPROVAL, models.TaskState.APPROVED, models.TaskState.IMPLEMENTING,
    models.TaskState.VERIFYING, models.TaskState.RESULT_REVIEW, models.TaskState.HANDOFF}
TERMINAL = {models.TaskState.COMPLETED, models.TaskState.CANCELLED, models.TaskState.REJECTED, models.TaskState.FAILED}


def migrate_schema(paths, *, dry_run=False):
    before = schema_version(paths.state) if paths.state.exists() else None
    if dry_run: return {"dry_run": True, "before": before, "after": before, "backup": None, "recovered_reserved_leases": 0}
    backup = backup_state(paths) if before is not None else None
    store, report = open_state(paths)
    return {"dry_run": False, "before": before, "after": report["schema_version"], "backup": str(backup) if backup else None,
            "recovered_reserved_leases": report["recovered_reserved_leases"]}


def _read_legacy(path):
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "task_state" not in tables: raise ValueError("legacy state has no task_state table")
        return db.execute("SELECT task_id,payload FROM task_state ORDER BY task_id").fetchall()
    finally: db.close()


def migrate_legacy(paths, legacy_state, legacy_approvals=None, *, dry_run=False):
    legacy_state = Path(legacy_state)
    if legacy_approvals is not None: legacy_approvals = Path(legacy_approvals)
    rows = _read_legacy(legacy_state)
    sanitized, invalidated, terminal = [], 0, 0
    for key, payload in rows:
        record = _record_from_json(payload, allow_legacy_missing=True)
        is_terminal = record.state in TERMINAL
        active = record.state in ACTIVE_AUTHORITY_STATES
        invalidated += sum(x is not None for x in (record.approval, record.approval_request, record.permit,
                        record.mutation_proposal, record.mutation_authorization, record.plan_review,
                        record.blast_radius)) + len(record.child_leases)
        clean = replace(record, approval=None, approval_request=None, permit=None, mutation_proposal=None,
            mutation_authorization=None, plan_review=None, blast_radius=None, verification=(), result_review=None,
            handoff=None, child_leases=(), evidence=())
        if active:
            clean = replace(clean, state=models.TaskState.PLAN, revision=models.PlanRevision(int(clean.revision)+1),
                history=clean.history + (models.TaskState.PLAN,))
        if clean.plan is not None: clean = replace(clean, plan_digest=canonical_plan_digest(clean.plan))
        sanitized.append((str(key), _record_json(clean)))
        terminal += int(is_terminal)
    report = {"legacy_tasks": len(rows), "imported": len(sanitized), "invalidated_approvals_leases": invalidated,
              "terminal_imported": terminal, "nonterminal_imported": len(rows) - terminal, "dry_run": dry_run}
    if dry_run: return report
    backup = backup_state(paths) if paths.state.exists() else None
    store, _ = open_state(paths)
    connection = store._connect()
    try:
        connection.execute("BEGIN IMMEDIATE")
        for key, payload in sanitized: connection.execute("INSERT INTO task_state(task_id,payload) VALUES(?,?)", (key, payload))
        connection.commit()
    except BaseException:
        connection.rollback(); raise
    finally: connection.close()
    report["backup"] = str(backup) if paths.state.exists() and backup else None
    report_path = paths.data_dir / "legacy-migration-report.json"
    report_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    os.chmod(report_path, 0o600)
    return report
