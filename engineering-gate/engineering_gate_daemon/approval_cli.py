"""Independent human approval CLI for the Engineering Gate daemon (Phase 3)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import uuid

from .ipc import IpcUnavailableError, ProtocolError, request
from .paths import DaemonPaths


def _socket_path(args):
    if args.socket:
        return Path(args.socket)
    return DaemonPaths(Path(args.data_dir)).socket


def _call(args, operation, payload):
    try:
        response = request(_socket_path(args), operation=operation, payload=payload,
                           request_id=uuid.uuid4().hex)
    except (IpcUnavailableError, ProtocolError) as exc:
        raise SystemExit(f"gate-approval-cli: {exc}") from exc
    if not response["ok"]:
        raise SystemExit(f"gate-approval-cli: {response['code']}: {response['error']}")
    return response["data"]


def _render_plan(task):
    plan = task["plan"]
    lines = [
        f"Task: {task['task_id']}",
        f"Objective: {task['objective']}",
        f"State: {task['state']}  Revision: {task['revision']}",
        f"Plan digest: {task['plan_digest']}",
        f"Approval request: {task['approval_request_id']}",
        f"Policy: {task['policy_version']}  Risk: {task['risk']}  Requires human: {task['requires_human']}",
        f"Approval TTL: {task['approval_ttl_seconds']}s",
        "Operations:",
    ]
    for op in plan.get("operations", []):
        lines.append(f"  - {op.get('kind')} {op.get('target')} :: {op.get('rationale')}")
    lines.append("Acceptance criteria:")
    for criterion in plan.get("acceptance_criteria", []):
        lines.append(f"  - {criterion.get('criterion_id')}: {criterion.get('verification_procedure')}")
    lines.append("Verification:")
    for item in plan.get("verification", []):
        lines.append(f"  - {item}")
    lines.append("Exclusions:")
    for item in plan.get("exclusions", []):
        lines.append(f"  - {item}")
    lines.append(f"Workspace: {plan.get('workspace_root')}")
    lines.append(f"Blast radius: {task.get('blast_radius')}")
    lines.append(f"Plan review: {task.get('plan_review')}")
    return "\n".join(lines)


def _find_pending(args, task_id):
    data = _call(args, "approval.pending", {})
    matches = [task for task in data.get("tasks", []) if task.get("task_id") == task_id]
    if len(matches) != 1:
        raise SystemExit("gate-approval-cli: task is not uniquely pending approval")
    task = matches[0]
    if (task["revision"] != args.revision or task["plan_digest"] != args.digest
            or task["approval_request_id"] != args.request_id):
        raise SystemExit("gate-approval-cli: requested revision/digest/request does not match authoritative daemon state")
    return task


def _decide(args, decision):
    task = _find_pending(args, args.task_id)
    print(_render_plan(task))
    if not args.yes:
        if not sys.stdin.isatty():
            raise SystemExit("gate-approval-cli: use --yes for non-interactive approval")
        answer = input(f"{decision.upper()} this exact plan? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            raise SystemExit("gate-approval-cli: approval not submitted")
    receipt = _call(args, "approval.decide", {
        "task_id": args.task_id,
        "plan_revision": args.revision,
        "plan_digest": args.digest,
        "approval_request_id": args.request_id,
        "decision": decision,
    })
    print(json.dumps(receipt, sort_keys=True, indent=2))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="gate-approval-cli")
    parser.add_argument("--socket")
    parser.add_argument("--data-dir", default="/var/lib/engineering-gate")
    sub = parser.add_subparsers(dest="command", required=True)
    pending = sub.add_parser("pending")
    pending.add_argument("--json", action="store_true")
    pending.add_argument("--task-id")
    for name in ("approve", "deny"):
        decide = sub.add_parser(name)
        decide.add_argument("--task-id", required=True)
        decide.add_argument("--revision", required=True, type=int)
        decide.add_argument("--digest", required=True)
        decide.add_argument("--request-id", required=True)
        decide.add_argument("--yes", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "pending":
        data = _call(args, "approval.pending", {})
        tasks = data.get("tasks", [])
        if args.task_id:
            tasks = [task for task in tasks if task.get("task_id") == args.task_id]
        if args.json:
            print(json.dumps({"tasks": tasks}, sort_keys=True, indent=2))
        else:
            if not tasks:
                print("No pending approvals")
            for index, task in enumerate(tasks):
                if index:
                    print("\n" + "-" * 60)
                print(_render_plan(task))
        return 0
    _decide(args, "approve" if args.command == "approve" else "deny")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
