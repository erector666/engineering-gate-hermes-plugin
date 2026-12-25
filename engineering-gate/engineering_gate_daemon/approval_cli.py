"""Independent human approval CLI for the Engineering Gate daemon (Phase 3)."""
from __future__ import annotations

import argparse
import hashlib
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
    _authenticate_endpoint(args)
    try:
        response = request(_socket_path(args), operation=operation, payload=payload,
                           request_id=uuid.uuid4().hex)
    except (IpcUnavailableError, ProtocolError) as exc:
        raise SystemExit(f"gate-approval-cli: {exc}") from exc
    if not response["ok"]:
        raise SystemExit(f"gate-approval-cli: {response['code']}: {response['error']}")
    return response["data"]


def _authenticate_endpoint(args):
    explicit = getattr(args, "daemon_fingerprint", None)
    key_setting = getattr(args, "daemon_public_key", None)
    expected = None
    if explicit:
        expected = explicit
        if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
            raise SystemExit("gate-approval-cli: daemon endpoint pin unavailable: daemon fingerprint must be lowercase SHA-256 hex")
    if key_setting or not explicit:
        key_path = (Path(key_setting) if key_setting
                    else Path(args.socket).parent / "daemon-authorization.pub" if args.socket
                    else DaemonPaths(Path(args.data_dir)).daemon_public_key)
        try:
            raw = key_path.read_bytes()
            if len(raw) != 32:
                raise ValueError("daemon public key must contain exactly 32 bytes")
            digest = hashlib.sha256(raw).hexdigest()
            if expected is not None and digest != expected:
                raise ValueError("daemon public key does not match fingerprint pin")
            expected = expected or digest
        except (OSError, ValueError) as exc:
            raise SystemExit(f"gate-approval-cli: daemon endpoint pin unavailable: {exc}") from exc
    try:
        health = request(_socket_path(args), operation="health", payload={}, request_id=uuid.uuid4().hex)
    except (IpcUnavailableError, ProtocolError) as exc:
        raise SystemExit(f"gate-approval-cli: daemon endpoint authentication failed: {exc}") from exc
    if not health.get("ok") or type(health.get("data")) is not dict or health["data"].get("daemon_key_fingerprint") != expected:
        raise SystemExit("gate-approval-cli: daemon endpoint fingerprint mismatch")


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
    parser.add_argument("--daemon-fingerprint", help="Expected daemon Ed25519 public-key SHA-256 fingerprint")
    parser.add_argument("--daemon-public-key", help="Trusted daemon raw Ed25519 public-key file")
    sub = parser.add_subparsers(dest="command", required=True)
    pending = sub.add_parser("pending")
    pending.add_argument("--json", action="store_true")
    pending.add_argument("--task-id")
    assign = sub.add_parser("assign-owner")
    assign.add_argument("--task-id", required=True)
    assign.add_argument("--owner-uid", type=int)
    assign.add_argument("--owner-sid")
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
    if args.command == "assign-owner":
        if (args.owner_uid is None) == (args.owner_sid is None):
            raise SystemExit("gate-approval-cli: provide exactly one of --owner-uid or --owner-sid")
        owner = args.owner_uid if args.owner_uid is not None else args.owner_sid
        if args.owner_uid is not None and args.owner_uid < 0:
            raise SystemExit("gate-approval-cli: owner UID must be non-negative")
        print(json.dumps(_call(args, "task.assign_owner", {
            "task_id": args.task_id, "owner_uid": owner}), sort_keys=True, indent=2))
        return 0
    _decide(args, "approve" if args.command == "approve" else "deny")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
