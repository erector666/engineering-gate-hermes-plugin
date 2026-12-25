import argparse
import json
from pathlib import Path

from .paths import DaemonPaths
from .service import Daemon
from .state import open_state
from .backup import backup_state, restore_state
from .migration import migrate_schema, migrate_legacy
from .keys import enroll_reviewer_public_key


def main(argv=None):
    parser = argparse.ArgumentParser(prog="engineering-gate-daemon")
    parser.add_argument("command", choices=("run", "initialize", "status", "provision", "backup", "restore", "migrate", "migrate-legacy", "enroll-reviewer", "daemon-public-key"))
    parser.add_argument("--data-dir", default="/var/lib/engineering-gate")
    parser.add_argument("--socket-dir")
    parser.add_argument("--approver-uid", action="append", type=int, default=[])
    parser.add_argument("--builder-uid", action="append", type=int, default=[])
    parser.add_argument("--source")
    parser.add_argument("--legacy-state")
    parser.add_argument("--legacy-approvals")
    parser.add_argument("--reviewer-key")
    parser.add_argument("--key-id"); parser.add_argument("--reviewer-id"); parser.add_argument("--reviewer-provider")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--unit-path"); parser.add_argument("--install-unit", action="store_true")
    args = parser.parse_args(argv)
    paths = DaemonPaths(Path(args.data_dir), Path(args.socket_dir) if args.socket_dir else None)
    daemon = Daemon(paths)
    if args.command == "run": return daemon.run()
    if args.command == "initialize": _, result = daemon.initialize()
    elif args.command == "status": result = daemon.status()
    elif args.command == "provision":
        from .provision import provision
        result = provision(paths, args.unit_path, install_unit=args.install_unit,
                           approver_uids=args.approver_uid, builder_uids=args.builder_uid)
    elif args.command == "backup": result = {"backup": str(backup_state(paths))}
    elif args.command == "restore": result = restore_state(paths, args.source)
    elif args.command == "migrate": result = migrate_schema(paths, dry_run=args.dry_run)
    elif args.command == "migrate-legacy": result = migrate_legacy(paths, args.legacy_state, args.legacy_approvals, dry_run=args.dry_run)
    elif args.command == "enroll-reviewer":
        from .locking import daemon_lock
        with daemon_lock(paths):
            store, _ = open_state(paths)
            rec = enroll_reviewer_public_key(store, args.key_id, args.reviewer_id, args.reviewer_provider, args.reviewer_key)
        result = {"key_id": rec.key_id, "reviewer_id": rec.reviewer_id}
    elif args.command == "daemon-public-key": result = {"public_key": paths.daemon_public_key.read_bytes().hex()}
    else: result = {}
    print(json.dumps(result, sort_keys=True)); return 0


if __name__ == "__main__": raise SystemExit(main())
