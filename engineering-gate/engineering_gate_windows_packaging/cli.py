"""Command line interface for the W5 Windows packaging slice."""
import argparse, json, sys
from .installer import install, uninstall, health, diagnose

def main(argv=None):
    parser = argparse.ArgumentParser(prog="engineering-gate-windows")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("install", "uninstall", "health", "diagnose"):
        p = sub.add_parser(name); p.add_argument("--prefix", required=True)
        if name == "install":
            p.add_argument("--version", required=True); p.add_argument("--data-dir", required=True); p.add_argument("--socket-dir", required=True)
            p.add_argument("--service-name", default="EngineeringGateSharedAuthority"); p.add_argument("--service-sid", default="S-1-5-18")
            p.add_argument("--approver-sid", action="append", default=[]); p.add_argument("--builder-sid", action="append", default=[])
            p.add_argument("--oversight-sid", action="append", default=[]); p.add_argument("--manifests")
    args = parser.parse_args(argv)
    try:
        if args.command == "install": result = install(args.prefix, args.version, data_dir=args.data_dir, socket_dir=args.socket_dir,
            service_name=args.service_name, service_sid=args.service_sid, approver_sids=args.approver_sid, builder_sids=args.builder_sid,
            oversight_sids=args.oversight_sid, manifests=args.manifests)
        elif args.command == "uninstall": result = uninstall(args.prefix)
        elif args.command == "health": result = health(args.prefix)
        else: result = diagnose(args.prefix)
        print(json.dumps(result, sort_keys=True, indent=2)); return 0 if result.get("ok") else 1
    except Exception as exc:
        print(json.dumps({"ok": False, "error": type(exc).__name__ + ": " + str(exc)}, sort_keys=True)); return 1

if __name__ == "__main__": sys.exit(main())
