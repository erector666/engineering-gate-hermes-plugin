#!/usr/bin/env python3
"""Engineering Gate Doctor — read-only health checks.

The Doctor inspects a checkout and (optionally) an installed target and
reports component health. It is strictly read-only:

  * it never edits config, environment, or credentials,
  * it never starts or stops the daemon or the Hermes gateway,
  * it never writes files (bytecode compilation is disabled; sources are
    compile()'d in memory only).

Exit codes are deterministic:
  0 — all required components present and valid (healthy),
  1 — at least one required component missing or invalid.

A daemon that is simply not running is reported as a *warning* (status
"warn"), not a failure: the Doctor detects liveness but does not require it.
An explicit --socket path that is missing or cannot be pinged is a failure
(status "fail"), because the caller asserted that the daemon lives there; a
default-derived socket that is simply absent is only a warning.

Usage:
  gate_doctor.py [--hermes-home PATH] [--repo-root PATH] [--socket PATH] [--json]
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import socket
import sys
import time

PLUGIN_VERSION = "4.0.0"
BINARY_NAME = "engineering-gate-daemon"

STATUS_OK = "ok"
STATUS_WARN = "warn"
STATUS_FAIL = "fail"
STATUS_SKIP = "skip"


def repo_root_default() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def hermes_home_default() -> str:
    return os.environ.get("HERMES_HOME") or os.path.join(os.path.expanduser("~"), ".hermes")


def _resolve_plugin_dir(repo_root: str, hermes_home: str | None, allow_installed_fallback: bool) -> str:
    candidates = [os.path.join(repo_root, "engineering-gate")]
    if allow_installed_fallback and hermes_home:
        candidates.append(os.path.join(hermes_home, "plugins", "engineering-gate"))
    for candidate in candidates:
        if os.path.isfile(os.path.join(candidate, "plugin.yaml")):
            return candidate
    return candidates[0]


def _parse_plugin_yaml(text: str):
    """Parse the tiny YAML subset plugin.yaml uses.

    Returns (version, hooks) where version is the string value of the top-level
    ``version`` key and hooks is the list of items under the top-level
    ``hooks`` list. This is a purpose-built reader for the known file shape, not
    a general YAML parser (the Doctor is stdlib-only).
    """
    version = None
    hooks: list[str] = []
    in_hooks = False
    for line in text.splitlines():
        if not line or line.lstrip().startswith("#"):
            continue
        if not line.startswith((" ", "\t")):  # top-level key
            in_hooks = False
            stripped = line.strip()
            if stripped.endswith(":"):
                key = stripped[:-1].strip()
                in_hooks = (key == "hooks")
                continue
            if ":" in stripped:
                key, _, val = stripped.partition(":")
                if key.strip() == "version":
                    version = val.strip().strip("\"'")
        elif in_hooks and line.strip().startswith("- "):
            hooks.append(line.strip()[2:].strip())
    return version, hooks


def check_plugin_manifest(repo_root: str, hermes_home: str | None = None, allow_installed_fallback: bool = False):
    """Verify plugin.yaml declares v4.0.0 and only the pre_tool_call hook."""
    path = os.path.join(_resolve_plugin_dir(repo_root, hermes_home, allow_installed_fallback), "plugin.yaml")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        return STATUS_FAIL, f"cannot read plugin.yaml: {exc}"
    version, hooks = _parse_plugin_yaml(text)
    if version != PLUGIN_VERSION:
        return STATUS_FAIL, f"plugin.yaml version {version!r} != {PLUGIN_VERSION!r}"
    if hooks != ["pre_tool_call"]:
        return STATUS_FAIL, f"plugin.yaml hooks {hooks!r} != ['pre_tool_call']"
    return STATUS_OK, "plugin.yaml: v4.0.0, hooks=[pre_tool_call]"


def check_bridge(repo_root: str, hermes_home: str | None = None, allow_installed_fallback: bool = False):
    """Compile and import the bridge/plugin; verify hook registration."""
    pkg_dir = _resolve_plugin_dir(repo_root, hermes_home, allow_installed_fallback)
    try:
        for fname in ("__init__.py", "bridge.py"):
            with open(os.path.join(pkg_dir, fname), "r", encoding="utf-8") as fh:
                compile(fh.read(), fname, "exec")
    except (OSError, SyntaxError) as exc:
        return STATUS_FAIL, f"compile failed: {exc}"

    sys.dont_write_bytecode = True
    name = "engineering_gate"
    try:
        if name in sys.modules:
            mod = sys.modules[name]
        else:
            spec = importlib.util.spec_from_file_location(
                name, os.path.join(pkg_dir, "__init__.py"),
                submodule_search_locations=[pkg_dir],
            )
            if spec is None or spec.loader is None:
                return STATUS_FAIL, "cannot build import spec for engineering-gate"
            mod = importlib.util.module_from_spec(spec)
            sys.modules[name] = mod
            spec.loader.exec_module(mod)
    except Exception as exc:  # noqa: BLE001 — report any import failure
        return STATUS_FAIL, f"import failed: {exc}"

    class _Ctx:
        def __init__(self) -> None:
            self.hooks: dict[str, object] = {}

        def register_hook(self, hook_name: str, fn: object) -> None:
            self.hooks[hook_name] = fn

    ctx = _Ctx()
    try:
        mod.register(ctx)
    except Exception as exc:  # noqa: BLE001
        return STATUS_FAIL, f"register() failed: {exc}"
    if set(ctx.hooks) != {"pre_tool_call"}:
        return STATUS_FAIL, f"unexpected hooks registered: {sorted(ctx.hooks)}"
    return STATUS_OK, "bridge compiles and registers pre_tool_call"


def check_daemon_binary(hermes_home: str, repo_root: str):
    """Verify the daemon binary is present and executable."""
    candidates = [
        os.path.join(hermes_home, "bin", BINARY_NAME),
        os.path.join(repo_root, "bin", BINARY_NAME),
    ]
    seen = []
    for path in candidates:
        seen.append(path)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return STATUS_OK, path
    return STATUS_FAIL, f"daemon binary not found (checked: {', '.join(seen)})"


def ping_daemon(socket_path: str, timeout: float = 2.0):
    """Send one ping and return the decoded response dict, or raise."""
    request_id = "doctor-%d" % int(time.time() * 1000)
    payload = json.dumps({
        "version": "1.0",
        "request_id": request_id,
        "op": "ping",
    }).encode("utf-8")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(socket_path)
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        data = bytearray()
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data.extend(chunk)
    finally:
        sock.close()
    return json.loads(bytes(data).decode("utf-8"))


def check_daemon_ping(socket_path: str, explicit: bool = False):
    """Ping the daemon over its Unix socket, if it is running.

    When ``explicit`` is True the caller supplied an explicit ``--socket``
    path, so a missing or unreachable socket is a hard failure (nonzero exit).
    When ``explicit`` is False the socket path was derived from the default
    location, so a daemon that is simply not running is only a warning.
    """
    level = STATUS_FAIL if explicit else STATUS_WARN
    if not os.path.exists(socket_path):
        return level, "daemon not running (no socket at %s)" % socket_path
    try:
        resp = ping_daemon(socket_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return level, "daemon not reachable at %s: %s" % (socket_path, exc)
    if resp.get("ok") is True and resp.get("op") == "ping":
        return STATUS_OK, "ping ok (version %s)" % resp.get("version")
    err = resp.get("error") or {}
    return STATUS_FAIL, "ping failed: %s" % err.get("message", resp)


def run_checks(args) -> dict:
    checks = []
    checks.append({"name": "plugin_manifest", **dict(zip(("status", "detail"), check_plugin_manifest(args.repo_root, args.hermes_home, args.repo_root_defaulted)))})
    checks.append({"name": "bridge", **dict(zip(("status", "detail"), check_bridge(args.repo_root, args.hermes_home, args.repo_root_defaulted)))})
    checks.append({"name": "daemon_binary", **dict(zip(("status", "detail"), check_daemon_binary(args.hermes_home, args.repo_root)))})
    checks.append({"name": "daemon_ping", **dict(zip(("status", "detail"), check_daemon_ping(args.socket, args.socket_explicit)))})
    healthy = all(c["status"] != STATUS_FAIL for c in checks)
    return {
        "healthy": healthy,
        "exit_code": 0 if healthy else 1,
        "hermes_home": args.hermes_home,
        "repo_root": args.repo_root,
        "socket": args.socket,
        "checks": checks,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="gate_doctor.py", description="Engineering Gate read-only health check")
    parser.add_argument("--hermes-home", default=None, help="installed target (default: $HERMES_HOME or ~/.hermes)")
    parser.add_argument("--repo-root", default=None, help="repository checkout (default: parent of this script)")
    parser.add_argument("--socket", default=None, help="daemon unix socket (default: $HERMES_HOME/run/engineering-gate.sock)")
    parser.add_argument("--json", action="store_true", help="emit a single JSON document")
    args = parser.parse_args(argv)

    repo_root_defaulted = args.repo_root is None
    repo_root = os.path.abspath(args.repo_root or repo_root_default())
    hermes_home = os.path.abspath(args.hermes_home or hermes_home_default())
    socket_explicit = args.socket is not None
    socket_path = args.socket or os.path.join(hermes_home, "run", "engineering-gate.sock")

    # Namespace-less attribute access for the check runners.
    args.repo_root = repo_root
    args.hermes_home = hermes_home
    args.socket = socket_path
    args.socket_explicit = socket_explicit
    args.repo_root_defaulted = repo_root_defaulted

    result = run_checks(args)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for c in result["checks"]:
            print("[%s] %s: %s" % (c["status"].upper(), c["name"], c["detail"]))
        print("overall: %s" % ("healthy" if result["healthy"] else "unhealthy"))
    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
