"""Optional read-only dashboard provisioning and systemd unit generation.

The dashboard remains outside the governance authorization path.  These helpers
only create a local operator registry, write separate loopback service units
and report read-only health; they never create or modify governance state.
"""
from __future__ import annotations
import hashlib, json, os, re, secrets, tempfile
from pathlib import Path
from .operators import load_registry


def _safe_dir(path, *, mode=0o700):
    p = Path(path)
    if not p.is_absolute():
        raise ValueError("dashboard state directory must be absolute")
    if p.exists() or p.is_symlink():
        st = p.lstat()
        if not p.is_dir() or p.is_symlink():
            raise ValueError("dashboard state path must be a real directory")
    else:
        p.mkdir(parents=True, mode=mode)
    os.chmod(p, mode)
    return p


def create_operator_registry(state_dir, registry_path, *, operator_id="dashboard-operator",
                             task_scopes=("*",), token=None, overwrite=False):
    """Create a dashboard-local operator credential without demo seed data.

    Returns the plaintext token once for delivery over a secure channel; the
    registry stores only its SHA-256 digest. Never writes a read model or
    governance record.
    """
    if type(operator_id) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", operator_id):
        raise ValueError("invalid dashboard operator id")
    if type(task_scopes) not in (list, tuple) or not task_scopes:
        raise ValueError("task scopes are required")
    scopes = list(task_scopes)
    for scope in scopes:
        if type(scope) is not str or not scope or len(scope) > 256 or any(ord(c) < 32 for c in scope):
            raise ValueError("invalid dashboard task scope")
    _safe_dir(state_dir)
    target = Path(registry_path)
    if not target.is_absolute():
        raise ValueError("operator registry path must be absolute")
    if target.exists() and not overwrite:
        raise FileExistsError("operator registry already exists")
    target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    token = token or secrets.token_urlsafe(32)
    if type(token) is not str or len(token) < 20:
        raise ValueError("operator token must be at least 20 characters")
    payload = {"operators": [{"operator_id": operator_id,
                               "token_sha256": hashlib.sha256(token.encode("utf-8")).hexdigest(),
                               "task_scopes": scopes}]}
    fd, temp = tempfile.mkstemp(prefix=".operators-", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, sort_keys=True, separators=(",", ":"))
            f.write("\n")
        os.chmod(temp, 0o600)
        os.replace(temp, target)
    finally:
        try: os.unlink(temp)
        except FileNotFoundError: pass
    load_registry(target)
    return {"operator_id": operator_id, "registry": str(target), "token": token}


def dashboard_units(release, *, data_dir, socket_dir, state_dir, registry_path,
                    user, group="engineering-gate-dashboard", host="127.0.0.1", port=8765,
                    stale_after=30, unit_prefix="engineering-gate"):
    """Generate hardened optional indexer/server units (loopback GET/HEAD only)."""
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("dashboard host must be loopback")
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("invalid dashboard port")
    if type(stale_after) not in (int, float) or stale_after <= 0:
        raise ValueError("invalid dashboard stale bound")
    for value, label in ((data_dir, "data_dir"), (socket_dir, "socket_dir"), (state_dir, "state_dir"), (registry_path, "registry_path")):
        if not Path(value).is_absolute():
            raise ValueError(label + " must be absolute")
    release = Path(release)
    common = (
        "Type=simple\n"
        f"User={user}\nGroup={group}\nUMask=0077\nNoNewPrivileges=true\n"
        "ProtectSystem=strict\nProtectHome=true\nPrivateTmp=true\n"
        f"ReadWritePaths={state_dir}\nWorkingDirectory={release}\n"
        f"Environment=PYTHONPATH={release}/engineering-gate\n"
        f"Environment=EG_RELEASE_VERSION={release.name}\n"
        "Restart=on-failure\n"
    )
    indexer = (
        "[Unit]\nDescription=Engineering Gate dashboard indexer (read-only)\nAfter=local-fs.target\n\n"
        "[Service]\n" + common +
        "ExecStart=/usr/bin/python3 -m engineering_gate_oversight_service.indexer "
        f"--authority-socket {Path(socket_dir) / 'gate.sock'} --state-dir {state_dir} "
        f"--interval 3 --stale-after {stale_after}\n\n"
        "[Install]\nWantedBy=multi-user.target\n"
    )
    server = (
        "[Unit]\nDescription=Engineering Gate dashboard server (read-only)\nAfter=local-fs.target\n\n"
        "[Service]\n" + common +
        "ExecStart=/usr/bin/python3 -m engineering_gate_oversight_service.server "
        f"--state-dir {state_dir} --operator-registry {registry_path} "
        f"--host {host} --port {port} --stale-after {stale_after}\n\n"
        "[Install]\nWantedBy=multi-user.target\n"
    )
    return {f"{unit_prefix}-dashboard-indexer.service": indexer,
            f"{unit_prefix}-dashboard-server.service": server}


def validate_dashboard_identity(user, group, *, forbidden_uids=()):
    """Require a dedicated non-login account for the optional dashboard units."""
    import grp, pwd
    if type(user) is not str or not user or type(group) is not str or not group:
        raise ValueError("dashboard user and group are required")
    try:
        account = pwd.getpwnam(user)
        group_entry = grp.getgrnam(group)
    except KeyError as exc:
        raise ValueError("dashboard OS identity is not provisioned") from exc
    if account.pw_uid == 0 or account.pw_gid != group_entry.gr_gid:
        raise ValueError("dashboard identity must be a non-root account with its dedicated primary group")
    if account.pw_uid in set(int(uid) for uid in forbidden_uids):
        raise ValueError("dashboard identity conflicts with a governance role UID")
    if account.pw_shell not in ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false"):
        raise ValueError("dashboard identity must use a non-login shell")
    return {"user": user, "group": group, "uid": account.pw_uid, "gid": group_entry.gr_gid}


def dashboard_health(state_dir, registry_path):
    """Read-only health check; missing/unavailable dashboard never affects the daemon."""
    state = Path(state_dir); registry = Path(registry_path)
    checks = {"state_dir": False, "registry": False, "read_model": False}
    try:
        st = state.lstat()
        checks["state_dir"] = state.is_dir() and not state.is_symlink() and (st.st_mode & 0o077) == 0
    except OSError:
        pass
    try:
        st = registry.lstat()
        checks["registry"] = registry.is_file() and not registry.is_symlink() and (st.st_mode & 0o077) == 0
        if checks["registry"]:
            load_registry(registry)
    except Exception:
        checks["registry"] = False
    try:
        raw = json.loads((state / "read-model.json").read_text(encoding="utf-8"))
        checks["read_model"] = isinstance(raw, dict) and isinstance(raw.get("views"), dict)
    except Exception:
        pass
    return {"ok": all(checks.values()), "checks": checks}
