"""Persisted optional dashboard provisioning metadata.

Dashboard provisioning remains outside governance state and authorization. The
config stores only paths/identity binding (never the operator token) so
upgrade/rollback can regenerate units for the active release.
"""
from __future__ import annotations

import json, os, stat, tempfile
from pathlib import Path

CONFIG_NAME = "dashboard-config.json"
FIELDS = ("data_dir", "socket_dir", "state_dir", "registry_path", "user", "group",
          "host", "port", "unit_prefix")


def write_dashboard_config(prefix, *, data_dir, socket_dir, state_dir, registry_path,
                           user, group, host, port, unit_prefix):
    value = {"data_dir": str(data_dir), "socket_dir": str(socket_dir),
             "state_dir": str(state_dir), "registry_path": str(registry_path),
             "user": str(user), "group": str(group), "host": str(host),
             "port": int(port), "unit_prefix": str(unit_prefix)}
    target = Path(prefix) / CONFIG_NAME
    if target.exists() or target.is_symlink():
        st = target.lstat()
        if target.is_symlink() or not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, os.geteuid()):
            raise ValueError("unsafe dashboard config path")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise PermissionError("dashboard config is writable by group/world")
    fd, tmp = tempfile.mkstemp(prefix=".dashboard-config-", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(value, f, sort_keys=True, separators=(",", ":"))
            f.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, target)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
    return value


def read_dashboard_config(prefix):
    target = Path(prefix) / CONFIG_NAME
    if not target.exists():
        if target.is_symlink():
            raise ValueError("unsafe dashboard config path")
        return None
    st = target.lstat()
    if target.is_symlink() or not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, os.geteuid()):
        raise ValueError("unsafe dashboard config path")
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise PermissionError("dashboard config is writable by group/world")
    value = json.loads(target.read_text(encoding="utf-8"))
    if type(value) is not dict or set(value) != set(FIELDS):
        raise ValueError("invalid dashboard config")
    if type(value["port"]) is not int or not 0 <= value["port"] <= 65535:
        raise ValueError("invalid dashboard config port")
    for name in FIELDS:
        if name in ("port",):
            continue
        if type(value[name]) is not str or not value[name] or "\x00" in value[name]:
            raise ValueError("invalid dashboard config " + name)
    for name in ("data_dir", "socket_dir", "state_dir", "registry_path"):
        if not Path(value[name]).is_absolute():
            raise ValueError("dashboard config path must be absolute")
    return value


def refresh_dashboard_units(prefix, release, *, systemd_dir, apply_system=False, runner=None):
    """Regenerate optional units for a newly active release; never starts them."""
    config = read_dashboard_config(prefix)
    if config is None:
        return {"present": False}
    try:
        from engineering_gate_oversight_service.provision_dashboard import dashboard_units
    except ImportError:
        from ..engineering_gate_oversight_service.provision_dashboard import dashboard_units
    units = dashboard_units(release, data_dir=config["data_dir"], socket_dir=config["socket_dir"],
                            state_dir=config["state_dir"], registry_path=config["registry_path"],
                            user=config["user"], group=config["group"], host=config["host"],
                            port=config["port"], unit_prefix=config["unit_prefix"])
    if apply_system:
        from .installer import _system_apply
        _system_apply({name.removesuffix(".service"): content for name, content in units.items()},
                      systemd_dir, "reload-only", runner)
    return {"present": True, "release": str(release), "units": sorted(units),
            "applied": bool(apply_system)}
