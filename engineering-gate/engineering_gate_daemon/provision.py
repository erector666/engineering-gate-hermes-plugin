import grp
import json
import os
import pwd
import subprocess
from pathlib import Path

from .keys import ensure_daemon_key

SERVICE = "engineering-gate"
WORKER = "engineering-gate-worker"


def provision_worker_identity():
    """Idempotently create the dedicated non-login worker identity (root only)."""
    if os.geteuid() != 0: raise PermissionError("worker identity provisioning requires root")
    try: gate = grp.getgrnam(SERVICE)
    except KeyError:
        subprocess.run(["groupadd", "--system", SERVICE], check=True)
        gate = grp.getgrnam(SERVICE)
    try: account = pwd.getpwnam(WORKER)
    except KeyError:
        subprocess.run(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "--gid", SERVICE, WORKER], check=True)
        account = pwd.getpwnam(WORKER)
    if account.pw_gid != gate.gr_gid: raise PermissionError("worker primary group must be engineering-gate")
    return account.pw_uid, gate.gr_gid


def provision_protected_workspace(workspace, *, builder_uid):
    """Make a workspace worker-owned and non-writable by its configured builder UID."""
    worker_uid, gate_gid = provision_worker_identity()
    if type(builder_uid) is not int or builder_uid < 0 or builder_uid == worker_uid:
        raise ValueError("a distinct configured builder UID is required")
    root = Path(workspace).resolve(strict=True)
    if root == Path("/") or root.is_symlink(): raise ValueError("unsafe workspace root")
    for path in (root, *root.rglob("*")):
        info = path.lstat()
        if path.is_symlink(): raise ValueError("workspace contains a symlink")
        os.chown(path, worker_uid, gate_gid, follow_symlinks=False)
        # Builder needs traversal/read access; only the worker owner may mutate.
        # The service group deliberately receives no write bit either.
        os.chmod(path, 0o755 if path.is_dir() else 0o644, follow_symlinks=False)
    return {"workspace": str(root), "worker_uid": worker_uid, "builder_uid": builder_uid, "group_gid": gate_gid}


def unit_text(data_dir="/var/lib/engineering-gate", install_root="/opt/engineering-gate", executable="/usr/bin/python3"):
    return f"""[Unit]
Description=Engineering Gate protected state daemon
After=local-fs.target

[Service]
Type=simple
User={SERVICE}
Group={SERVICE}
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths={data_dir}
WorkingDirectory={install_root}
Environment=PYTHONPATH={install_root}/engineering-gate
Restart=on-failure
ExecStart={executable} -m engineering_gate_daemon.cli run --data-dir {data_dir}

[Install]
WantedBy=multi-user.target
"""


def provision(paths, unit_path=None, *, install_unit=False, approver_uids=(), builder_uids=(),
              policy_version="missing-policy-v0", required_for=None, approval_ttl_seconds=300):
    user, group = pwd.getpwnam(SERVICE), grp.getgrnam(SERVICE)
    if os.geteuid() != 0: raise PermissionError("provisioning requires root to assign the service identity")
    paths.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chown(paths.data_dir, user.pw_uid, group.gr_gid); os.chmod(paths.data_dir, 0o700)
    for directory in (paths.keys, paths.backups, paths.runtime):
        directory.mkdir(mode=0o700, exist_ok=True)
        os.chown(directory, user.pw_uid, group.gr_gid); os.chmod(directory, 0o700)
    paths.socket_dir.mkdir(mode=0o710, parents=True, exist_ok=True)
    os.chown(paths.socket_dir, user.pw_uid, group.gr_gid); os.chmod(paths.socket_dir, 0o710)
    worker_uid, worker_gid = provision_worker_identity()
    paths.worker_socket_dir.mkdir(mode=0o710, parents=True, exist_ok=True)
    os.chown(paths.worker_socket_dir, worker_uid, worker_gid); os.chmod(paths.worker_socket_dir, 0o710)
    # Generate with service ownership semantics without changing process identity.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption, PublicFormat
    key = Ed25519PrivateKey.generate()
    for target, data, mode in ((paths.daemon_private_key, key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()), 0o600),
                               (paths.daemon_public_key, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw), 0o644)):
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
        try: os.write(fd, data); os.fchown(fd, user.pw_uid, group.gr_gid)
        finally: os.close(fd)
    # Approvers can read the endpoint pin from the protected runtime directory.
    pin = paths.socket_dir / "daemon-authorization.pub"
    fd = os.open(pin, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o644)
    try:
        os.write(fd, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        os.fchown(fd, user.pw_uid, group.gr_gid)
    finally:
        os.close(fd)
    worker_pin = paths.worker_socket_dir / "daemon-authorization.pub"
    fd = os.open(worker_pin, os.O_CREAT | os.O_TRUNC | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o644)
    try:
        os.write(fd, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        os.fchown(fd, worker_uid, worker_gid)
        os.fchmod(fd, 0o644)
    finally: os.close(fd)
    from .config import config_payload
    from engineering_gate_core.governance_policy import RiskLevel
    payload = json.dumps(config_payload(
        approver_uids=approver_uids, builder_uids=builder_uids, policy_version=policy_version,
        required_for=tuple(level.value for level in RiskLevel) if required_for is None else required_for,
        approval_ttl_seconds=approval_ttl_seconds,
    ), sort_keys=True, indent=2) + "\n"
    fd = os.open(paths.config, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.fchown(fd, user.pw_uid, group.gr_gid)
        os.write(fd, payload.encode("utf-8"))
    finally:
        os.close(fd)
    if unit_path:
        target = Path(unit_path)
        if install_unit and target.parent != Path("/etc/systemd/system"):
            raise ValueError("systemd unit installation requires /etc/systemd/system")
        target.write_text(unit_text(paths.data_dir))
        os.chmod(target, 0o644)
    return {"uid": user.pw_uid, "gid": group.gr_gid, "data_dir": str(paths.data_dir),
            "socket_dir": str(paths.socket_dir), "unit_path": str(unit_path) if unit_path else None}
