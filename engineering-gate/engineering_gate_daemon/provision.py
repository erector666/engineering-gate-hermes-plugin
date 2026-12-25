import grp
import json
import os
import pwd
import subprocess
import stat
from pathlib import Path

from .keys import ensure_daemon_key

SERVICE = "engineering-gate"
WORKER = "engineering-gate-worker"
VERIFIER = "engineering-gate-verifier"
REVIEWER = "engineering-gate-reviewer"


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

def provision_verifier_identity():
    """Idempotently provision the isolated verification executor identity."""
    if os.geteuid() != 0: raise PermissionError("verifier identity provisioning requires root")
    try: gate = grp.getgrnam(SERVICE)
    except KeyError:
        subprocess.run(["groupadd", "--system", SERVICE], check=True); gate = grp.getgrnam(SERVICE)
    try: account = pwd.getpwnam(VERIFIER)
    except KeyError:
        subprocess.run(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "--gid", SERVICE, VERIFIER], check=True)
        account = pwd.getpwnam(VERIFIER)
    if account.pw_gid != gate.gr_gid: raise PermissionError("verifier primary group must be engineering-gate")
    return account.pw_uid, gate.gr_gid

def provision_reviewer_identity():
    """Idempotently provision the isolated semantic reviewer (root only)."""
    if os.geteuid() != 0: raise PermissionError("reviewer identity provisioning requires root")
    try: gate=grp.getgrnam(SERVICE)
    except KeyError:
        subprocess.run(["groupadd","--system",SERVICE],check=True); gate=grp.getgrnam(SERVICE)
    try: account=pwd.getpwnam(REVIEWER)
    except KeyError:
        subprocess.run(["useradd","--system","--no-create-home","--shell","/usr/sbin/nologin","--gid",SERVICE,REVIEWER],check=True); account=pwd.getpwnam(REVIEWER)
    if account.pw_gid!=gate.gr_gid: raise PermissionError("reviewer primary group must be engineering-gate")
    return account.pw_uid,gate.gr_gid


def provision_protected_workspace(workspace, *, builder_uid):
    """Make a workspace worker-owned and non-writable by its configured builder UID."""
    worker_uid, gate_gid = provision_worker_identity()
    service_uid = pwd.getpwnam(SERVICE).pw_uid
    if type(builder_uid) is not int or builder_uid <= 0 or builder_uid in (worker_uid, service_uid):
        raise ValueError("a distinct configured builder UID is required")
    account = pwd.getpwuid(builder_uid)
    forbidden_gids = {0, gate_gid, pwd.getpwuid(worker_uid).pw_gid}
    try: builder_groups={g.gr_gid for g in grp.getgrall() if account.pw_name in g.gr_mem}
    except Exception: builder_groups=set()
    if account.pw_gid in forbidden_gids or builder_groups & forbidden_gids: raise ValueError("builder group is privileged")
    candidate=Path(workspace)
    if not candidate.is_absolute() or candidate.resolve(strict=True)!=candidate: raise ValueError("workspace must be canonical and absolute")
    current=Path("/")
    for component in candidate.parts[1:]:
        current=current/component
        info=current.lstat()
        if stat.S_ISLNK(info.st_mode): raise ValueError("workspace path contains a symlink")
        if current != candidate and (info.st_uid==builder_uid or info.st_mode & (stat.S_IWUSR if info.st_uid==builder_uid else 0)):
            raise ValueError("builder-controlled workspace ancestor")
        if current != candidate and (info.st_uid==builder_uid or (info.st_mode & 0o002 and not (info.st_mode & stat.S_ISVTX and info.st_uid in (0,service_uid,worker_uid)))):
            raise ValueError("workspace ancestor can be relocated by builder")
        if current != candidate and info.st_mode & 0o020 and info.st_gid in ({account.pw_gid} | builder_groups):
            raise ValueError("workspace ancestor is builder-group writable")
    root=candidate
    if root == Path("/"): raise ValueError("unsafe workspace root")
    for path in (root, *root.rglob("*")):
        info = path.lstat()
        if (stat.S_ISLNK(info.st_mode) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
                or (stat.S_ISREG(info.st_mode) and info.st_nlink!=1)):
            raise ValueError("workspace contains an unsafe entry")
        mode=stat.S_IMODE(info.st_mode) & ~0o6022
        if info.st_uid==builder_uid or info.st_mode & stat.S_IWUSR and info.st_uid==builder_uid: raise ValueError("builder-owned workspace entry")
        os.chown(path, worker_uid, gate_gid, follow_symlinks=False)
        os.chmod(path, mode, follow_symlinks=False)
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


def provision(paths, unit_path=None, *, install_unit=False, approver_uids=(), builder_uids=(), oversight_uids=(),
              policy_version="missing-policy-v0", required_for=None, approval_ttl_seconds=300,
              preserve_existing=True):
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
    verifier_uid, verifier_gid = provision_verifier_identity()
    provision_reviewer_identity()
    paths.worker_socket_dir.mkdir(mode=0o710, parents=True, exist_ok=True)
    # Worker-owned directory with daemon-group write/traverse for cancellation markers.
    os.chown(paths.worker_socket_dir, worker_uid, group.gr_gid); os.chmod(paths.worker_socket_dir, 0o730)
    paths.verifier_socket_dir.mkdir(mode=0o710, parents=True, exist_ok=True)
    os.chown(paths.verifier_socket_dir, verifier_uid, verifier_gid); os.chmod(paths.verifier_socket_dir, 0o710)
    paths.snapshots.mkdir(mode=0o750, parents=True, exist_ok=True)
    os.chown(paths.snapshots, user.pw_uid, group.gr_gid); os.chmod(paths.snapshots, 0o750)
    # Generate with service ownership semantics without changing process identity.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption, PublicFormat
    key = None
    if paths.daemon_private_key.exists() or paths.daemon_public_key.exists():
        if not preserve_existing or not paths.daemon_private_key.is_file() or not paths.daemon_public_key.is_file():
            raise ValueError("existing daemon key material is incomplete")
        from .paths import validate_owned_file
        validate_owned_file(paths.daemon_private_key,uid=user.pw_uid,gid=group.gr_gid,mode=0o600,label="daemon private key")
        validate_owned_file(paths.daemon_public_key,uid=user.pw_uid,gid=group.gr_gid,mode=0o644,label="daemon public key")
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
        key=Ed25519PrivateKey.from_private_bytes(paths.daemon_private_key.read_bytes())
        if key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=paths.daemon_public_key.read_bytes(): raise ValueError("existing daemon key pair does not match")
    else:
        if not preserve_existing and (paths.daemon_private_key.exists() or paths.daemon_public_key.exists()): raise FileExistsError("key material exists")
        key = Ed25519PrivateKey.generate()
        for target, data, mode in ((paths.daemon_private_key, key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()), 0o600),
                                   (paths.daemon_public_key, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw), 0o644)):
            fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os,"O_NOFOLLOW",0), mode)
            try: os.write(fd, data); os.fchown(fd, user.pw_uid, group.gr_gid)
            finally: os.close(fd)
    # Approvers can read the endpoint pin from the protected runtime directory.
    pin = paths.socket_dir / "daemon-authorization.pub"
    pin_data=paths.daemon_public_key.read_bytes()
    if pin.exists():
        if pin.is_symlink() or not pin.is_file() or pin.read_bytes()!=pin_data: raise ValueError("existing daemon pin is unsafe or mismatched")
    else:
        fd = os.open(pin, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o644)
        try: os.write(fd,pin_data); os.fchown(fd,user.pw_uid,group.gr_gid)
        finally: os.close(fd)
    worker_pin = paths.worker_socket_dir / "daemon-authorization.pub"
    fd = os.open(worker_pin, os.O_CREAT | os.O_TRUNC | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o644)
    try:
        os.write(fd, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        os.fchown(fd, worker_uid, worker_gid)
        os.fchmod(fd, 0o644)
    finally: os.close(fd)
    from .config import config_payload
    try:
        from engineering_gate_core.governance_policy import RiskLevel
    except ImportError:
        from ..engineering_gate_core.governance_policy import RiskLevel
    payload = json.dumps(config_payload(
        approver_uids=approver_uids, builder_uids=builder_uids, oversight_uids=oversight_uids, policy_version=policy_version,
        required_for=tuple(level.value for level in RiskLevel) if required_for is None else required_for,
        approval_ttl_seconds=approval_ttl_seconds,
    ), sort_keys=True, indent=2) + "\n"
    if paths.config.exists():
        if not preserve_existing: raise FileExistsError(paths.config)
        from .paths import validate_owned_file
        validate_owned_file(paths.config,uid=user.pw_uid,gid=group.gr_gid,mode=0o600,label="daemon config")
        json.loads(paths.config.read_text())
    else:
        fd = os.open(paths.config, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try: os.fchmod(fd,0o600); os.fchown(fd,user.pw_uid,group.gr_gid); os.write(fd,payload.encode("utf-8"))
        finally: os.close(fd)
    if unit_path:
        target = Path(unit_path)
        if install_unit and target.parent != Path("/etc/systemd/system"):
            raise ValueError("systemd unit installation requires /etc/systemd/system")
        target.write_text(unit_text(paths.data_dir))
        os.chmod(target, 0o644)
    return {"uid": user.pw_uid, "gid": group.gr_gid, "data_dir": str(paths.data_dir),
            "socket_dir": str(paths.socket_dir), "unit_path": str(unit_path) if unit_path else None}
