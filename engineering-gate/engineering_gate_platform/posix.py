"""Linux/POSIX implementation of the authority platform interface.

This is an adapter over the existing proven daemon primitives; governance
semantics are not duplicated here.
"""
from __future__ import annotations
import fcntl, os, stat
import secrets
from pathlib import Path
from .authority import PlatformIdentity
from .authority import PlatformUnavailable


class PosixAuthorityPlatform:
    name = "posix"

    def process_start_token(self, pid):
        try:
            raw = Path(f"/proc/{int(pid)}/stat").read_text(encoding="utf-8", errors="strict")
            rest = raw.rsplit(")", 1)[1].split()
            return int(rest[19])
        except (OSError, ValueError, IndexError):
            return None

    def process_is_alive(self, pid, token):
        if type(pid) is not int or pid <= 0 or type(token) is not int or token < 0:
            return False
        current = self.process_start_token(pid)
        if current is None or current != token:
            return False
        try:
            os.kill(pid, 0)
        except (ProcessLookupError, PermissionError):
            return False
        return True

    def identity_from_actor(self, actor_id):
        if type(actor_id) is not int or actor_id < 0:
            raise ValueError("POSIX actor identity must be a non-negative UID")
        return PlatformIdentity(actor_id, 0)

    def create_snapshot(self, source_workspace, destination_root):
        try:
            from engineering_gate_verification.snapshot import create_snapshot
        except ImportError:
            from ..engineering_gate_verification.snapshot import create_snapshot
        return create_snapshot(source_workspace, destination_root)

    def verify_snapshot(self, snapshot):
        try:
            from engineering_gate_verification.snapshot import verify_snapshot
        except ImportError:
            from ..engineering_gate_verification.snapshot import verify_snapshot
        return verify_snapshot(snapshot)

    def material_workspace_digest(self, path):
        try:
            from engineering_gate_verification.snapshot import material_workspace_digest
        except ImportError:
            from ..engineering_gate_verification.snapshot import material_workspace_digest
        return material_workspace_digest(path)

    def create_verification_snapshot(self, paths, source_workspace):
        import grp, os, pwd, stat
        try:
            from engineering_gate_verification.snapshot import create_snapshot
        except ImportError:
            from ..engineering_gate_verification.snapshot import create_snapshot
        snapshots = Path(paths.snapshots)
        # Preserve the daemon's POSIX snapshot-root validation before creation.
        absolute = Path(os.path.abspath(snapshots))
        current = Path(absolute.anchor)
        for part in absolute.parts[1:]:
            current = current / part
            try:
                info = current.lstat()
            except FileNotFoundError:
                raise ValueError(f"path component is missing: {current}")
            if stat.S_ISLNK(info.st_mode):
                raise ValueError(f"symlink path component is not allowed: {current}")
        owner = os.geteuid()
        verifier_group = grp.getgrnam("engineering-gate").gr_gid
        info = snapshots.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise PermissionError("snapshot directory must be a real directory, not a symlink or file")
        if info.st_uid != owner or info.st_gid != verifier_group:
            raise PermissionError("snapshot directory must be owned by the daemon verifier group")
        if stat.S_IMODE(info.st_mode) != 0o750:
            raise PermissionError("snapshot directory must have mode 0750")
        snapshot = create_snapshot(source_workspace, snapshots)
        try:
            verifier = pwd.getpwnam("engineering-gate-verifier")
            for item in [Path(snapshot["path"]), *Path(snapshot["path"]).rglob("*")]:
                os.chown(item, -1, verifier.pw_gid, follow_symlinks=False)
                os.chmod(item, 0o550 if item.is_dir() else (0o550 if item.stat().st_mode & 0o111 else 0o440))
            os.chown(snapshots, owner, verifier.pw_gid)
            os.chmod(snapshots, 0o750)
        except KeyError:
            pass
        return snapshot

    def unittest_selectors(self, argv):
        try:
            from engineering_gate_verification.adapters import selectors
        except ImportError:
            from ..engineering_gate_verification.adapters import selectors
        return selectors(list(argv))

    def dispatch_execution(self, paths, *, permit_id, permit, signature, target, content,
                           cancellation_marker, authority_private_key, timeout=10.0):
        import json, pwd, socket, struct, time
        request = {"permit": permit, "signature": signature, "target": target,
                   "content": content, "cancellation_marker": str(cancellation_marker)}
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(timeout)
        try:
            connection.connect(str(paths.worker_socket))
            if not hasattr(socket, "SO_PEERCRED"):
                raise PermissionError("worker peer authentication unavailable")
            _, worker_uid, _ = struct.unpack("3i", connection.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            try:
                expected_worker_uid = pwd.getpwnam("engineering-gate-worker").pw_uid
            except KeyError:
                raise PermissionError("execution worker identity is not provisioned")
            if worker_uid != expected_worker_uid:
                raise PermissionError("execution worker peer UID mismatch")
            deadline = time.monotonic() + timeout
            body = json.dumps(request, separators=(",", ":")).encode()
            connection.sendall(struct.pack("!I", len(body)) + body)
            def recv_worker(size):
                chunks = []
                while size:
                    left = deadline - time.monotonic()
                    if left <= 0: raise TimeoutError("worker deadline exceeded")
                    connection.settimeout(left)
                    chunk = connection.recv(size)
                    if not chunk: raise OSError("worker response truncated")
                    chunks.append(chunk); size -= len(chunk)
                return b"".join(chunks)
            header = recv_worker(4)
            size = struct.unpack("!I", header)[0]
            if size < 2 or size > 4096:
                raise ValueError("worker response size invalid")
            raw = recv_worker(size)
            def strict_pairs(pairs):
                result = {}
                for key, value in pairs:
                    if key in result: raise ValueError("duplicate worker response field")
                    result[key] = value
                return result
            result = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=strict_pairs)
            if type(result) is not dict or set(result) != {"ok", "digest", "uncertain"} or type(result["uncertain"]) is not bool:
                raise ValueError("worker response malformed")
            return result
        finally:
            connection.close()

    def dispatch_verification(self, paths, manifest, snapshot_path, output_path, *, timeout=120,
                              cancellation_marker=None, cancellation_public_key=None):
        import pwd
        try:
            from engineering_gate_verification.supervisor import dispatch, validate_observations
        except ImportError:
            from ..engineering_gate_verification.supervisor import dispatch, validate_observations
        uid = pwd.getpwnam("engineering-gate-verifier").pw_uid
        observed = dispatch(paths.verifier_socket, manifest, snapshot_path, output_path,
                            timeout=timeout, expected_worker_uid=uid,
                            cancellation_marker=cancellation_marker,
                            cancellation_public_key=cancellation_public_key)
        report = validate_observations(manifest, snapshot_path, observed)
        return {"accepted": report.accepted, "criteria": report.criteria,
                "observations": list(report.observations), "reason": report.reason}

    def workspace_lock(self, paths):
        import contextlib
        @contextlib.contextmanager
        def held():
            import fcntl, os
            fd = os.open(paths.workspace_lock, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield fd
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
        return held()

    def current_identity(self):
        return PlatformIdentity(os.geteuid(), os.getegid(), name=None)

    def configured_service_identity(self, service):
        import grp, pwd
        try:
            user = pwd.getpwnam(service)
            group = grp.getgrnam(service)
        except KeyError as exc:
            raise PermissionError(f"configured service identity {service!r} is not provisioned") from exc
        return PlatformIdentity(user.pw_uid, group.gr_gid, name=service, is_service=True)

    def require_service_identity(self, service):
        expected = self.configured_service_identity(service)
        current = self.current_identity()
        if current.uid != expected.uid or current.gid != expected.gid:
            raise PermissionError(
                f"daemon must run with configured service UID/GID {expected.uid}:{expected.gid}, "
                f"current identity is {current.uid}:{current.gid}"
            )
        return current

    def ensure_private_dir(self, path, *, identity, mode):
        p = Path(path)
        if p.exists() or p.is_symlink():
            self.validate_private_dir(p, identity=identity, mode=mode)
            return
        p.mkdir(mode=mode)
        os.chown(p, identity.uid, identity.gid)
        os.chmod(p, mode)
        self.validate_private_dir(p, identity=identity, mode=mode)

    def validate_private_dir(self, path, *, identity, mode):
        p = Path(path); s = p.lstat()
        if stat.S_ISLNK(s.st_mode) or not stat.S_ISDIR(s.st_mode):
            raise PermissionError(f"unsafe directory: {p}")
        if (s.st_uid, s.st_gid) != (identity.uid, identity.gid):
            raise PermissionError(f"wrong owner: {p}")
        if stat.S_IMODE(s.st_mode) != mode:
            raise PermissionError(f"unsafe directory mode: {p}")

    def validate_private_file(self, path, *, identity, mode):
        p = Path(path); s = p.lstat()
        if stat.S_ISLNK(s.st_mode) or not stat.S_ISREG(s.st_mode):
            raise PermissionError(f"unsafe file: {p}")
        if (s.st_uid, s.st_gid) != (identity.uid, identity.gid):
            raise PermissionError(f"wrong owner: {p}")
        if stat.S_IMODE(s.st_mode) != mode:
            raise PermissionError(f"unsafe file mode: {p}")

    def is_reparse(self, path):
        try:
            return stat.S_ISLNK(Path(path).lstat().st_mode)
        except FileNotFoundError:
            return False

    def read_private_file(self, path, *, identity, mode, max_bytes):
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != identity.uid or
                    info.st_gid != identity.gid or stat.S_IMODE(info.st_mode) != mode):
                raise PermissionError("key file must be regular, correctly owned, and have the required mode")
            data = os.read(fd, max_bytes + 1)
            if len(data) > max_bytes:
                raise ValueError("private file exceeds maximum size")
            return data
        finally:
            os.close(fd)

    def create_private_file(self, path, data, *, identity, mode):
        p = Path(path)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
        try:
            os.write(fd, data); os.fchown(fd, identity.uid, identity.gid); os.fchmod(fd, mode)
        finally:
            os.close(fd)

    def ensure_private_file(self, path, *, identity, mode):
        p = Path(path)
        if p.exists() or p.is_symlink():
            self.validate_private_file(p, identity=identity, mode=mode)
            return
        try:
            self.create_private_file(p, b"", identity=identity, mode=mode)
        except FileExistsError:
            self.validate_private_file(p, identity=identity, mode=mode)

    def replace_private_file(self, path, data, *, identity, mode):
        p = Path(path); tmp = p.with_name("." + p.name + "." + secrets.token_hex(16) + ".new")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
        try:
            os.write(fd, data); os.fchown(fd, identity.uid, identity.gid); os.fchmod(fd, mode); os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, p)

    def acquire_lock(self, path, *, identity):
        p = Path(path)
        fd = os.open(p, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.fchown(fd, identity.uid, identity.gid); os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except Exception:
            os.close(fd); raise

    def release_lock(self, handle):
        try: fcntl.flock(handle, fcntl.LOCK_UN)
        finally: os.close(handle)

    def endpoint(self, path):
        return str(path)

    def open_listener(self, path, *, allowed_identities):
        import socket
        p = Path(path)
        identity = self.current_identity()
        try:
            self.validate_private_dir(p.parent, identity=identity, mode=0o710)
        except PermissionError as exc:
            raise PermissionError(f"daemon socket directory is invalid: {exc}") from exc
        if p.exists() or p.is_symlink():
            info = p.lstat()
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != identity.uid or info.st_gid != identity.gid:
                raise PermissionError("stale socket path is not a service-owned socket")
            p.unlink()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            server.bind(str(p))
            os.chmod(p, 0o660)
            server.listen(16)
        except BaseException:
            server.close()
            raise
        return _PosixListener(server, p)

    def listen(self, endpoint, *, allowed_identities):
        # Existing daemon Unix-socket server remains the Linux transport.
        import socket
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(str(endpoint)); s.listen(16); os.chmod(endpoint, 0o660)
        return s

    def connect(self, endpoint, *, timeout=5.0):
        import socket
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(timeout)
        s.connect(str(endpoint)); return s


class _PosixListener:
    def __init__(self, server, path):
        self._server, self._path = server, Path(path)

    def accept(self):
        return self._server.accept()

    def settimeout(self, seconds):
        self._server.settimeout(seconds)

    def close(self):
        try:
            self._server.close()
        finally:
            p = self._path
            if p.exists() or p.is_symlink():
                info = p.lstat()
                if stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid():
                    p.unlink()
