"""Native Windows implementation of authority platform primitives.

Reuses the existing W1-W3 AppContainer/ACL/named-pipe primitives.  It contains
no governance state machine or policy logic.
"""
from __future__ import annotations
import hashlib, os, stat, time
from pathlib import Path
from .authority import PlatformIdentity, PlatformUnavailable

SYSTEM_SID = "S-1-5-18"


def _win():
    if os.name != "nt":
        raise OSError("WindowsAuthorityPlatform requires native Windows")
    import win32api, win32con, win32security, win32file, win32pipe
    return win32api, win32con, win32security, win32file, win32pipe


def _is_reparse(path):
    p = Path(path)
    try:
        st = p.lstat()
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & 0x400)


class _WindowsPipeConnection:
    def __init__(self, handle, peer, *, client=False):
        self.handle, self._peer = handle, peer
        self._timeout = None
        self._client = client

    def sendall(self, data):
        _, con, _, file, _ = _win()
        return file.WriteFile(self.handle, bytes(data))

    def recv(self, n):
        _, _, _, file, pipe = _win()
        deadline = None if self._timeout is None else time.monotonic() + self._timeout
        while True:
            try:
                _, available, _ = pipe.PeekNamedPipe(self.handle, max(1, n))
            except Exception:
                return b""
            if available:
                _, data = file.ReadFile(self.handle, min(n, available))
                return data
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("pipe read timed out")
            time.sleep(0.005)

    def settimeout(self, seconds):
        self._timeout = seconds

    def peer_identity(self):
        if self._client:
            import ctypes
            from ctypes import wintypes
            api, con, sec, _, _ = _win()
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel.GetNamedPipeServerProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
            kernel.GetNamedPipeServerProcessId.restype = wintypes.BOOL
            pid = wintypes.ULONG()
            if not kernel.GetNamedPipeServerProcessId(int(self.handle), ctypes.byref(pid)):
                raise OSError("named pipe server process unavailable")
            process = token = None
            try:
                process = api.OpenProcess(con.PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid.value))
                token = sec.OpenProcessToken(process, sec.TOKEN_QUERY)
                user = sec.GetTokenInformation(token, sec.TokenUser)[0]
                sid = sec.ConvertSidToStringSid(user)
                return int(pid.value), None, None, sid
            finally:
                for handle in (token, process):
                    if handle is not None:
                        try: handle.Close()
                        except Exception: pass
        if self._peer is None:
            try:
                from engineering_gate_windows.windows_ipc import authenticate_client
            except ImportError:
                from ..engineering_gate_windows.windows_ipc import authenticate_client
            self._peer = authenticate_client(self.handle)
        peer = self._peer
        sid = peer.appcontainer_sid if peer.is_appcontainer else peer.user_sid
        return peer.pid, None, None, sid

    def close(self):
        try: self.handle.Close()
        except Exception: pass

    def __enter__(self): return self
    def __exit__(self, *_): self.close()


class _WindowsPipeListener:
    def __init__(self, endpoint, sids):
        import queue, threading
        self.endpoint, self.sids = endpoint, sids
        self._queue = queue.Queue()
        self._timeout = None
        self._closed = False
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self):
        try:
            from engineering_gate_windows.windows_ipc import PipeServer
        except ImportError:
            from ..engineering_gate_windows.windows_ipc import PipeServer
        while not self._closed:
            try:
                handle = PipeServer(self.endpoint, self.sids).accept()
                self._queue.put((handle, None))
            except Exception:
                if self._closed:
                    return
                continue

    def settimeout(self, seconds):
        self._timeout = seconds

    def accept(self):
        import queue
        try:
            item = self._queue.get(timeout=self._timeout)
        except queue.Empty as exc:
            raise TimeoutError("pipe accept timed out") from exc
        if isinstance(item, Exception):
            raise item
        return _WindowsPipeConnection(*item), None

    def close(self):
        self._closed = True
        try:
            from engineering_gate_windows.windows_ipc import PipeClient
            PipeClient(self.endpoint, timeout_ms=250).connect().Close()
        except Exception:
            pass
        while True:
            try:
                item = self._queue.get_nowait()
            except Exception:
                break
            if isinstance(item, tuple):
                try: item[0].Close()
                except Exception: pass


class WindowsAuthorityPlatform:
    name = "windows"

    def __init__(self, expected_service_sid=None, expected_worker_sid=None, expected_verifier_sid=None):
        self._expected_service_sid = expected_service_sid
        self._expected_worker_sid = expected_worker_sid
        self._expected_verifier_sid = expected_verifier_sid

    def _process_handle(self, pid):
        import win32api, win32con
        return win32api.OpenProcess(win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, pid)

    @staticmethod
    def _creation_token(handle):
        import win32process
        times = win32process.GetProcessTimes(handle)
        creation = times.get("CreationTime") if isinstance(times, dict) else times[0]
        if creation is None:
            raise ValueError("process creation time unavailable")
        if hasattr(creation, "timestamp"):
            return int(creation.timestamp() * 1_000_000)
        return int(creation)

    def process_start_token(self, pid):
        if type(pid) is not int or pid <= 0:
            return None
        handle = None
        try:
            handle = self._process_handle(pid)
            return self._creation_token(handle)
        except Exception:
            return None
        finally:
            if handle is not None:
                try: handle.Close()
                except Exception: pass

    def process_is_alive(self, pid, token):
        if type(pid) is not int or pid <= 0 or type(token) is not int or token < 0:
            return False
        handle = None
        try:
            import win32process
            handle = self._process_handle(pid)
            if self._creation_token(handle) != token:
                return False
            return win32process.GetExitCodeProcess(handle) == 259  # STILL_ACTIVE
        except Exception:
            return False
        finally:
            if handle is not None:
                try: handle.Close()
                except Exception: pass

    def identity_from_actor(self, actor_id):
        try:
            sid = self._validated_sid(actor_id)
        except Exception as exc:
            raise ValueError("Windows actor identity must be a valid SID") from exc
        return PlatformIdentity(uid=None, gid=None, sid=sid)

    def create_snapshot(self, source_workspace, destination_root):
        try:
            from engineering_gate_windows_verification.snapshot import create_snapshot
        except ImportError:
            from ..engineering_gate_windows_verification.snapshot import create_snapshot
        return create_snapshot(source_workspace, destination_root)

    def verify_snapshot(self, snapshot):
        try:
            from engineering_gate_windows_verification.snapshot import verify_snapshot
        except ImportError:
            from ..engineering_gate_windows_verification.snapshot import verify_snapshot
        return verify_snapshot(snapshot)

    def material_workspace_digest(self, path):
        try:
            from engineering_gate_windows_verification.snapshot import tree_digest
        except ImportError:
            from ..engineering_gate_windows_verification.snapshot import tree_digest
        return tree_digest(path)

    def _configured_verifier_sid(self):
        sid = self._expected_verifier_sid or os.environ.get("EG_VERIFIER_SID")
        if not sid:
            raise PermissionError("verification identity is not provisioned")
        try:
            return self._validated_sid(sid)
        except PlatformUnavailable as exc:
            raise PermissionError("verification identity is not valid") from exc

    def _grant_acl(self, path, grants, *, recursive=False):
        import subprocess
        p = Path(path)
        args = ["icacls", str(p)]
        if recursive:
            args += ["/T", "/C", "/Q"]
        else:
            args += ["/inheritance:r"]
        is_dir = p.is_dir()
        for sid, right in grants:
            flags = "(OI)(CI)" if is_dir else ""
            args += ["/grant:r", f"*{sid}:{flags}{right}"]
        result = subprocess.run(args, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise PermissionError("failed to grant verification ACL: " + (result.stderr or result.stdout)[-300:])

    def create_verification_snapshot(self, paths, source_workspace):
        try:
            from engineering_gate_windows_verification.snapshot import create_snapshot
        except ImportError:
            from ..engineering_gate_windows_verification.snapshot import create_snapshot
        snapshots = Path(paths.snapshots)
        if _is_reparse(snapshots):
            raise PermissionError("unsafe snapshot directory")
        snapshots.mkdir(parents=True, exist_ok=True)
        if _is_reparse(snapshots) or not snapshots.is_dir():
            raise PermissionError("unsafe snapshot directory")
        controller_sid = self.current_identity().sid
        verifier_sid = self._configured_verifier_sid()
        grants = [(controller_sid, "F"), (SYSTEM_SID, "F"), (verifier_sid, "RX")]
        self._grant_acl(snapshots, grants)
        snapshot = create_snapshot(source_workspace, snapshots)
        self._grant_acl(snapshot["path"], grants, recursive=True)
        return snapshot

    def unittest_selectors(self, argv):
        try:
            from engineering_gate_windows_verification.adapters import selectors
        except ImportError:
            from ..engineering_gate_windows_verification.adapters import selectors
        return selectors(list(argv))

    def _configured_execution_worker_sid(self):
        sid = self._expected_worker_sid or os.environ.get("EG_EXECUTION_WORKER_SID")
        if not sid:
            raise PermissionError("execution worker identity is not provisioned")
        try:
            return self._validated_sid(sid)
        except PlatformUnavailable as exc:
            raise PermissionError("execution worker identity is not valid") from exc

    def dispatch_execution(self, paths, *, permit_id, permit, signature, target, content,
                           cancellation_marker, authority_private_key, timeout=10.0):
        import secrets
        try:
            from engineering_gate_windows.windows_ipc import PipeServer, authenticate_client, recv_json, send_json
        except ImportError:
            from ..engineering_gate_windows.windows_ipc import PipeServer, authenticate_client, recv_json, send_json
        try:
            from engineering_gate_windows.ipc_protocol import (
                VERSION, exact, challenge_payload, dispatch_payload, sign as protocol_sign, validate_result,
            )
        except ImportError:
            from ..engineering_gate_windows.ipc_protocol import (
                VERSION, exact, challenge_payload, dispatch_payload, sign as protocol_sign, validate_result,
            )
        authority_sid = self.current_identity().sid
        if not authority_sid:
            raise PermissionError("authority identity is unavailable")
        worker_sid = self._configured_execution_worker_sid()
        pipe = self.endpoint(paths.worker_socket)
        server = PipeServer(pipe, sorted({authority_sid, SYSTEM_SID, worker_sid}),
                            timeout_ms=max(100, int(timeout * 1000)))
        handle = server.accept()
        try:
            hello = recv_json(handle, timeout=timeout)
            if (not exact(hello, {"type", "version", "client_nonce"}) or hello.get("type") != "worker.hello"
                    or hello.get("version") != VERSION or type(hello.get("client_nonce")) is not str
                    or len(hello["client_nonce"]) != 64):
                raise PermissionError("invalid worker hello")
            peer = authenticate_client(handle)
            peer_sid = peer.appcontainer_sid if peer.is_appcontainer else peer.user_sid
            if not peer.is_appcontainer or peer_sid != worker_sid:
                raise PermissionError("unauthorized worker identity")
            authority_nonce = secrets.token_hex(32)
            challenge = challenge_payload(pipe, hello["client_nonce"], authority_nonce, authority_sid, worker_sid)
            send_json(handle, {"challenge": challenge, "signature": protocol_sign(authority_private_key, challenge)})
            ready = recv_json(handle, timeout=timeout)
            if (not exact(ready, {"type", "version", "client_nonce", "authority_nonce"})
                    or ready.get("type") != "worker.ready" or ready.get("version") != VERSION
                    or ready.get("client_nonce") != hello["client_nonce"]
                    or ready.get("authority_nonce") != authority_nonce):
                raise PermissionError("invalid worker ready")
            envelope = dispatch_payload(hello["client_nonce"], authority_nonce, permit, signature, target, content)
            send_json(handle, {"envelope": envelope, "dispatch_signature": protocol_sign(authority_private_key, envelope)})
            reply = recv_json(handle, timeout=timeout)
            validate_result(reply, hello["client_nonce"], authority_nonce, permit_id, content)
            return {"ok": bool(reply["ok"]), "digest": reply["digest"], "uncertain": bool(reply["uncertain"])}
        finally:
            try: handle.Close()
            except Exception: pass

    def dispatch_verification(self, paths, manifest, snapshot_path, output_path, *, timeout=120,
                              cancellation_marker=None, cancellation_public_key=None):
        try:
            from engineering_gate_windows_verification.launcher import run_worker_job
        except ImportError:
            from ..engineering_gate_windows_verification.launcher import run_worker_job
        try:
            from engineering_gate_windows_verification.evidence import validate_evidence
        except ImportError:
            from ..engineering_gate_windows_verification.evidence import validate_evidence
        controller_sid = self.current_identity().sid
        verifier_sid = self._configured_verifier_sid()
        runtime = os.environ.get("EG_VERIFIER_RUNTIME")
        code = os.environ.get("EG_VERIFIER_CODE")
        if not runtime or not code:
            raise PermissionError("verification runtime/code is not provisioned")
        runtime_python = Path(runtime)
        if runtime_python.is_dir():
            runtime_python = runtime_python / "python.exe"
        code_root = Path(code)
        if not runtime_python.is_file() or not code_root.is_dir():
            raise PermissionError("verification runtime/code is unavailable")
        manifest_dict = (manifest if isinstance(manifest, dict)
                         else manifest.payload() | {"digest": manifest.digest})
        snapshot = Path(snapshot_path)
        if _is_reparse(snapshot):
            raise PermissionError("unsafe verification snapshot path")
        self._grant_acl(snapshot, [(controller_sid, "F"), (SYSTEM_SID, "F"), (verifier_sid, "RX")],
                        recursive=True)
        marker = key = None
        if cancellation_marker is not None and Path(cancellation_marker).is_file():
            if not cancellation_public_key or not Path(cancellation_public_key).is_file():
                raise PermissionError("cancellation public key is missing")
            marker = Path(cancellation_marker).read_bytes()
            key = Path(cancellation_public_key).read_bytes()
        tests = manifest_dict.get("required_tests", [])
        cpu_timeout = max([t.get("timeout_seconds", 1) for t in tests] or [1])
        limits = {"memory_bytes": 256 * 1024 * 1024, "active_process_limit": 4,
                  "cpu_timeout_seconds": max(1, min(int(cpu_timeout), 3600))}
        result = run_worker_job(
            {"manifest": manifest_dict, "snapshot_path": str(snapshot), "limits": limits},
            runtime_python=runtime_python, code_root=code_root, verifier_sid=verifier_sid,
            controller_sid=controller_sid, timeout=timeout, cancellation_marker=marker,
            cancellation_public_key=key)
        evidence = validate_evidence(manifest_dict, str(snapshot), result)
        return {"accepted": bool(evidence.get("accepted")),
                "criteria": evidence.get("criteria", {}),
                "observations": list(result.get("results", [])),
                "reason": evidence.get("reason", "verification failed")}

    def workspace_lock(self, paths):
        import contextlib
        @contextlib.contextmanager
        def held():
            identity = self.current_identity()
            handle = self.acquire_lock(paths.workspace_lock, identity=identity)
            try:
                yield handle
            finally:
                self.release_lock(handle)
        return held()

    def _validated_sid(self, sid):
        if type(sid) is not str or not sid.startswith("S-1-"):
            raise PlatformUnavailable("configured Windows service SID is invalid")
        sec = _win()[2]
        try:
            sec.ConvertStringSidToSid(sid)
        except Exception as exc:
            raise PlatformUnavailable("configured Windows service SID is invalid") from exc
        return sid

    def current_identity(self):
        try:
            from engineering_gate_windows.windows_ipc import current_identity
        except ImportError:
            from ..engineering_gate_windows.windows_ipc import current_identity
        peer = current_identity()
        sid = peer.appcontainer_sid if peer.is_appcontainer else peer.user_sid
        return PlatformIdentity(uid=None, gid=None, sid=sid, name=None)

    def is_reparse(self, path):
        return _is_reparse(Path(path))

    def read_private_file(self, path, *, identity, mode, max_bytes):
        p = Path(path)
        self.validate_private_file(p, identity=identity, mode=mode)
        if p.stat().st_size > max_bytes:
            raise ValueError("private file exceeds maximum size")
        with open(p, "rb") as stream:
            data = stream.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError("private file exceeds maximum size")
        return data

    def configured_service_identity(self, service):
        sid = self._expected_service_sid or os.environ.get("EG_AUTHORITY_SERVICE_SID")
        if not sid:
            raise PlatformUnavailable("configured Windows service SID is not provisioned")
        return PlatformIdentity(uid=None, gid=None, sid=self._validated_sid(sid),
                                name=service, is_service=True)

    def require_service_identity(self, service):
        expected = self.configured_service_identity(service)
        current = self.current_identity()
        if current.sid != expected.sid:
            raise PermissionError(
                f"daemon must run with configured Windows service SID {expected.sid}, "
                f"current identity is {current.sid}"
            )
        return current

    def ensure_private_dir(self, path, *, identity, mode):
        p = Path(path)
        if _is_reparse(p):
            raise PermissionError(f"unsafe directory: {p}")
        if not p.exists():
            p.mkdir()
        self._set_private_acl(p, identity)
        self.validate_private_dir(p, identity=identity, mode=mode)

    def _owner_and_aces(self, path):
        _, _, sec, _, _ = _win()
        sd = sec.GetFileSecurity(str(path), sec.OWNER_SECURITY_INFORMATION | sec.DACL_SECURITY_INFORMATION)
        owner = sec.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner())
        dacl = sd.GetSecurityDescriptorDacl()
        aces = []
        if dacl is not None:
            for i in range(dacl.GetAceCount()):
                ace = dacl.GetAce(i)
                if ace is None:
                    continue
                (ace_type, flags), mask, sid = ace
                aces.append((ace_type, mask, sec.ConvertSidToStringSid(sid), flags))
        return owner, aces

    def validate_private_dir(self, path, *, identity, mode):
        p = Path(path)
        if _is_reparse(p) or not p.is_dir():
            raise PermissionError(f"unsafe directory: {p}")
        owner, aces = self._owner_and_aces(p)
        if owner != identity.sid:
            raise PermissionError(f"wrong owner: {p}")
        allowed = {identity.sid, SYSTEM_SID}
        if any(ace_type == 0 and sid not in allowed for ace_type, _, sid, _ in aces):
            raise PermissionError(f"broad allow ACE on private directory: {p}")
        if any(ace_type == 0 and mask & 0x00000004 for ace_type, mask, sid, _ in aces if sid not in allowed):
            raise PermissionError(f"unsafe directory permissions: {p}")

    def validate_private_file(self, path, *, identity, mode):
        p = Path(path)
        if _is_reparse(p) or not p.is_file():
            raise PermissionError(f"unsafe file: {p}")
        owner, aces = self._owner_and_aces(p)
        if owner != identity.sid:
            raise PermissionError(f"wrong owner: {p}")
        allowed = {identity.sid, SYSTEM_SID}
        for ace_type, mask, sid, _ in aces:
            if ace_type == 0 and sid not in allowed and (mask & 0x00000006):
                raise PermissionError(f"broad allow ACE on private file: {p}")

    def _set_private_acl(self, path, identity):
        import subprocess
        p = Path(path)
        allowed = {identity.sid, SYSTEM_SID}
        _, aces = self._owner_and_aces(p)
        cmd = ["icacls", str(p), "/inheritance:r"]
        seen = set()
        for _ace_type, _mask, sid, _flags in aces:
            if sid not in allowed and sid not in seen:
                cmd += ["/remove", f"*{sid}"]
                seen.add(sid)
        flags = "(OI)(CI)" if p.is_dir() else ""
        cmd += ["/grant:r", f"*{identity.sid}:{flags}F", f"*{SYSTEM_SID}:{flags}F"]
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            raise PermissionError("failed to set private ACL: " + (result.stderr or result.stdout)[-300:])
        # New objects created by an elevated administrator can inherit the
        # Administrators group as owner. Set the requested SID explicitly
        # before validating the resulting owner and DACL.
        owner_result = subprocess.run(
            ["icacls", str(p), "/setowner", f"*{identity.sid}"],
            capture_output=True,
            text=True,
        )
        if owner_result.returncode != 0:
            raise PermissionError("failed to set private ACL owner: " + (owner_result.stderr or owner_result.stdout)[-300:])

    def create_private_file(self, path, data, *, identity, mode):
        p = Path(path)
        with open(p, "xb") as f:
            f.write(data)
        self._set_private_acl(p, identity)

    def ensure_private_file(self, path, *, identity, mode):
        p = Path(path)
        if _is_reparse(p):
            raise PermissionError(f"unsafe file: {p}")
        if p.exists():
            self.validate_private_file(p, identity=identity, mode=mode)
            return
        try:
            self.create_private_file(p, b"", identity=identity, mode=mode)
        except FileExistsError:
            self.validate_private_file(p, identity=identity, mode=mode)

    def replace_private_file(self, path, data, *, identity, mode):
        import secrets
        p = Path(path); tmp = p.with_name("." + p.name + "." + secrets.token_hex(16) + ".new")
        with open(tmp, "xb") as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        self._set_private_acl(tmp, identity)
        os.replace(tmp, p)

    def acquire_lock(self, path, *, identity):
        import msvcrt
        p = Path(path)
        if p.exists() or p.is_symlink():
            self.validate_private_file(p, identity=identity, mode=0o600)
        else:
            try:
                self.create_private_file(p, b"0", identity=identity, mode=0o600)
            except FileExistsError:
                self.validate_private_file(p, identity=identity, mode=0o600)
        fd = os.open(p, os.O_RDWR | getattr(os, "O_NOINHERIT", 0))
        try:
            if os.path.getsize(p) == 0:
                os.write(fd, b"0")
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return fd
        except Exception:
            os.close(fd); raise

    def release_lock(self, handle):
        import msvcrt
        try:
            os.lseek(handle, 0, os.SEEK_SET)
            msvcrt.locking(handle, msvcrt.LK_UNLCK, 1)
        finally:
            os.close(handle)

    def endpoint(self, path):
        raw = str(path)
        if raw.startswith('\\\\.\\pipe\\'):
            return raw
        normalized = os.path.normcase(os.path.abspath(raw)).replace('/', '\\\\')
        digest = hashlib.sha256(normalized.encode('utf-8')).hexdigest()[:24]
        return '\\\\.\\pipe\\engineering-gate-' + digest

    def open_listener(self, path, *, allowed_identities):
        sids = [identity.sid for identity in allowed_identities if identity.sid]
        if not sids or len(sids) != len(allowed_identities):
            raise ValueError("explicit SID allow list required")
        return _WindowsPipeListener(self.endpoint(path), sids)

    def listen(self, endpoint, *, allowed_identities):
        try:
            from engineering_gate_windows.windows_ipc import PipeServer
        except ImportError:
            from ..engineering_gate_windows.windows_ipc import PipeServer
        sids = [identity.sid for identity in allowed_identities]
        if not sids:
            raise ValueError("explicit allowed identities required")
        return _WindowsPipeListener(self.endpoint(endpoint), sids)

    def connect(self, endpoint, *, timeout=5.0):
        import time
        try:
            from engineering_gate_windows.windows_ipc import PipeClient
        except ImportError:
            from ..engineering_gate_windows.windows_ipc import PipeClient
        deadline = time.monotonic() + timeout
        last = None
        while True:
            try:
                handle = PipeClient(self.endpoint(endpoint), timeout_ms=max(100, int(timeout * 1000))).connect()
                return _WindowsPipeConnection(handle, None, client=True)
            except Exception as exc:
                last = exc
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.02)
