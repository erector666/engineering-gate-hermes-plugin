import os
from pathlib import Path
import subprocess
import sys
import time

import pytest

pytestmark = pytest.mark.skipif(os.name != "nt", reason="native Windows only")


def test_shared_daemon_runs_and_serves_authenticated_health(tmp_path):
    from engineering_gate_daemon.config import write_config
    from engineering_gate_daemon.ipc import request
    from engineering_gate_daemon.paths import DaemonPaths
    from engineering_gate_daemon.service import Daemon
    from engineering_gate_platform.windows import WindowsAuthorityPlatform

    platform = WindowsAuthorityPlatform()
    identity = platform.current_identity()
    data = tmp_path / "daemon"
    platform.ensure_private_dir(data, identity=identity, mode=0o700)
    paths = DaemonPaths(data_dir=data)
    write_config(paths, approver_uids=[identity.sid], builder_uids=[],
                 policy_version="windows-e2e", required_for=[])

    code_root = Path(__file__).resolve().parents[2] / "engineering-gate"
    env = dict(os.environ, PYTHONPATH=str(code_root), EG_AUTHORITY_SERVICE_SID=identity.sid)
    proc = subprocess.Popen(
        [sys.executable, "-m", "engineering_gate_daemon.cli", "run", "--data-dir", str(data)],
        cwd=str(tmp_path), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline and not paths.runtime_json.exists():
            if proc.poll() is not None:
                pytest.fail("daemon exited before creating runtime metadata: " + proc.stdout.read())
            time.sleep(0.05)
        assert paths.runtime_json.exists()
        response = request(paths.socket, operation="health", payload={}, request_id="windows-e2e",
                           platform=platform)
        assert response["ok"] is True
        assert response["data"]["schema_version"] == 5
        status = Daemon(paths).status()
        assert status["running"] is True
        assert status["schema_version"] == 5
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def test_shared_daemon_graceful_stop_removes_runtime(tmp_path, monkeypatch):
    import threading
    from engineering_gate_daemon.config import write_config
    from engineering_gate_daemon.paths import DaemonPaths
    from engineering_gate_daemon.service import Daemon
    from engineering_gate_platform.windows import WindowsAuthorityPlatform

    platform = WindowsAuthorityPlatform()
    identity = platform.current_identity()
    monkeypatch.setenv("EG_AUTHORITY_SERVICE_SID", identity.sid)
    data = tmp_path / "daemon"
    platform.ensure_private_dir(data, identity=identity, mode=0o700)
    paths = DaemonPaths(data_dir=data)
    write_config(paths, approver_uids=[identity.sid], builder_uids=[],
                 policy_version="windows-stop", required_for=[])
    stop = threading.Event()
    ready = threading.Event()
    failure = []
    def run():
        try:
            Daemon(paths).run(stop_event=stop, ready_callback=ready.set)
        except BaseException as exc:
            failure.append(exc)
    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    try:
        assert ready.wait(10.0)
        assert paths.runtime_json.exists()
        stop.set()
        worker.join(timeout=10.0)
        assert not worker.is_alive()
        assert not failure
        assert not paths.runtime_json.exists()
    finally:
        stop.set()
        worker.join(timeout=2.0)


def test_windows_execution_dispatch_handshake_and_result(tmp_path, monkeypatch):
    import hashlib
    import secrets
    import threading
    import time
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption
    from engineering_gate_daemon.paths import DaemonPaths
    from engineering_gate_platform.windows import WindowsAuthorityPlatform
    from engineering_gate_windows import windows_ipc, ipc_protocol
    from engineering_gate_windows.windows_ipc import PipeClient, send_json, recv_json

    platform = WindowsAuthorityPlatform()
    identity = platform.current_identity()
    platform = WindowsAuthorityPlatform(expected_worker_sid=identity.sid)
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    paths = DaemonPaths(data_dir=tmp_path / "d", socket_dir=tmp_path / "run")
    pipe = platform.endpoint(paths.worker_socket)
    content = "hello from shared daemon\n"
    permit_id = "a" * 32
    target = "out.txt"
    observed = {}
    def fake_authenticate(handle):
        return windows_ipc.PeerIdentity(identity.sid, identity.sid, True, 1234)
    monkeypatch.setattr(windows_ipc, "authenticate_client", fake_authenticate)

    def fake_worker():
        handle = None
        for _ in range(100):
            try:
                handle = PipeClient(pipe, timeout_ms=500).connect()
                break
            except Exception:
                time.sleep(0.05)
        if handle is None:
            observed["error"] = "connect failed"
            return
        try:
            nonce = secrets.token_hex(32)
            send_json(handle, {"type": "worker.hello", "version": 1, "client_nonce": nonce})
            response = recv_json(handle, timeout=5)
            challenge = response["challenge"]
            ipc_protocol.verify(public, challenge, response["signature"])
            expected = ipc_protocol.challenge_payload(
                pipe, nonce, challenge["authority_nonce"], identity.sid, identity.sid)
            assert challenge == expected
            send_json(handle, {"type": "worker.ready", "version": 1,
                               "client_nonce": nonce, "authority_nonce": challenge["authority_nonce"]})
            packet = recv_json(handle, timeout=5)
            ipc_protocol.verify(public, packet["envelope"], packet["dispatch_signature"])
            envelope = packet["envelope"]
            assert envelope["target"] == target and envelope["content"] == content
            observed["result"] = {
                "type": "worker.result", "version": 1, "client_nonce": nonce,
                "authority_nonce": challenge["authority_nonce"], "permit_id": permit_id,
                "digest": hashlib.sha256(content.encode("utf-8")).hexdigest(),
                "ok": True, "uncertain": False,
            }
            send_json(handle, observed["result"])
        finally:
            handle.Close()

    worker = threading.Thread(target=fake_worker, daemon=True)
    worker.start()
    result = platform.dispatch_execution(
        paths, permit_id=permit_id, permit="00" * 8, signature="00" * 8,
        target=target, content=content, cancellation_marker=str(tmp_path / "cancel"),
        authority_private_key=private, timeout=5.0)
    worker.join(timeout=5)
    assert result == {"ok": True, "digest": hashlib.sha256(content.encode("utf-8")).hexdigest(),
                      "uncertain": False}
    assert observed.get("error") is None
