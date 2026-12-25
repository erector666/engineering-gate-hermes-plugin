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
