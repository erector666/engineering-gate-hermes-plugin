import os
import pwd
import socket
import subprocess
import sys
import tempfile
import time
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))
PYTHON = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
from engineering_gate_platform.posix import PosixAuthorityPlatform
try:
    WORKER = pwd.getpwnam("engineering-gate-worker")
except KeyError:
    WORKER = None


def _drop(uid, gid):
    def run():
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
    return run


@pytest.mark.skipif(os.geteuid() != 0 or WORKER is None, reason="requires root and engineering-gate-worker identity")
def test_dispatch_execution_waits_for_durable_worker_response_beyond_old_two_second_deadline():
    """Regression: slow fsync/replay-ledger commit must not abandon a committed write at 2s."""
    root = Path(tempfile.mkdtemp(prefix="eg-dispatch-regression-", dir="/tmp"))
    os.chmod(root, 0o755)
    sockdir = root / "worker"
    sockdir.mkdir(mode=0o700)
    os.chown(sockdir, WORKER.pw_uid, WORKER.pw_gid)
    sock = sockdir / "worker.sock"
    server = r'''
import json, os, socket, struct, sys, time
path, delay = sys.argv[1], float(sys.argv[2])
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(path); os.chmod(path, 0o660); s.listen(1)
conn, _ = s.accept()
def recvn(n):
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise SystemExit(2)
        data += chunk
    return data
length = struct.unpack("!I", recvn(4))[0]
recvn(length)
time.sleep(delay)
payload = json.dumps({"ok": True, "digest": "a" * 64, "uncertain": False}, separators=(",", ":")).encode()
conn.sendall(struct.pack("!I", len(payload)) + payload)
conn.close(); s.close()
'''
    proc = subprocess.Popen([PYTHON, "-c", server, str(sock), "2.6"],
                            preexec_fn=_drop(WORKER.pw_uid, WORKER.pw_gid),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not sock.exists() and proc.poll() is None:
            time.sleep(0.025)
        assert sock.exists(), proc.stderr.read().decode(errors="replace")
        result = PosixAuthorityPlatform().dispatch_execution(
            SimpleNamespace(worker_socket=sock), permit_id="regression-permit",
            permit="00", signature="00", target="src/out.txt", content="value",
            cancellation_marker=sockdir / "cancel", authority_private_key=b"\0" * 32)
        assert result == {"ok": True, "digest": "a" * 64, "uncertain": False}
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        shutil.rmtree(root, ignore_errors=True)
