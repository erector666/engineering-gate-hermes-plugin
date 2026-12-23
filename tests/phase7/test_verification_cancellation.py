import subprocess, sys, threading, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from engineering_gate_core.cancellation import build_cancellation_payload, write_cancellation_marker
from engineering_gate_verification.worker import _stream


def test_worker_kills_process_group_on_signed_concurrent_cancellation(tmp_path):
    marker = tmp_path / "cancel"
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw()
    payload = build_cancellation_payload("task", 1, "a" * 64, 1, "stop verification")
    def cancel():
        time.sleep(.15)
        write_cancellation_marker(marker, payload, key)
    thread = threading.Thread(target=cancel); thread.start(); start = time.monotonic()
    code, timed, over, cancelled, retained, digests = _stream(
        proc, 4096, time.monotonic() + 5, str(marker), public,
        {"task_id": "task", "plan_revision": 1, "plan_digest": "a" * 64})
    thread.join()
    assert cancelled and code is not None and time.monotonic() - start < 2
    assert proc.poll() is not None


def test_worker_rejects_tampered_or_wrong_binding_cancellation_marker(tmp_path):
    import pytest
    from engineering_gate_core.cancellation import CancellationError, verify_cancellation_marker
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw()
    payload = build_cancellation_payload("task", 1, "a" * 64, 1, "stop")
    marker = tmp_path / "cancel"
    write_cancellation_marker(marker, payload, key)
    assert verify_cancellation_marker(marker, public, task_id="task", plan_revision=1, plan_digest="a" * 64)
    with pytest.raises(CancellationError):
        verify_cancellation_marker(marker, public, task_id="other", plan_revision=1, plan_digest="a" * 64)
    raw = marker.read_text()
    marker.write_text(raw.replace('"stop"', '"changed"'))
    with pytest.raises(CancellationError):
        verify_cancellation_marker(marker, public, task_id="task", plan_revision=1, plan_digest="a" * 64)
