"""Shared Linux/Windows conformance suite for the authority platform interface."""
import os
import uuid
import pytest


def backend():
    if os.name == "nt":
        from engineering_gate_platform.windows import WindowsAuthorityPlatform
        return WindowsAuthorityPlatform()
    from engineering_gate_platform.posix import PosixAuthorityPlatform
    return PosixAuthorityPlatform()


def test_authority_platform_shared_contract(tmp_path):
    platform = backend()
    identity = platform.current_identity()
    private = tmp_path / "private"
    private.mkdir()
    if hasattr(platform, "_set_private_acl"):
        platform._set_private_acl(private, identity)
    else:
        os.chmod(private, 0o700)
    platform.ensure_private_dir(private, identity=identity, mode=0o700)
    platform.validate_private_dir(private, identity=identity, mode=0o700)
    created = tmp_path / "created-private"
    platform.ensure_private_dir(created, identity=identity, mode=0o700)
    platform.validate_private_dir(created, identity=identity, mode=0o700)

    target = private / "secret"
    ensured = private / "ensured"
    platform.ensure_private_file(ensured, identity=identity, mode=0o600)
    platform.validate_private_file(ensured, identity=identity, mode=0o600)
    assert ensured.read_bytes() == b""
    platform.ensure_private_file(ensured, identity=identity, mode=0o600)
    with pytest.raises(FileExistsError):
        platform.create_private_file(ensured, b"two", identity=identity, mode=0o600)
    platform.create_private_file(target, b"one", identity=identity, mode=0o600)
    platform.validate_private_file(target, identity=identity, mode=0o600)
    with pytest.raises(FileExistsError):
        platform.create_private_file(target, b"two", identity=identity, mode=0o600)
    platform.replace_private_file(target, b"two", identity=identity, mode=0o600)
    assert target.read_bytes() == b"two"

    lock = platform.acquire_lock(private / "lock", identity=identity)
    platform.release_lock(lock)

    endpoint = ("EG.W4.Conformance." + uuid.uuid4().hex) if os.name == "nt" else str(private / "authority.sock")
    server = platform.listen(endpoint, allowed_identities=(identity,))
    try:
        client = platform.connect(endpoint, timeout=5.0)
        client.sendall(b"ping")
        accepted, _ = server.accept()
        assert accepted.recv(4) == b"ping"
        accepted.close(); client.close()
    finally:
        server.close()


def test_shared_process_identity_and_runtime_metadata_contract():
    platform = backend()
    pid = os.getpid()
    token = platform.process_start_token(pid)
    assert type(token) is int
    assert platform.process_is_alive(pid, token) is True
    assert platform.process_is_alive(pid, token + 1) is False
    assert platform.process_is_alive(0, token) is False
    assert platform.process_is_alive(pid, -1) is False

    current = platform.current_identity()
    actor = current.sid if os.name == "nt" else current.uid
    mapped = platform.identity_from_actor(actor)
    if os.name == "nt":
        assert mapped.sid == actor and mapped.uid is None and mapped.gid is None
        invalid = "not-a-sid"
    else:
        assert mapped.uid == actor and mapped.gid == 0
        invalid = -1
    with pytest.raises(ValueError):
        platform.identity_from_actor(invalid)


def test_shared_daemon_imports_on_current_platform():
    import engineering_gate_daemon.service  # noqa: F401
    from engineering_gate_daemon.identity import configured_service_ids
    from engineering_gate_daemon.locking import daemon_lock
    assert callable(configured_service_ids) and callable(daemon_lock)


def test_shared_daemon_ipc_authenticates_platform_peer(tmp_path):
    from engineering_gate_daemon.ipc import IpcServer, request
    from engineering_gate_daemon.paths import DaemonPaths
    import threading

    platform = backend()
    identity = platform.current_identity()
    socket_dir = tmp_path / "run"
    socket_dir.mkdir()
    if os.name == "nt":
        platform._set_private_acl(socket_dir, identity)
    else:
        os.chmod(socket_dir, 0o710)
    paths = DaemonPaths(data_dir=tmp_path / "data", socket_dir=socket_dir)
    observed = []
    server = IpcServer(paths, lambda peer, *_: observed.append(peer.actor_id) or {"alive": True},
                       platform=platform, allowed_identities=(identity,))
    server.start()
    worker = threading.Thread(target=server.poll, kwargs={"timeout": 2.0})
    worker.start()
    try:
        response = request(server.endpoint, operation="health", payload={}, request_id="w4-auth",
                           platform=platform)
        worker.join(timeout=3.0)
        assert response["ok"] is True
        assert response["data"] == {"alive": True}
        expected = identity.sid if os.name == "nt" else identity.uid
        assert observed == [expected]
    finally:
        server.close()
        worker.join(timeout=1.0)


def test_shared_daemon_private_stores_conform(tmp_path):
    from engineering_gate_daemon.paths import DaemonPaths
    from engineering_gate_daemon.keys import ensure_daemon_key
    from engineering_gate_daemon.approval_store import ApprovalStore
    from engineering_gate_daemon.review_store import ReviewStore
    from engineering_gate_daemon.permit_ledger import PermitLedger
    from engineering_gate_daemon.operations_store import OperationsStore
    from engineering_gate_daemon.state import open_state, schema_version

    platform = backend(); identity = platform.current_identity()
    data = tmp_path / "daemon"
    platform.ensure_private_dir(data, identity=identity, mode=0o700)
    paths = DaemonPaths(data_dir=data)
    platform.ensure_private_dir(paths.keys, identity=identity, mode=0o700)
    platform.ensure_private_dir(paths.runtime, identity=identity, mode=0o700)
    platform.ensure_private_dir(paths.backups, identity=identity, mode=0o700)
    platform.ensure_private_dir(paths.socket_dir, identity=identity, mode=0o710)
    ensure_daemon_key(paths)
    stores = [ApprovalStore(paths), ReviewStore(paths.reviews), PermitLedger(paths.permits),
              OperationsStore(paths.operations)]
    state, _ = open_state(paths)
    assert schema_version(paths.state) is not None
    for item in (paths.daemon_private_key, paths.daemon_public_key, paths.approvals,
                 paths.reviews, paths.permits, paths.operations, paths.state):
        platform.validate_private_file(item, identity=identity, mode=0o600 if item != paths.daemon_public_key else 0o644)


def test_shared_daemon_initialization_conforms(tmp_path):
    from engineering_gate_daemon.service import Daemon
    from engineering_gate_daemon.paths import DaemonPaths
    platform = backend(); identity = platform.current_identity()
    data = tmp_path / "daemon"
    platform.ensure_private_dir(data, identity=identity, mode=0o700)
    paths = DaemonPaths(data_dir=data)
    _, report = Daemon(paths).initialize()
    assert report["schema_version"] == 5
    for item in (paths.daemon_private_key, paths.daemon_public_key, paths.approvals,
                 paths.reviews, paths.permits, paths.operations, paths.state):
        platform.validate_private_file(item, identity=identity, mode=0o600 if item != paths.daemon_public_key else 0o644)


def test_shared_workspace_identity_conforms(tmp_path):
    from engineering_gate_core.workflow import capture_workspace_identity
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    identity = capture_workspace_identity(str(workspace))
    assert identity.canonical_path == str(workspace)
    assert type(identity.device) is int and type(identity.inode) is int


def test_shared_snapshot_primitives_conform(tmp_path):
    from pathlib import Path
    platform = backend()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "a.txt").write_text("hello", encoding="utf-8")
    snapshot = platform.create_snapshot(workspace, tmp_path / "snapshots")
    digest = platform.verify_snapshot(snapshot)
    assert digest == snapshot["tree_digest"]
    assert platform.material_workspace_digest(workspace) == digest
    (Path(snapshot["path"]) / "a.txt").write_text("tampered", encoding="utf-8")
    with pytest.raises(Exception):
        platform.verify_snapshot(snapshot)


def test_shared_unittest_selector_validation_conforms(tmp_path):
    platform = backend()
    executable = tmp_path / ("python.exe" if os.name == "nt" else "python3")
    executable.write_bytes(b"")
    if os.name != "nt":
        os.chmod(executable, 0o755)
    assert platform.unittest_selectors([str(executable), "-m", "unittest", "-v",
                                        "tests.test_acceptance.Acceptance.test_ok"]) == (
        "tests.test_acceptance.Acceptance.test_ok",)
    with pytest.raises(ValueError):
        platform.unittest_selectors([str(executable), "-m", "pytest"])


def test_shared_workspace_lock_conforms(tmp_path):
    from engineering_gate_daemon.paths import DaemonPaths
    platform = backend()
    identity = platform.current_identity()
    data = tmp_path / "data"
    platform.ensure_private_dir(data, identity=identity, mode=0o700)
    paths = DaemonPaths(data_dir=data)
    platform.ensure_private_dir(paths.runtime, identity=identity, mode=0o700)
    with platform.workspace_lock(paths):
        pass
    with platform.workspace_lock(paths):
        pass
