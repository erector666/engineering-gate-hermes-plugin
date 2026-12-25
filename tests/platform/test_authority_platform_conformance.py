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
        accepted, _ = server.accept()
        client.sendall(b"ping")
        assert accepted.recv(4) == b"ping"
        accepted.close(); client.close()
    finally:
        server.close()


def test_shared_daemon_imports_on_current_platform():
    import engineering_gate_daemon.service  # noqa: F401
    from engineering_gate_daemon.identity import configured_service_ids
    from engineering_gate_daemon.locking import daemon_lock
    assert callable(configured_service_ids) and callable(daemon_lock)
