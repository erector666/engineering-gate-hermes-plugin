import pytest

pytestmark = pytest.mark.skipif(__import__("os").name != "nt", reason="native Windows only")


def test_windows_authority_platform_private_files_locks_and_pipe(tmp_path):
    from engineering_gate_platform.windows import WindowsAuthorityPlatform
    platform = WindowsAuthorityPlatform()
    identity = platform.current_identity()
    assert identity.sid.startswith("S-1-")
    private = tmp_path / "private"
    private.mkdir()
    platform._set_private_acl(private, identity)
    assert platform._owner_and_aces(private)[0] == identity.sid
    platform.ensure_private_dir(private, identity=identity, mode=0o700)
    platform.validate_private_dir(private, identity=identity, mode=0o700)
    created = tmp_path / "created-private"
    platform.ensure_private_dir(created, identity=identity, mode=0o700)
    assert platform._owner_and_aces(created)[0] == identity.sid
    platform.validate_private_dir(created, identity=identity, mode=0o700)
    target = private / "secret"
    ensured = private / "ensured"
    platform.ensure_private_file(ensured, identity=identity, mode=0o600)
    assert platform._owner_and_aces(ensured)[0] == identity.sid
    platform.validate_private_file(ensured, identity=identity, mode=0o600)
    platform.ensure_private_file(ensured, identity=identity, mode=0o600)
    platform.create_private_file(target, b"one", identity=identity, mode=0o600)
    assert platform._owner_and_aces(target)[0] == identity.sid
    platform.validate_private_file(target, identity=identity, mode=0o600)
    with pytest.raises(FileExistsError):
        platform.create_private_file(target, b"two", identity=identity, mode=0o600)
    platform.replace_private_file(target, b"two", identity=identity, mode=0o600)
    assert target.read_bytes() == b"two"
    lock = platform.acquire_lock(private / "lock", identity=identity)
    platform.release_lock(lock)
    name = "EG.W4.PlatformProbe." + __import__("uuid").uuid4().hex
    server = platform.listen(name, allowed_identities=(identity,))
    try:
        client = platform.connect(name, timeout=5.0)
        accepted, _ = server.accept()
        client.sendall(b"ping")
        assert accepted.recv(4) == b"ping"
        accepted.close(); client.close()
    finally:
        server.close()


def test_windows_configured_service_identity_matches_current(monkeypatch):
    from engineering_gate_platform.authority import PlatformUnavailable
    from engineering_gate_platform.windows import WindowsAuthorityPlatform
    monkeypatch.delenv("EG_AUTHORITY_SERVICE_SID", raising=False)
    platform = WindowsAuthorityPlatform()
    identity = platform.current_identity()
    configured = WindowsAuthorityPlatform(expected_service_sid=identity.sid)
    assert configured.configured_service_identity("engineering-gate").sid == identity.sid
    assert configured.require_service_identity("engineering-gate").sid == identity.sid
    wrong = WindowsAuthorityPlatform(expected_service_sid="S-1-1-0")
    with pytest.raises(PermissionError):
        wrong.require_service_identity("engineering-gate")
    with pytest.raises(PlatformUnavailable):
        WindowsAuthorityPlatform().configured_service_identity("engineering-gate")
