import os
from pathlib import Path
import pytest

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX platform only")

from engineering_gate_platform.authority import AuthorityPlatform


def test_posix_backend_private_files_locks_and_transport(tmp_path):
    from engineering_gate_platform.posix import PosixAuthorityPlatform
    platform = PosixAuthorityPlatform()
    identity = platform.current_identity()
    assert isinstance(platform, AuthorityPlatform) or hasattr(platform, "validate_private_dir")
    data = tmp_path / "private"
    data.mkdir(mode=0o700)
    platform.validate_private_dir(data, identity=identity, mode=0o700)
    target = data / "secret"
    platform.create_private_file(target, b"one", identity=identity, mode=0o600)
    platform.validate_private_file(target, identity=identity, mode=0o600)
    with pytest.raises(FileExistsError):
        platform.create_private_file(target, b"two", identity=identity, mode=0o600)
    platform.replace_private_file(target, b"two", identity=identity, mode=0o600)
    assert target.read_bytes() == b"two"
    lock = platform.acquire_lock(data / "lock", identity=identity)
    platform.release_lock(lock)
    endpoint = data / "authority.sock"
    server = platform.listen(endpoint, allowed_identities=(identity,))
    try:
        client = platform.connect(endpoint, timeout=2.0)
        accepted, _ = server.accept()
        client.sendall(b"ping")
        assert accepted.recv(4) == b"ping"
        accepted.close(); client.close()
    finally:
        server.close()
