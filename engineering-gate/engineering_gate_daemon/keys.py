import hashlib
import os
from pathlib import Path
import secrets
import stat

from engineering_gate_core.signed_authorization import ReviewerPublicKey


def _read_owned(path, *, owner=None, mode=0o600, length=32):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != (os.geteuid() if owner is None else owner) or stat.S_IMODE(info.st_mode) != mode:
            raise PermissionError("key file must be regular, correctly owned, and mode 0600")
        data = os.read(fd, length + 1)
    finally:
        os.close(fd)
    if len(data) != length:
        raise ValueError(f"key file must contain exactly {length} bytes")
    return data


def ensure_daemon_key(paths):
    private, public = paths.daemon_private_key, paths.daemon_public_key
    if private.exists() or public.exists():
        secret = _read_owned(private)
        pub = _read_owned(public, mode=0o644)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        derived = Ed25519PrivateKey.from_private_bytes(secret).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        if not secrets.compare_digest(pub, derived):
            raise ValueError("daemon public key does not match private key")
        return pub
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption, PublicFormat
    key = Ed25519PrivateKey.generate()
    secret = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    for path, data, mode in ((private, secret, 0o600), (public, pub, 0o644)):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
        try: os.write(fd, data)
        finally: os.close(fd)
    return pub


def daemon_fingerprint(public_key):
    return hashlib.sha256(public_key).hexdigest()


def enroll_reviewer_public_key(store, key_id, reviewer_id, reviewer_provider, path):
    path = Path(path)
    if path.suffix != ".pub":
        raise ValueError("reviewer enrollment accepts only a .pub public-key file")
    public = _read_owned(path, mode=0o600)
    record = ReviewerPublicKey(key_id, reviewer_id, reviewer_provider, public)
    store._register_reviewer_key(record)
    return record
