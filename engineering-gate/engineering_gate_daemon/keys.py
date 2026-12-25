"""Daemon-owned authorization keys and encoded reviewer public-key enrollment."""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import secrets
try:
    from engineering_gate_platform import current_platform
except ImportError:
    from ..engineering_gate_platform import current_platform

try:
    from engineering_gate_core.signed_authorization import ReviewerPublicKey
except ImportError:
    from ..engineering_gate_core.signed_authorization import ReviewerPublicKey

from .paths import current_identity, validate_owned_dir, validate_owned_file

REVIEWER_PUBLIC_KEY_SCHEMA = "engineering-gate-reviewer-public-key-v1"
REVIEWER_PUBLIC_KEY_FIELDS = frozenset({
    "schema", "algorithm", "key_id", "reviewer_id", "reviewer_provider", "public_key_b64",
})


def _read_owned(path, *, owner=None, group=None, mode=0o600, length=32):
    identity = current_identity()
    if owner is not None and identity.uid is not None: identity = type(identity)(owner, group, name=identity.name)
    try:
        data = current_platform().read_private_file(path, identity=identity, mode=mode, max_bytes=length)
    except ValueError as exc:
        raise ValueError(f"key file must contain exactly {length} bytes") from exc
    if len(data) != length:
        raise ValueError(f"key file must contain exactly {length} bytes")
    return data


def ensure_daemon_key(paths):
    identity = current_identity(); platform = current_platform()
    validate_owned_dir(paths.keys, uid=identity.uid, gid=identity.gid, mode=0o700,
                       label="daemon key directory")
    private, public = paths.daemon_private_key, paths.daemon_public_key
    if private.exists() or private.is_symlink() or public.exists() or public.is_symlink():
        secret = _read_owned(private, mode=0o600)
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
        platform.create_private_file(path, data, identity=identity, mode=mode)
    return pub


def daemon_fingerprint(public_key):
    return hashlib.sha256(public_key).hexdigest()


def encode_reviewer_public_key(*, key_id, reviewer_id, reviewer_provider, public_key):
    """Return the canonical explicit reviewer-public-key JSON envelope."""
    if type(public_key) is not bytes or len(public_key) != 32:
        raise ValueError("reviewer public key must be 32 raw bytes")
    payload = {
        "schema": REVIEWER_PUBLIC_KEY_SCHEMA,
        "algorithm": "Ed25519",
        "key_id": key_id,
        "reviewer_id": reviewer_id,
        "reviewer_provider": reviewer_provider,
        "public_key_b64": base64.b64encode(public_key).decode("ascii"),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"


def _parse_reviewer_public_key(raw, *, key_id, reviewer_id, reviewer_provider):
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError("reviewer public key must be explicit JSON encoding") from exc
    if type(payload) is not dict or set(payload) != REVIEWER_PUBLIC_KEY_FIELDS:
        raise ValueError("reviewer public key envelope fields are invalid")
    if payload.get("schema") != REVIEWER_PUBLIC_KEY_SCHEMA or payload.get("algorithm") != "Ed25519":
        raise ValueError("reviewer public key envelope schema/algorithm is unsupported")
    if any(type(payload.get(key)) is not str for key in ("key_id", "reviewer_id", "reviewer_provider", "public_key_b64")):
        raise ValueError("reviewer public key envelope values must be strings")
    if (payload["key_id"], payload["reviewer_id"], payload["reviewer_provider"]) != (
            key_id, reviewer_id, reviewer_provider):
        raise ValueError("reviewer public key envelope identity does not match enrollment request")
    try:
        public = base64.b64decode(payload["public_key_b64"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("reviewer public key base64 is invalid") from exc
    if len(public) != 32:
        raise ValueError("reviewer public key must decode to exactly 32 bytes")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(public)
    except Exception as exc:
        raise ValueError("reviewer public key is not a valid Ed25519 public key") from exc
    return public


def enroll_reviewer_public_key(store, key_id, reviewer_id, reviewer_provider, path):
    path = Path(path)
    ident = current_identity()
    validate_owned_file(path, uid=ident.uid, gid=ident.gid, mode=0o600,
                        label="reviewer public-key envelope")
    raw = current_platform().read_private_file(path, identity=ident, mode=0o600, max_bytes=16384)
    public = _parse_reviewer_public_key(raw, key_id=key_id, reviewer_id=reviewer_id,
                                       reviewer_provider=reviewer_provider)
    record = ReviewerPublicKey(key_id, reviewer_id, reviewer_provider, public)
    store._register_reviewer_key(record)
    return record


__all__ = [
    "REVIEWER_PUBLIC_KEY_SCHEMA", "encode_reviewer_public_key",
    "enroll_reviewer_public_key", "ensure_daemon_key", "daemon_fingerprint",
]
