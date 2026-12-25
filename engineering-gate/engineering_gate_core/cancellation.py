"""Signed out-of-band cancellation envelopes for daemon-controlled workers."""
from datetime import datetime, timezone
import hashlib, json, os, re
from pathlib import Path

DOMAIN = b"engineering-gate:cancellation:v1\x00"
FIELDS = frozenset(("schema_version", "signature_algorithm", "task_id", "plan_revision",
                    "plan_digest", "actor_uid", "reason", "issued_at", "nonce", "signature"))
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
_SID = re.compile(r"S-1-(?:[0-9]+-){0,14}[0-9]+\Z", re.ASCII)


def _valid_actor(value):
    return (type(value) is int and value >= 0) or (type(value) is str and len(value) <= 184 and _SID.fullmatch(value) is not None)


class CancellationError(PermissionError):
    pass


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_cancellation(payload, private_key):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = private_key if isinstance(private_key, Ed25519PrivateKey) else Ed25519PrivateKey.from_private_bytes(private_key)
    return key.sign(DOMAIN + _canonical(payload))


def build_cancellation_payload(task_id, plan_revision, plan_digest, actor_uid, reason, *, now=None, nonce=None):
    if type(task_id) is not str or not task_id or len(task_id) > 256: raise ValueError("invalid task_id")
    if type(plan_revision) is not int or plan_revision < 0: raise ValueError("invalid plan_revision")
    if type(plan_digest) is not str or not _DIGEST.fullmatch(plan_digest): raise ValueError("invalid plan_digest")
    if not _valid_actor(actor_uid): raise ValueError("invalid actor_uid")
    if type(reason) is not str or not reason.strip() or len(reason) > 512: raise ValueError("invalid reason")
    stamp = (now or datetime.now(timezone.utc)).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
    nonce = nonce or os.urandom(16).hex()
    if type(nonce) is not str or not re.fullmatch(r"[0-9a-f]{32}", nonce): raise ValueError("invalid nonce")
    return {"schema_version": 1, "signature_algorithm": "Ed25519", "task_id": task_id,
            "plan_revision": plan_revision, "plan_digest": plan_digest, "actor_uid": actor_uid,
            "reason": reason, "issued_at": stamp, "nonce": nonce}


def write_cancellation_marker(path, payload, private_key):
    if type(payload) is not dict or set(payload) != FIELDS - {"signature"}: raise ValueError("invalid cancellation payload")
    signature = sign_cancellation(payload, private_key)
    document = {**payload, "signature": signature.hex()}
    raw = _canonical(document) + b"\n"
    target = Path(path)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o640)
    try:
        info = os.fstat(fd)
        import stat
        if not stat.S_ISREG(info.st_mode): raise CancellationError("unsafe cancellation marker")
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(target, 0o640)
    return raw


def verify_cancellation_marker(path, public_key, *, task_id, plan_revision, plan_digest):
    import stat
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    p = Path(path)
    try:
        info = p.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o002:
        raise CancellationError("unsafe cancellation marker")
    if info.st_size > 8192:
        raise CancellationError("cancellation marker too large")
    raw = p.read_bytes()
    def unique(pairs):
        d = {}
        for k, v in pairs:
            if k in d: raise CancellationError("duplicate field")
            d[k] = v
        return d
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except Exception as exc:
        raise CancellationError("malformed cancellation marker") from exc
    if type(doc) is not dict or set(doc) != FIELDS:
        raise CancellationError("invalid cancellation marker fields")
    signature = doc["signature"]
    payload = {k: v for k, v in doc.items() if k != "signature"}
    if type(signature) is not str or not re.fullmatch(r"[0-9a-f]{128}", signature):
        raise CancellationError("invalid cancellation signature")
    if (payload.get("schema_version"), payload.get("signature_algorithm")) != (1, "Ed25519"):
        raise CancellationError("unsupported cancellation schema")
    if (payload.get("task_id"), payload.get("plan_revision"), payload.get("plan_digest")) != (task_id, plan_revision, plan_digest):
        raise CancellationError("cancellation binding mismatch")
    if type(payload.get("reason")) is not str or not payload["reason"].strip() or len(payload["reason"]) > 512:
        raise CancellationError("invalid cancellation reason")
    if not _valid_actor(payload.get("actor_uid")):
        raise CancellationError("invalid cancellation actor")
    if type(payload.get("issued_at")) is not str or not _STAMP.fullmatch(payload["issued_at"]):
        raise CancellationError("invalid cancellation timestamp")
    if type(payload.get("nonce")) is not str or not re.fullmatch(r"[0-9a-f]{32}", payload["nonce"]):
        raise CancellationError("invalid cancellation nonce")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(bytes.fromhex(signature), DOMAIN + _canonical(payload))
    except Exception as exc:
        raise CancellationError("cancellation signature verification failed") from exc
    return True


__all__ = ["DOMAIN", "CancellationError", "build_cancellation_payload", "sign_cancellation",
           "write_cancellation_marker", "verify_cancellation_marker"]
