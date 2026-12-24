"""Strict daemon-signed, one-shot local execution permits."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
import stat
from pathlib import Path, PureWindowsPath

DOMAIN_PREFIX = b"engineering-gate/execution-permit/v1\x00"
FIELDS = frozenset({"schema_version", "signature_algorithm", "permit_id", "authorization_id", "task_id",
    "plan_revision", "plan_digest", "operation_kind", "target", "argument_digest", "workspace_identity",
    "approval_consumption_kind", "approval_consumption_artifact_id", "policy_version", "issued_at", "expires_at", "nonce"})
STAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class ExecutionPermitError(ValueError): pass


@dataclass(frozen=True)
class SignedExecutionPermit:
    canonical_payload: bytes
    signature: bytes


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise ExecutionPermitError("duplicate permit field")
        result[key] = value
    return result


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def canonical_operation_digest(operation_kind, target, content):
    if operation_kind != "write" or type(target) is not str or type(content) is not str:
        raise ExecutionPermitError("only exact WRITE content is supported")
    from .workflow import mutation_argument_digest
    return mutation_argument_digest(content)


def sign_execution_permit(fields, private_key):
    if type(fields) is not dict or set(fields) != FIELDS: raise ExecutionPermitError("permit fields are invalid")
    if type(private_key) is not bytes or len(private_key) != 32: raise ExecutionPermitError("daemon private key is invalid")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        payload = _canonical(fields)
        signature = Ed25519PrivateKey.from_private_bytes(private_key).sign(DOMAIN_PREFIX + payload)
    except ImportError as exc: raise ExecutionPermitError("Ed25519 support is unavailable") from exc
    return SignedExecutionPermit(payload, signature)


def verify_execution_permit(permit, public_key, *, now=None, expected=None):
    if type(permit) is not SignedExecutionPermit or type(public_key) is not bytes or len(public_key) != 32:
        raise ExecutionPermitError("signed permit and trusted Ed25519 public key required")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc: raise ExecutionPermitError("Ed25519 support is unavailable") from exc
    try:
        value = json.loads(permit.canonical_payload.decode("utf-8"), object_pairs_hook=_pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ExecutionPermitError("invalid JSON number")))
    except (UnicodeError, json.JSONDecodeError) as exc: raise ExecutionPermitError("permit JSON is malformed") from exc
    if type(value) is not dict or set(value) != FIELDS or _canonical(value) != permit.canonical_payload:
        raise ExecutionPermitError("permit fields or canonical encoding are invalid")
    if value["schema_version"] != 1 or type(value["schema_version"]) is not int or value["signature_algorithm"] != "Ed25519":
        raise ExecutionPermitError("unsupported permit schema or signature algorithm")
    for name in ("permit_id", "authorization_id", "task_id", "policy_version", "nonce", "target"):
        if type(value[name]) is not str or not value[name] or len(value[name]) > 512: raise ExecutionPermitError(f"invalid {name}")
    if type(value["plan_revision"]) is not int or value["plan_revision"] < 0: raise ExecutionPermitError("invalid plan revision")
    if value["operation_kind"] != "write": raise ExecutionPermitError("only WRITE permits are supported")
    for name in ("plan_digest", "argument_digest"):
        if type(value[name]) is not str or not DIGEST.fullmatch(value[name]): raise ExecutionPermitError(f"invalid {name}")
    target = value["target"]
    if "\\" in target or "\x00" in target or target.startswith("/") or PureWindowsPath(target).drive or any(p in ("", ".", "..") for p in target.split("/")):
        raise ExecutionPermitError("target is not canonical relative path")
    identity = value["workspace_identity"]
    if type(identity) is not dict or set(identity) != {"canonical_path", "device", "inode"} or type(identity["canonical_path"]) is not str or type(identity["device"]) is not int or type(identity["inode"]) is not int:
        raise ExecutionPermitError("workspace identity is malformed")
    if value["approval_consumption_kind"] not in ("receipt", "waiver") or type(value["approval_consumption_artifact_id"]) is not str or not value["approval_consumption_artifact_id"]:
        raise ExecutionPermitError("approval consumption binding is invalid")
    stamps = []
    for name in ("issued_at", "expires_at"):
        stamp = value[name]
        if type(stamp) is not str or not STAMP.fullmatch(stamp): raise ExecutionPermitError("malformed permit timestamp")
        try: stamps.append(datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc))
        except ValueError as exc: raise ExecutionPermitError("malformed permit timestamp") from exc
    now = datetime.now(timezone.utc) if now is None else now
    if type(now) is not datetime or now.tzinfo is None: raise ExecutionPermitError("UTC clock required")
    if stamps[0] > now or stamps[1] <= now or stamps[1] <= stamps[0]: raise ExecutionPermitError("permit is not currently valid")
    try: Ed25519PublicKey.from_public_bytes(public_key).verify(permit.signature, DOMAIN_PREFIX + permit.canonical_payload)
    except (InvalidSignature, ValueError, TypeError) as exc: raise ExecutionPermitError("permit signature verification failed") from exc
    if expected:
        for key, expected_value in expected.items():
            if value.get(key) != expected_value: raise ExecutionPermitError(f"permit {key} binding mismatch")
    return value


__all__ = ["ExecutionPermitError", "SignedExecutionPermit", "sign_execution_permit", "verify_execution_permit", "canonical_operation_digest"]
