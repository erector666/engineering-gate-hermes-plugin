"""Portable, strict mutual-authentication protocol helpers for the worker pipe."""
import hashlib
import json

VERSION = 1


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def exact(obj, keys):
    return type(obj) is dict and set(obj) == set(keys)


def sign(private_key, value):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.from_private_bytes(private_key) if isinstance(private_key, bytes) else private_key
    return key.sign(canonical(value)).hex()


def verify(public_key, value, signature):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    key = Ed25519PublicKey.from_public_bytes(public_key) if isinstance(public_key, bytes) else public_key
    if type(signature) is not str or len(signature) != 128:
        raise ValueError("invalid protocol signature")
    try:
        key.verify(bytes.fromhex(signature), canonical(value))
    except Exception as exc:
        raise ValueError("protocol signature rejected") from exc


def challenge_payload(pipe_name, client_nonce, authority_nonce, authority_sid, worker_sid):
    return {"type": "authority.challenge", "version": VERSION, "pipe": pipe_name,
            "client_nonce": client_nonce, "authority_nonce": authority_nonce,
            "authority_sid": authority_sid, "worker_sid": worker_sid}


def dispatch_payload(client_nonce, authority_nonce, permit, signature, target, content):
    return {"type": "worker.apply", "version": VERSION, "client_nonce": client_nonce,
            "authority_nonce": authority_nonce, "permit": permit, "signature": signature,
            "target": target, "content": content}


def digest_content(content):
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def validate_result(result, client_nonce, authority_nonce, permit_id, content):
    keys = {'type','version','client_nonce','authority_nonce','permit_id','digest','ok','uncertain'}
    if not exact(result, keys) or result.get('type') != 'worker.result' or result.get('version') != VERSION:
        raise ValueError('invalid worker result schema')
    if result['client_nonce'] != client_nonce or result['authority_nonce'] != authority_nonce:
        raise ValueError('worker result nonce mismatch')
    if result['permit_id'] != permit_id or type(result['ok']) is not bool or type(result['uncertain']) is not bool or type(result['digest']) is not str:
        raise ValueError('worker result binding mismatch')
    if result['ok'] and result['digest'] != digest_content(content):
        raise ValueError('worker result digest mismatch')
    return result
