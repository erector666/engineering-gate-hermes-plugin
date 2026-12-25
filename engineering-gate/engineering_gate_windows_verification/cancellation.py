"""Windows-safe signed cancellation marker verification.

The portable core marker verifier includes a POSIX world-write mode check; on
Windows NTFS ACLs, not POSIX mode bits, express write access. This wrapper keeps
the same signed schema/domain/binding checks and rejects reparse markers.
"""
import json
import re
import stat
from pathlib import Path
try:
    from engineering_gate_core.cancellation import CancellationError, DOMAIN, FIELDS
except ImportError:
    from ..engineering_gate_core.cancellation import CancellationError, DOMAIN, FIELDS


def verify_cancellation_marker(path, public_key, *, task_id, plan_revision, plan_digest):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    p = Path(path)
    try:
        info = p.lstat()
    except FileNotFoundError:
        return False
    if (stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400 or
            not stat.S_ISREG(info.st_mode)):
        raise CancellationError('unsafe cancellation marker')
    if info.st_size > 8192:
        raise CancellationError('cancellation marker too large')
    raw = p.read_bytes()

    def unique(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise CancellationError('duplicate field')
            d[k] = v
        return d

    try:
        doc = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    except Exception as exc:
        raise CancellationError('malformed cancellation marker') from exc
    if type(doc) is not dict or set(doc) != FIELDS:
        raise CancellationError('invalid cancellation marker fields')
    signature = doc['signature']
    payload = {k: v for k, v in doc.items() if k != 'signature'}
    if type(signature) is not str or not re.fullmatch(r'[0-9a-f]{128}', signature):
        raise CancellationError('invalid cancellation signature')
    if (payload.get('schema_version'), payload.get('signature_algorithm')) != (1, 'Ed25519'):
        raise CancellationError('unsupported cancellation schema')
    if (payload.get('task_id'), payload.get('plan_revision'), payload.get('plan_digest')) != (task_id, plan_revision, plan_digest):
        raise CancellationError('cancellation binding mismatch')
    if type(payload.get('reason')) is not str or not payload['reason'].strip() or len(payload['reason']) > 512:
        raise CancellationError('invalid cancellation reason')
    actor = payload.get('actor_uid')
    if not ((type(actor) is int and actor >= 0) or (type(actor) is str and len(actor) <= 184 and re.fullmatch(r'S-1-(?:[0-9]+-){0,14}[0-9]+', actor, re.ASCII))):
        raise CancellationError('invalid cancellation actor')
    if type(payload.get('issued_at')) is not str or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', payload['issued_at']):
        raise CancellationError('invalid cancellation timestamp')
    if type(payload.get('nonce')) is not str or not re.fullmatch(r'[0-9a-f]{32}', payload['nonce']):
        raise CancellationError('invalid cancellation nonce')
    canonical = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(bytes.fromhex(signature), DOMAIN + canonical)
    except Exception as exc:
        raise CancellationError('cancellation signature verification failed') from exc
    return True
