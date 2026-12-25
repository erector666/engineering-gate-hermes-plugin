"""Immutable, canonical Windows snapshots with explicit reparse/hardlink guards."""
import hashlib
import json
import os
import shutil
import stat
import uuid
from pathlib import Path

MAX_SNAPSHOT_ENTRIES = 100_000
MAX_SNAPSHOT_BYTES = 1_000_000_000


class SnapshotError(ValueError):
    pass


def _is_reparse(s):
    return bool(getattr(s, 'st_file_attributes', 0) & 0x400)


def _scan(root):
    root = Path(root).absolute()
    if not root.is_dir():
        raise SnapshotError('snapshot root is not a directory')
    if root.is_symlink():
        raise SnapshotError('snapshot root is a symlink')
    entries = []
    files = []
    total = 0
    for base, dirs, names in os.walk(root, topdown=True, followlinks=False):
        dirs.sort(); names.sort()
        base = Path(base)
        for name in dirs + names:
            p = base / name
            try:
                s = p.lstat()
            except OSError as exc:
                raise SnapshotError('snapshot entry disappeared') from exc
            rel = p.relative_to(root).as_posix()
            if stat.S_ISLNK(s.st_mode) or _is_reparse(s):
                raise SnapshotError('reparse/symlink snapshot entry rejected')
            if not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)):
                raise SnapshotError('unsafe snapshot entry type')
            if stat.S_ISREG(s.st_mode) and getattr(s, 'st_nlink', 1) != 1:
                raise SnapshotError('hardlinked snapshot file rejected')
            if len(entries) + 1 > MAX_SNAPSHOT_ENTRIES:
                raise SnapshotError('snapshot entry cap exceeded')
            if stat.S_ISREG(s.st_mode):
                total += s.st_size
                if total > MAX_SNAPSHOT_BYTES:
                    raise SnapshotError('snapshot byte cap exceeded')
                files.append((p, s.st_size, len(entries)))
            entries.append({'path': rel, 'kind': 'file' if stat.S_ISREG(s.st_mode) else 'dir',
                            'size': int(s.st_size) if stat.S_ISREG(s.st_mode) else 0, 'digest': None})
    for p, size, index in files:
        h = hashlib.sha256()
        with p.open('rb') as f:
            remaining = size
            while remaining:
                chunk = f.read(min(131072, remaining))
                if not chunk:
                    raise SnapshotError('snapshot file changed while scanning')
                h.update(chunk); remaining -= len(chunk)
            if f.read(1):
                raise SnapshotError('snapshot file grew while scanning')
        entries[index]['digest'] = h.hexdigest()
    entries.sort(key=lambda e: e['path'])
    payload = json.dumps(entries, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    return hashlib.sha256(payload).hexdigest(), entries


def tree_digest(path):
    return _scan(path)[0]


def create_snapshot(source_workspace, destination_root):
    src = Path(source_workspace)
    _, inventory = _scan(src)
    dstroot = Path(destination_root)
    dstroot.mkdir(parents=True, exist_ok=True)
    if dstroot.is_symlink() or _is_reparse(dstroot.lstat()) or not dstroot.is_dir():
        raise SnapshotError('unsafe snapshot destination')
    target = dstroot / ('snapshot-' + uuid.uuid4().hex)
    target.mkdir()
    try:
        for item in inventory:
            rel = Path(item['path']); p = src / rel; out = target / rel
            if item['kind'] == 'dir':
                out.mkdir(parents=True, exist_ok=True)
            else:
                out.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0), 0o600)
                with os.fdopen(fd, 'wb') as f, p.open('rb') as inp:
                    remaining = p.stat().st_size
                    while remaining:
                        chunk = inp.read(min(131072, remaining))
                        if not chunk:
                            raise SnapshotError('snapshot file changed while copying')
                        f.write(chunk); remaining -= len(chunk)
                    if inp.read(1):
                        raise SnapshotError('snapshot file grew while copying')
        digest = tree_digest(target)
    except BaseException:
        shutil.rmtree(target, ignore_errors=True)
        raise
    return {'snapshot_id': target.name, 'path': str(target), 'tree_digest': digest}


def verify_snapshot(snapshot):
    path = snapshot['path'] if isinstance(snapshot, dict) else snapshot
    expected = snapshot.get('tree_digest') if isinstance(snapshot, dict) else None
    digest = tree_digest(path)
    if expected is not None and digest != expected:
        raise SnapshotError('snapshot tree digest mismatch')
    return digest
