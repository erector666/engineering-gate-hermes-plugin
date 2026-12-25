"""Canonical verification manifests bound to a Windows snapshot and test evidence."""
import hashlib
import json
from pathlib import Path
try:
    from engineering_gate_verification.manifest import validate_required_tests
except ImportError:
    from ..engineering_gate_verification.manifest import validate_required_tests
from .adapters import selectors
from .snapshot import verify_snapshot

MANIFEST_FIELDS = {'task_id', 'plan_revision', 'plan_digest', 'snapshot_id', 'snapshot_tree_digest',
                   'acceptance_criteria', 'required_tests', 'bundle_files', 'bundle_digest', 'digest'}
TEST_FIELDS = {'test_id', 'criterion_ids', 'argv', 'timeout_seconds', 'output_cap_bytes',
               'test_file_digests', 'adapter', 'required_test_ids'}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def hash_value(value):
    return hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()


def build_manifest(*, task_id, plan_revision, plan_digest, snapshot, acceptance_criteria, required_tests):
    snapshot_id = snapshot['snapshot_id']
    snapshot_digest = verify_snapshot(snapshot)
    criteria = [[str(c[0]), str(c[1])] for c in acceptance_criteria]
    known = {c[0] for c in criteria}
    tests = []
    bundle = []
    covered = set()
    for t in required_tests:
        if type(t) is not dict or set(t) != TEST_FIELDS:
            raise ValueError('invalid required test schema')
        tid = t['test_id']
        if type(tid) is not str or not tid or type(t['criterion_ids']) is not list or not t['criterion_ids']:
            raise ValueError('invalid required test')
        if not set(t['criterion_ids']) <= known:
            raise ValueError('unknown criterion')
        if t['adapter'] != 'python-unittest' or not isinstance(t['argv'], list):
            raise ValueError('invalid adapter or argv')
        if tuple(t['required_test_ids']) != selectors(t['argv']):
            raise ValueError('required_test_ids do not match unittest selectors')
        if any(hashlib.sha256((Path(snapshot['path']) / p).read_bytes()).hexdigest() != d
               for p, d in t['test_file_digests']):
            raise ValueError('test file digest mismatch')
        covered.update(t['criterion_ids'])
        bundle.extend([list(x) for x in t['test_file_digests']])
        tests.append(t)
    validate_required_tests(tests)
    if covered != known:
        raise ValueError('incomplete criterion coverage')
    bundle = sorted({(x[0], x[1]) for x in bundle})
    bundle_list = [list(x) for x in bundle]
    base = {'task_id': str(task_id), 'plan_revision': int(plan_revision), 'plan_digest': str(plan_digest),
            'snapshot_id': snapshot_id, 'snapshot_tree_digest': snapshot_digest,
            'acceptance_criteria': criteria, 'required_tests': tests,
            'bundle_files': bundle_list, 'bundle_digest': hash_value(bundle_list)}
    return {**base, 'digest': hash_value(base)}


def validate_manifest(m):
    if type(m) is not dict or set(m) != MANIFEST_FIELDS:
        raise ValueError('invalid manifest schema')
    body = {k: v for k, v in m.items() if k != 'digest'}
    if hash_value(body) != m['digest']:
        raise ValueError('manifest digest mismatch')
    if hash_value(m['bundle_files']) != m['bundle_digest']:
        raise ValueError('acceptance bundle digest mismatch')
    validate_required_tests(m['required_tests'])
    known = {c[0] for c in m['acceptance_criteria']}
    covered = set()
    for t in m['required_tests']:
        if type(t) is not dict or set(t) != TEST_FIELDS:
            raise ValueError('invalid required test schema')
        if not set(t['criterion_ids']) <= known:
            raise ValueError('unknown criterion')
        if tuple(t['required_test_ids']) != selectors(t['argv']):
            raise ValueError('selector binding mismatch')
        covered.update(t['criterion_ids'])
    if covered != known:
        raise ValueError('incomplete criterion coverage')
    return m
