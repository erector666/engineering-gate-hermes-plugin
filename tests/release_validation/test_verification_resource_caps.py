import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'engineering-gate'))
from engineering_gate_verification import manifest, snapshot, worker
from engineering_gate_verification.manifest import RequiredTest, build_manifest
from engineering_gate_verification.snapshot import SnapshotError, create_snapshot, verify_snapshot


def test_manifest_aggregate_caps_ids_and_normal_manifests(tmp_path):
    src = tmp_path / 'src'; src.mkdir()
    (src / 'test_ok.py').write_text('import unittest\nclass T(unittest.TestCase):\n def test_ok(self): pass\n')
    snap = create_snapshot(src, tmp_path / 'snaps')
    # Existing build_manifest coverage is exercised by the phase 5 suite; aggregate
    # validation is directly testable without requiring a full plan for every case.
    valid = RequiredTest('one', ('c',), ('test_ok.py',), 10, 100)
    assert manifest.validate_required_tests((valid,)) == (valid,)
    assert manifest.validate_required_tests((valid, RequiredTest('two', ('c',), ('test_ok.py',), 10, 100)))
    with pytest.raises(ValueError): manifest.validate_required_tests(tuple(RequiredTest(str(i), ('c',), ('x',), 1, 1) for i in range(manifest.MAX_REQUIRED_TESTS + 1)))
    with pytest.raises(ValueError): manifest.validate_required_tests((RequiredTest('a', ('c',), ('x',), 451, 1), RequiredTest('b', ('c',), ('x',), 450, 1)))
    with pytest.raises(ValueError): manifest.validate_required_tests((RequiredTest('a', ('c',), ('x',), 1, 32_000_001), RequiredTest('b', ('c',), ('x',), 1, 32_000_000)))
    with pytest.raises(ValueError): manifest.validate_required_tests((RequiredTest('', ('c',), ('x',), 1, 1),))
    with pytest.raises(ValueError): manifest.validate_required_tests((valid, RequiredTest('one', ('c',), ('x',), 1, 1)))
    assert verify_snapshot(snap) == snap['tree_digest']


def test_worker_rejects_over_cap_manifest_before_spawn(tmp_path, monkeypatch):
    tests = [{'test_id': str(i), 'criterion_ids': ['c'], 'argv': ['true'], 'timeout_seconds': 1,
              'output_cap_bytes': 1, 'test_file_digests': [], 'adapter': 'python-unittest', 'required_test_ids': []}
             for i in range(manifest.MAX_REQUIRED_TESTS + 1)]
    body = {'task_id': 't', 'plan_revision': 1, 'plan_digest': '0' * 64, 'snapshot_id': 's',
            'snapshot_tree_digest': '0' * 64, 'acceptance_criteria': [], 'required_tests': tests,
            'bundle_files': [], 'bundle_digest': manifest._hash([])}
    job_manifest = {**body, 'digest': manifest._hash(body)}
    def forbidden(*args, **kwargs): raise AssertionError('spawn must not be reached')
    monkeypatch.setattr(worker.subprocess, 'Popen', forbidden)
    with pytest.raises(ValueError, match='test count'):
        worker.execute_job({'manifest': job_manifest, 'snapshot_path': str(tmp_path), 'output_path': str(tmp_path / 'out')}, allowed_supervisor_uid=0)


@pytest.mark.parametrize('kind', ['count', 'bytes'])
def test_snapshot_caps_fail_closed_before_copy_or_read(tmp_path, monkeypatch, kind):
    src = tmp_path / 'src'; src.mkdir()
    (src / 'a').write_bytes(b'abcd')
    if kind == 'count':
        monkeypatch.setattr(snapshot, 'MAX_SNAPSHOT_ENTRIES', 1)
        (src / 'b').write_bytes(b'x')
        message = 'entry count'
    else:
        monkeypatch.setattr(snapshot, 'MAX_SNAPSHOT_BYTES', 3)
        message = 'byte cap'
    with pytest.raises(SnapshotError, match=message): snapshot.tree_digest(src)
    with pytest.raises(SnapshotError, match=message): create_snapshot(src, tmp_path / 'snaps')
    assert not (tmp_path / 'snaps').exists()
