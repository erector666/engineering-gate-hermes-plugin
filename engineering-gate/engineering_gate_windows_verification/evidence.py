"""Independent supervisor validation of native verification observations."""
import hashlib
from .adapters import validate as validate_adapter
from .manifest import validate_manifest
from .snapshot import verify_snapshot

RESULT_FIELDS = {'test_id', 'exit_code', 'timed_out', 'output_over_cap', 'cancelled', 'stdout_digest',
                 'stderr_digest', 'summary', 'skipped', 'adapter_evidence', 'started_at', 'completed_at'}


def _hex64(value):
    return type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def validate_evidence(manifest, snapshot_path, observed):
    try:
        validate_manifest(manifest)
    except Exception as exc:
        return {'accepted': False, 'reason': 'invalid manifest: ' + str(exc)[:160], 'criteria': {}}
    try:
        verify_snapshot({'path': snapshot_path, 'snapshot_id': manifest['snapshot_id'],
                         'tree_digest': manifest['snapshot_tree_digest']})
    except Exception:
        return {'accepted': False, 'reason': 'snapshot changed', 'criteria': {}}
    if type(observed) is not dict or set(observed) != {'manifest_digest', 'snapshot_tree_digest', 'task_id', 'results'}:
        return {'accepted': False, 'reason': 'invalid observation schema', 'criteria': {}}
    if (observed['manifest_digest'] != manifest['digest'] or
            observed['snapshot_tree_digest'] != manifest['snapshot_tree_digest'] or
            observed['task_id'] != manifest['task_id']):
        return {'accepted': False, 'reason': 'job binding mismatch', 'criteria': {}}
    results = observed['results']
    if type(results) is not list:
        return {'accepted': False, 'reason': 'results must be a list', 'criteria': {}}
    by = {}
    for result in results:
        if type(result) is not dict:
            return {'accepted': False, 'reason': 'invalid result', 'criteria': {}}
        tid = result.get('test_id')
        if tid in by or tid not in {t['test_id'] for t in manifest['required_tests']}:
            return {'accepted': False, 'reason': 'duplicate or unknown test', 'criteria': {}}
        by[tid] = result
    criteria = {c[0]: True for c in manifest['acceptance_criteria']}
    for test in manifest['required_tests']:
        result = by.get(test['test_id'])
        if result is None:
            for c in test['criterion_ids']:
                criteria[c] = False
            continue
        ev = result.get('adapter_evidence', {})
        ids = ev.get('observed_test_ids', []) if type(ev) is dict else []
        expected = set(test['required_test_ids'])
        passed = bool(result.get('test_id') == test['test_id'] and result.get('exit_code') == 0 and
                      result.get('timed_out') is False and result.get('cancelled') is False and
                      result.get('output_over_cap') is False and result.get('skipped') is False and
                      type(ev) is dict and ev.get('adapter') == test['adapter'] and ev.get('passed') is True and
                      expected and expected <= set(ev.get('matched_selectors', [])) and ids and
                      ev.get('failures') == 0 and ev.get('skips') == 0 and ev.get('errors') == 0)
        if not _hex64(result.get('stdout_digest')) or not _hex64(result.get('stderr_digest')):
            passed = False
        if len(str(result.get('summary', '')).encode('utf-8')) > 512:
            passed = False
        for c in test['criterion_ids']:
            criteria[c] = criteria[c] and passed
    if len(by) != len(manifest['required_tests']) or any(not v for v in criteria.values()):
        return {'accepted': False, 'reason': 'incomplete or failed required observation', 'criteria': criteria}
    return {'accepted': True, 'reason': 'accepted', 'criteria': criteria}
