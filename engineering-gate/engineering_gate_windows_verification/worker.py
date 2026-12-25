"""Native Windows verification worker.

Runs approved python-unittest commands against an immutable snapshot after
validating the manifest, snapshot digest and bundle digests. Each command is
assigned to a Job Object with memory/process/CPU limits, executes under the
worker's AppContainer token, has output capped and supports signed cancellation.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

try:
    from engineering_gate_core.cancellation import verify_cancellation_marker
except ImportError:
    from ..engineering_gate_core.cancellation import verify_cancellation_marker
from .cancellation import verify_cancellation_marker as verify_windows_cancellation_marker
from .adapters import selectors
from .adapters import validate as validate_adapter
from .limits import create_job, assign, terminate, close, query
from .manifest import validate_manifest
from .snapshot import verify_snapshot

JOB_SCHEMA = {'manifest', 'snapshot_path', 'output_path', 'limits'}
OPTIONAL = {'cancellation_marker', 'cancellation_public_key'}
LIMIT_FIELDS = {'memory_bytes', 'active_process_limit', 'cpu_timeout_seconds'}


def _utc():
    return datetime.now(timezone.utc).isoformat()


def _verify_bundle(manifest, snapshot):
    snapshot = Path(snapshot)
    for path, digest in manifest['bundle_files']:
        actual = hashlib.sha256((snapshot / path).read_bytes()).hexdigest()
        if actual != digest:
            raise ValueError('acceptance bundle mismatch')
    for test in manifest['required_tests']:
        for path, digest in test['test_file_digests']:
            actual = hashlib.sha256((snapshot / path).read_bytes()).hexdigest()
            if actual != digest:
                raise ValueError('test file digest mismatch')


def _marker_status(job, manifest):
    marker = job.get('cancellation_marker')
    if not marker:
        return False
    pubkey_path = job.get('cancellation_public_key')
    if not pubkey_path:
        raise PermissionError('signed cancellation public key required')
    key = Path(pubkey_path).read_bytes()
    if len(key) != 32:
        raise ValueError('invalid cancellation public key')
    return verify_windows_cancellation_marker(marker, key, task_id=manifest['task_id'],
                                              plan_revision=manifest['plan_revision'],
                                              plan_digest=manifest['plan_digest'])


def _run_one(test, manifest, snapshot, outdir, limits, job_doc):
    started = _utc()
    job = create_job(memory_bytes=limits['memory_bytes'],
                     active_process_limit=limits['active_process_limit'],
                     cpu_timeout_seconds=min(limits['cpu_timeout_seconds'], test['timeout_seconds']))
    proc = None
    timed = False
    over = False
    cancelled = False
    nonce = uuid.uuid4().hex
    stdout_path = outdir / ('.w3-stdout-' + nonce + '.log')
    stderr_path = outdir / ('.w3-stderr-' + nonce + '.log')
    stdin_path = outdir / ('.w3-stdin-' + nonce + '.dat')
    try:
        if _marker_status(job_doc, manifest):
            return {'test_id': test['test_id'], 'exit_code': None, 'timed_out': False,
                    'output_over_cap': False, 'cancelled': True,
                    'stdout_digest': hashlib.sha256(b'').hexdigest(),
                    'stderr_digest': hashlib.sha256(b'').hexdigest(),
                    'summary': 'cancelled before test start', 'skipped': False,
                    'adapter_evidence': {'adapter': test['adapter'], 'observed_test_ids': [], 'failures': 0,
                                         'skips': 0, 'errors': 1, 'passed': False},
                    'started_at': started, 'completed_at': _utc()}
        runtime_dir = str(Path(sys.executable).parent)
        env = {'SystemRoot': os.environ.get('SystemRoot', r'C:\Windows'),
               'WINDIR': os.environ.get('WINDIR', r'C:\Windows'),
               'PATH': runtime_dir + os.pathsep + r'C:\Windows\System32' + os.pathsep + r'C:\Windows',
               'PYTHONPATH': str(snapshot), 'PYTHONNOUSERSITE': '1', 'PYTHONDONTWRITEBYTECODE': '1',
               'PYTHONIOENCODING': 'utf-8', 'TEMP': str(outdir), 'TMP': str(outdir), 'HOME': str(outdir)}
        stdin_path.write_bytes(b'')
        with open(stdin_path, 'rb') as stdin_f, open(stdout_path, 'wb') as stdout_f, open(stderr_path, 'wb') as stderr_f:
            proc = subprocess.Popen(list(test['argv']), cwd=str(snapshot), env=env,
                                    stdin=stdin_f, stdout=stdout_f, stderr=stderr_f)
            try:
                assign(job, proc._handle)
            except Exception:
                proc.kill(); proc.wait(); raise
            deadline = time.monotonic() + test['timeout_seconds']
            while True:
                if _marker_status(job_doc, manifest):
                    cancelled = True
                    terminate(job)
                    break
                if time.monotonic() > deadline:
                    timed = True
                    terminate(job)
                    break
                total = stdout_path.stat().st_size + stderr_path.stat().st_size
                if total > test['output_cap_bytes']:
                    over = True
                    terminate(job)
                    break
                if proc.poll() is not None:
                    break
                time.sleep(0.05)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                terminate(job)
                proc.kill(); proc.wait(timeout=5)
        stdout_bytes = stdout_path.read_bytes()
        stderr_bytes = stderr_path.read_bytes()
        stdout_state = {'hash': hashlib.sha256(stdout_bytes), 'retained': stdout_bytes[:test['output_cap_bytes']]}
        stderr_state = {'hash': hashlib.sha256(stderr_bytes), 'retained': stderr_bytes[:test['output_cap_bytes']]}
        transcript = bytes(stderr_state['retained']).decode('utf-8', 'replace')
        evidence = validate_adapter(test['adapter'], test['test_id'], test['argv'], transcript)
        summary_bytes = (bytes(stderr_state['retained'] + stdout_state['retained']))[:512]
        summary = summary_bytes.decode('utf-8', 'replace')
        result = {'test_id': test['test_id'], 'exit_code': proc.returncode,
                  'timed_out': timed, 'output_over_cap': over, 'cancelled': cancelled,
                  'stdout_digest': stdout_state['hash'].hexdigest(),
                  'stderr_digest': stderr_state['hash'].hexdigest(),
                  'summary': summary, 'skipped': bool(evidence['skips']),
                  'adapter_evidence': evidence, 'started_at': started, 'completed_at': _utc()}
        result['job_limits'] = query(job)
        return result
    finally:
        if job is not None:
            try:
                close(job)
            except Exception:
                pass
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
            except Exception:
                pass
        for p in (stdout_path, stderr_path, stdin_path):
            try:
                p.unlink()
            except Exception:
                pass


def execute_job(job):
    if type(job) is not dict or not JOB_SCHEMA <= set(job) <= (JOB_SCHEMA | OPTIONAL):
        raise ValueError('invalid job schema')
    limits = job['limits']
    if type(limits) is not dict or set(limits) != LIMIT_FIELDS:
        raise ValueError('invalid limits schema')
    if (type(limits['memory_bytes']) is not int or not 16 * 1024 * 1024 <= limits['memory_bytes'] <= 2 * 1024 ** 3 or
            type(limits['active_process_limit']) is not int or not 1 <= limits['active_process_limit'] <= 32 or
            type(limits['cpu_timeout_seconds']) is not int or not 1 <= limits['cpu_timeout_seconds'] <= 3600):
        raise ValueError('invalid limits values')
    manifest = validate_manifest(job['manifest'])
    snapshot = job['snapshot_path']
    if type(snapshot) is not str or not os.path.isabs(snapshot):
        raise ValueError('snapshot path must be absolute')
    verify_snapshot({'path': snapshot, 'snapshot_id': manifest['snapshot_id'],
                     'tree_digest': manifest['snapshot_tree_digest']})
    _verify_bundle(manifest, snapshot)
    outdir = Path(job['output_path']).parent
    outdir.mkdir(parents=True, exist_ok=True)
    results = []
    for test in manifest['required_tests']:
        if _marker_status(job, manifest):
            results.append(_run_one(test, manifest, snapshot, outdir, limits, job))
            continue
        results.append(_run_one(test, manifest, snapshot, outdir, limits, job))
    verify_snapshot({'path': snapshot, 'snapshot_id': manifest['snapshot_id'],
                     'tree_digest': manifest['snapshot_tree_digest']})
    _verify_bundle(manifest, snapshot)
    return {'manifest_digest': manifest['digest'], 'snapshot_tree_digest': manifest['snapshot_tree_digest'],
            'task_id': manifest['task_id'], 'results': results}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--job', required=True)
    ap.add_argument('--output', required=True)
    args = ap.parse_args(argv)
    output = Path(args.output)
    try:
        with open(args.job, 'r', encoding='utf-8') as f:
            job = json.load(f)
        result = execute_job(job)
        document = {'ok': True, 'result': result}
    except Exception as exc:
        import traceback
        document = {'ok': False, 'error_type': type(exc).__name__, 'error': str(exc)[:300],
                    'traceback': traceback.format_exc()[-2000:]}
    output.write_text(json.dumps(document, sort_keys=True), encoding='utf-8')
    return 0 if document.get('ok') else 1


if __name__ == '__main__':
    raise SystemExit(main())
