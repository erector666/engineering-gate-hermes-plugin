#!/usr/bin/env python3
"""Run the complete Engineering Gate lifecycle against the Dave Hermes 1.0.3 reference source.

Each scenario runs in a fresh subprocess with a disposable HERMES_HOME and workspace.
The runner records only observed values; it does not substitute offline signatures for review.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERMES_SOURCE = Path(os.environ.get(
    "HERMES_SOURCE_ROOT",
    "/mnt/c/Users/kango/AppData/Local/hermes/hermes-agent",
))


def _run_case(name: str, body: str) -> dict:
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix=f"eg-lifecycle-{name}-") as tmp:
        base = Path(tmp)
        env = os.environ.copy()
        env.update(
            HERMES_HOME=str(base / "home"),
            WORKSPACE=str(base / "workspace"),
            PLUGIN_PATH=str(ROOT / "engineering-gate"),
            PYTHONPATH=os.pathsep.join((
                str(HERMES_SOURCE),
                str(ROOT / "engineering-gate"),
                str(ROOT / "tests" / "hermes_v103"),
                str(ROOT / "legacy" / "hermes_v0214"),
            )),
        )
        script = "import json, os, sys\n" + body
        result = subprocess.run(
            [sys.executable, "-c", script], env=env, text=True,
            capture_output=True, timeout=120,
        )
        elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
        payload = None
        for line in reversed(result.stdout.splitlines()):
            try:
                payload = json.loads(line)
                break
            except json.JSONDecodeError:
                continue
        return {
            "id": name,
            "status": "passed" if result.returncode == 0 else "failed",
            "exit_code": result.returncode,
            "wall_time_ms": elapsed_ms,
            "details": payload,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }


AUTH = r'''
import stage2_dispatch_harness as sh
h = sh.create_harness()
try:
    state0 = h.fixture.store.load('task-stage2')
    approval0 = state0.approval
    assert state0.state.value == 'approved'
    assert approval0 is not None and approval0.approved is True
    record0 = h.sidecar.find_unique_approved('default', 'task-stage2', state0.approval_request.request_id) if state0.approval_request else None
    # approval is recorded and the approval request is intentionally cleared from current state.
    approved_record = h.sidecar.find_unique_approved('default', 'task-stage2', h.fixture.request.request_id)
    assert approved_record is not None and approved_record['state'] == 'approved' and approved_record['delivered'] is True
    h.set_provider(h.provider)
    out = h.dispatch({'path': 'B', 'content': 'approved bytes'})
    result = json.loads(out)
    assert result.get('gate_owned') is True, (result, getattr(h.adapter, '_last_error', None))
    assert h.native_calls == []
    assert (h.workspace / 'B').read_bytes() == b'approved bytes'
    current = h.fixture.store.load('task-stage2')
    assert current.state.value == 'verifying'
    assert current.verification and all(item.passed for item in current.verification)
    audits = h.fixture.store.list_execution_audits('task-stage2')
    assert len(audits) == 1 and audits[0].target == 'B'
    assert h.fixture.store.get_authorization(audits[0].authorization_id).status.value == 'CONSUMED'
    models = __import__('engineering_gate_core.models', fromlist=['*'])
    workflow = __import__('engineering_gate_core.workflow', fromlist=['*'])
    current = h.fixture.store.transition(
        'task-stage2', workflow.Event.RESULT_REVIEW_PASSED,
        models.ResultReview(models.ReviewVerdict.PASS),
    )
    assert current.state.value == 'handoff'
    current = h.fixture.store.transition(
        'task-stage2', workflow.Event.HANDOFF_RECORDED,
        models.Handoff('verified authorized change', (models.Evidence('handoff-evidence', 'write and verification passed'),)),
    )
    assert current.state.value == 'completed'
    print(json.dumps({
        'approval': {
            'request_id': h.fixture.request.request_id,
            'approved': bool(approval0.approved),
            'sidecar_state': approved_record['state'],
            'delivered': approved_record['delivered'],
        },
        'write': {'result': result, 'path': 'B', 'bytes': len(b'approved bytes')},
        'verification': [{'criterion_id': item.criterion_id, 'passed': bool(item.passed)} for item in current.verification],
        'handoff': {'summary': current.handoff.summary, 'state': current.state.value},
        'audit_count': len(audits),
        'native_write_calls': len(h.native_calls),
    }, sort_keys=True))
finally:
    h.close()
'''

UNAUTHORIZED_SCOPE = r'''
import stage2_dispatch_harness as sh
h = sh.create_harness()
try:
    h.set_provider(h.provider)
    out = h.dispatch({'path': 'C', 'content': 'unauthorized bytes'})
    assert 'Gate blocked write' in out, out
    assert h.native_calls == []
    assert not (h.workspace / 'C').exists()
    current = h.fixture.store.load('task-stage2')
    assert current.state.value == 'approved'
    assert not h.fixture.store.list_execution_audits('task-stage2')
    assert h.provider.used is False
    print(json.dumps({
        'result': out,
        'last_error': getattr(h.adapter, '_last_error', None),
        'native_write_calls': len(h.native_calls),
        'target_created': (h.workspace / 'C').exists(),
        'state': current.state.value,
        'provider_used': bool(h.provider.used),
    }, sort_keys=True))
finally:
    h.close()
'''

MISSING_PROVIDER = r'''
import stage2_dispatch_harness as sh
h = sh.create_harness()
try:
    out = h.dispatch({'path': 'B', 'content': 'missing provider'})
    assert 'Gate blocked write' in out, out
    assert h.native_calls == []
    assert not (h.workspace / 'B').exists()
    current = h.fixture.store.load('task-stage2')
    assert current.state.value == 'approved'
    assert not h.fixture.store.list_execution_audits('task-stage2')
    print(json.dumps({
        'result': out,
        'last_error': getattr(h.adapter, '_last_error', None),
        'native_write_calls': len(h.native_calls),
        'target_created': (h.workspace / 'B').exists(),
        'state': current.state.value,
        'provider_configured': h.adapter._reviewer_verdict_provider is not None,
    }, sort_keys=True))
finally:
    h.close()
'''

VERIFICATION_FAILURE = r'''
import stage2_dispatch_harness as sh
h = sh.create_harness(verify_exit=7, content='verification fails')
try:
    h.set_provider(h.provider)
    out = h.dispatch({'path': 'B', 'content': 'verification fails'})
    result = json.loads(out)
    assert result.get('gate_owned') is True, (result, getattr(h.adapter, '_last_error', None))
    assert result.get('verification') == 'failed', result
    assert result.get('write_committed') is True
    assert h.native_calls == []
    assert (h.workspace / 'B').read_bytes() == b'verification fails'
    current = h.fixture.store.load('task-stage2')
    assert current.state.value == 'verifying'
    assert current.verification and any(not item.passed for item in current.verification)
    print(json.dumps({
        'result': result,
        'verification': [{'criterion_id': item.criterion_id, 'passed': bool(item.passed)} for item in current.verification],
        'state': current.state.value,
        'native_write_calls': len(h.native_calls),
    }, sort_keys=True))
finally:
    h.close()
'''


def main():
    cases = [
        ("authorized_approval_write_verification_handoff", AUTH),
        ("unauthorized_out_of_scope_write", UNAUTHORIZED_SCOPE),
        ("unauthorized_missing_reviewer_provider", MISSING_PROVIDER),
        ("verification_failed_after_committed_write", VERIFICATION_FAILURE),
    ]
    results = [_run_case(name, body) for name, body in cases]
    summary = {
        "benchmark": "engineering-gate-hermes-103-complete-lifecycle",
        "hermes_source_root": str(HERMES_SOURCE),
        "hermes_source_sha": os.environ.get("HERMES_SOURCE_SHA", "0d1146454c1f98757ec420f14ab480c29dc8367e"),
        "hermes_version": os.environ.get("HERMES_VERSION", "1.0.3"),
        "isolated_test_profile": "fresh disposable HERMES_HOME per scenario",
        "python": sys.version,
        "platform": sys.platform,
        "executed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "cases": results,
        "passed": sum(1 for r in results if r["status"] == "passed"),
        "failed": sum(1 for r in results if r["status"] == "failed"),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    raise SystemExit(0 if summary["failed"] == 0 else 1)


if __name__ == "__main__":
    main()
