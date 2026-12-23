"""Real supervisor + separate-UID verification worker Phase 5 integration."""
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))

from engineering_gate_core.models import (
    AcceptanceCriterion, Plan, PlanRevision, RequesterIdentity, Task, TaskID,
    TaskState, TaskStateRecord, VerificationCommand,
)
from engineering_gate_core.workflow import canonical_plan_digest
from engineering_gate_daemon.provision import provision_verifier_identity
from engineering_gate_verification.manifest import build_manifest
from engineering_gate_verification.snapshot import create_snapshot, verify_snapshot
from engineering_gate_verification.supervisor import dispatch, validate_observations


def _state(root, argv):
    cmd = VerificationCommand(tuple(argv), ("c1",), 5, 4096)
    plan = Plan("verify", (), (AcceptanceCriterion("c1", "works", "run check"),),
                ("check",), workspace_root=str(root), verification_commands=(cmd,))
    task = Task(TaskID("phase5-task"), "verify", RequesterIdentity("u"))
    return TaskStateRecord(task, TaskState.APPROVED, PlanRevision(1),
                           (TaskState.INTAKE, TaskState.APPROVED),
                           plan=plan, plan_digest=canonical_plan_digest(plan))


@pytest.mark.skipif(os.geteuid() != 0, reason="Phase 5 worker isolation test requires root")
def test_real_supervisor_worker_snapshot_and_isolation(tmp_path):
    provision_verifier_identity()
    verifier = pwd.getpwnam("engineering-gate-verifier")
    root = Path(tempfile.mkdtemp(prefix="eg-phase5-e2e-"))
    os.chmod(root, 0o755)
    source = root / "source"
    source.mkdir()
    (source / "check.py").write_text("print('EG_TEST:test-1:PASS')\n")
    (source / "network.py").write_text("import socket; socket.create_connection(('1.1.1.1', 80), timeout=2)\n")
    (source / "write_snapshot.py").write_text("open('out.txt', 'w').write('bad')\n")
    (source / "sleep.py").write_text("import os, time; p=os.fork(); os.setsid() if p==0 else None; time.sleep(10)\n")
    (source / "flood.py").write_text("import os; [os.write(1, b'x'*65536) for _ in range(256)]\n")
    secret = root / "daemon-secret.txt"
    secret.write_text("do-not-read")
    os.chmod(secret, 0o600)
    (source / "read_secret.py").write_text(
        f"from pathlib import Path; Path({str(secret)!r}).read_text()\n"
    )
    snap = create_snapshot(source, root / "snapshots")
    for item in [Path(snap["path"]), *Path(snap["path"]).rglob("*")]:
        os.chown(item, -1, verifier.pw_gid, follow_symlinks=False)
        os.chmod(item, 0o550 if item.is_dir() or item.stat().st_mode & 0o111 else 0o440)
    os.chown(root / "snapshots", -1, verifier.pw_gid)
    os.chmod(root / "snapshots", 0o750)
    assert verify_snapshot(snap) == snap["tree_digest"]
    assert (Path(snap["path"]) / "check.py").stat().st_mode & 0o222 == 0
    run_dir = root / "verifier-run"
    run_dir.mkdir()
    os.chown(run_dir, verifier.pw_uid, verifier.pw_gid)
    os.chmod(run_dir, 0o700)
    socket_path = run_dir / "verifier.sock"
    env = dict(os.environ, PYTHONPATH=str(ROOT / "engineering-gate"))
    repo = root / "repo"
    repo.mkdir()
    shutil.copytree(ROOT / "engineering-gate", repo / "engineering-gate")
    env = dict(os.environ, PYTHONPATH=str(repo / "engineering-gate"))
    python = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
    worker = subprocess.Popen(
        [python, "-m", "engineering_gate_verification.cli", "--socket", str(socket_path),
         "--supervisor-uid", str(os.geteuid())],
        env=env, preexec_fn=lambda: (os.setgroups([]), os.setgid(verifier.pw_gid), os.setuid(verifier.pw_uid)),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        for _ in range(200):
            if socket_path.exists():
                break
            if worker.poll() is not None:
                break
            time.sleep(0.025)
        assert socket_path.exists(), worker.stderr.read().decode(errors="replace")
        output = root / "output"
        state = _state(source, ("/usr/bin/python3", "check.py"))
        manifest = build_manifest(state, snap)
        observed = dispatch(socket_path, manifest, snap["path"], output, expected_worker_uid=verifier.pw_uid)
        report = validate_observations(manifest, snap["path"], observed)
        assert report.accepted, report
        assert report.criteria == {"c1": True}

        for argv in (("/usr/bin/python3", "network.py"),
                     ("/usr/bin/python3", "write_snapshot.py"),
                     ("/usr/bin/python3", "read_secret.py"),
                     ("/usr/bin/python3", "sleep.py"),
                     ("/usr/bin/python3", "flood.py")):
            bad_state = _state(source, argv)
            bad_manifest = build_manifest(bad_state, snap)
            observed = dispatch(socket_path, bad_manifest, snap["path"], output, expected_worker_uid=verifier.pw_uid)
            report = validate_observations(bad_manifest, snap["path"], observed)
            assert report.accepted is False, (argv, report)
        assert verify_snapshot(snap) == snap["tree_digest"]
    finally:
        if worker.poll() is None:
            worker.terminate()
            try:
                worker.wait(timeout=5)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait()
        shutil.rmtree(root, ignore_errors=True)
