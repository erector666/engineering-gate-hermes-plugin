#!/usr/bin/env python3
"""Measure deterministic daemon authorization IPC latency on a local Unix socket.

The measured operation is `approval.decide` (deterministic authorization receipt
creation/record) against a real isolated daemon process. Semantic reviewer/model
calls are excluded. This script requires root/Linux, uses temporary service paths,
and cleans up its daemon and temp directory.
"""
from __future__ import annotations

import argparse, json, os, platform, pwd, shutil, subprocess, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "engineering-gate"))
from engineering_gate_daemon.paths import DaemonPaths
from engineering_gate_daemon.provision import provision
from engineering_gate_daemon.ipc import request

SERVICE = pwd.getpwnam("engineering-gate")
NOBODY = pwd.getpwnam("nobody")
PYTHON = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable


def _drop(uid, gid, groups=()):
    def run():
        os.setgroups(list(groups)); os.setgid(gid); os.setuid(uid)
    return run


def _percentile(values, p):
    ordered = sorted(values)
    if not ordered: return None
    index = min(len(ordered) - 1, max(0, int(round((p / 100) * (len(ordered) - 1)))))
    return ordered[index]


def run(samples=50, require_clean=False):
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        raise RuntimeError("requires root on Linux for real service identity IPC")
    status = subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True)
    if require_clean and status.strip():
        raise RuntimeError("INCOMPLETE: working tree is dirty")
    source_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    root = Path(tempfile.mkdtemp(prefix="eg-phase8-ipc-latency-", dir="/dev/shm" if Path("/dev/shm").is_dir() else None))
    os.chmod(root, 0o755)
    paths = DaemonPaths(root / "data")
    proc = None
    try:
        workspace = root / "workspace"; workspace.mkdir(mode=0o755)
        provision(paths, approver_uids=[0], builder_uids=[NOBODY.pw_uid],
                  policy_version="phase8-ipc-latency", required_for=None)
        repo_dir = root / "repo"
        shutil.copytree(ROOT / "engineering-gate", repo_dir / "engineering-gate", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        env = dict(os.environ, PYTHONPATH=str(repo_dir / "engineering-gate"))
        # Seed fresh medium-risk approved tasks with unique requests as the service identity.
        seed = r'''
import json, sys
from engineering_gate_core.models import AcceptanceCriterion, ApprovalRequest, Evidence, NormalizedOperation, OperationKind, Plan, PlanReview, RequesterIdentity, ReviewVerdict, VerificationCommand
from engineering_gate_core.workflow import Event, capture_workspace_identity, new_task
from engineering_gate_core.state_store import StateStore
state_path, workspace, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = StateStore(state_path)
bindings = []
for i in range(count):
    tid = f"ipc-latency-{i:04d}"
    s.create(new_task(tid, "measure approval authorization latency", RequesterIdentity("phase8-bench")))
    s.transition(tid, Event.INSPECTION_RECORDED, __import__("engineering_gate_core.models", fromlist=["InspectionEvidenceRef"]).InspectionEvidenceRef("i", "isolated latency benchmark"))
    s.transition(tid, Event.ANALYSIS_RECORDED, Evidence("a", "isolated latency benchmark"))
    plan = Plan("measure approval authorization latency", (NormalizedOperation(OperationKind.WRITE, "notes/output.txt", "benchmark target"),), (AcceptanceCriterion("c1", "latency task", "no production write"),), ("no write executed",), workspace_root=workspace, workspace_identity=capture_workspace_identity(workspace), verification_commands=(VerificationCommand(("/usr/bin/python3", "-c", "pass"), ("c1",), 5, 4096),))
    s.transition(tid, Event.PLAN_RECORDED, plan)
    s.transition(tid, Event.BLAST_RADIUS_RECORDED, Evidence("b", "one target"))
    s.transition(tid, Event.PLAN_REVIEW_PASSED, PlanReview(ReviewVerdict.APPROVED, ("deterministic",)))
    t = s.load(tid)
    req = ApprovalRequest(tid, t.revision, t.plan_digest, f"phase8-ipc-request-{i}")
    s.transition(tid, Event.APPROVAL_REQUESTED, req)
    t = s.load(tid)
    bindings.append({"task_id": tid, "plan_revision": int(t.revision), "plan_digest": str(t.plan_digest), "approval_request_id": req.request_id})
print(json.dumps(bindings))
'''
        seeded = subprocess.run([PYTHON, "-c", seed, str(paths.state), str(workspace), str(samples)],
                                env=env, preexec_fn=_drop(SERVICE.pw_uid, SERVICE.pw_gid, [SERVICE.pw_gid]),
                                capture_output=True, text=True, timeout=120)
        if seeded.returncode != 0:
            raise RuntimeError("seed failed: " + seeded.stderr[-2000:])
        bindings = json.loads(seeded.stdout)
        proc = subprocess.Popen([PYTHON, "-m", "engineering_gate_daemon.cli", "run",
                                 "--data-dir", str(paths.data_dir), "--socket-dir", str(paths.socket_dir)],
                                env=env, preexec_fn=_drop(SERVICE.pw_uid, SERVICE.pw_gid),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for _ in range(800):
            if paths.runtime_json.exists() or proc.poll() is not None:
                break
            time.sleep(0.025)
        if proc.poll() is not None or not paths.socket.exists():
            raise RuntimeError("daemon failed to start: " + proc.stderr.read().decode(errors="replace")[-2000:])
        health = request(paths.socket, operation="health", payload={}, request_id="phase8-ipc-health")
        latencies = []
        for index, binding in enumerate(bindings):
            payload = {**binding, "decision": "approve"}
            started = time.perf_counter_ns()
            response = request(paths.socket, operation="approval.decide", payload=payload,
                               request_id=f"phase8-ipc-measure-{index}")
            elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
            if response.get("ok") is not True:
                raise RuntimeError(f"approval.decide failed at sample {index}: {response}")
            latencies.append({"sample": index, "latency_ms": elapsed_ms, "task_id": binding["task_id"]})
        values = [row["latency_ms"] for row in latencies]
        return {
            "benchmark": "phase8-daemon-ipc-authorization-latency",
            "operation": "approval.decide (deterministic approval receipt creation/record; semantic model excluded)",
            "transport": "local Unix socket SO_PEERCRED daemon IPC",
            "source_sha": source_sha,
            "source_dirty": bool(status.strip()),
            "host": {"platform": platform.platform(), "python": platform.python_version(), "service_uid": SERVICE.pw_uid},
            "samples_requested": samples,
            "samples_measured": len(latencies),
            "latency_p50_ms": round(_percentile(values, 50), 4),
            "latency_p95_ms": round(_percentile(values, 95), 4),
            "latency_min_ms": round(min(values), 4),
            "latency_max_ms": round(max(values), 4),
            "health": health,
            "raw_samples": latencies,
            "measured": True,
        }
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill(); proc.wait()
        shutil.rmtree(root, ignore_errors=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--samples", type=int, default=50)
    p.add_argument("--require-clean", action="store_true")
    p.add_argument("--output", type=Path)
    a = p.parse_args()
    result = run(a.samples, a.require_clean)
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if a.output:
        a.output.parent.mkdir(parents=True, exist_ok=True); a.output.write_text(encoded)
    print(encoded)


if __name__ == "__main__":
    main()
