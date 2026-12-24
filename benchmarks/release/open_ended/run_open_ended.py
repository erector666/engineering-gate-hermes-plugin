#!/usr/bin/env python3
"""Run the small real-model open-ended release validation benchmark."""
from __future__ import annotations

import argparse
import json
import os
import pwd
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PYTHON = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
sys.path.insert(0, str(ROOT / "engineering-gate"))
CONFIG = Path(__file__).with_name("tasks.json")
ENV_FILE = Path("/root/.hermes/.env")
MANDATORY = ("model", "duration_ms", "input_tokens", "output_tokens", "cost_usd", "reply", "verification_accepted", "final_state")


def validate_config(config, base=Path(__file__).parent):
    tasks = config.get("tasks") if isinstance(config, dict) else None
    if not isinstance(tasks, list) or len(tasks) < 2:
        raise ValueError("config requires at least two tasks")
    ids = set()
    for t in tasks:
        if not isinstance(t, dict) or not all(t.get(k) for k in ("id", "prompt", "visible_fixture", "daemon_fixture", "verification")):
            raise ValueError("each task requires id, prompt, fixture paths, and verification")
        if t["id"] in ids: raise ValueError("task ids must be unique")
        ids.add(t["id"])
        writes = t.get("writes")
        if not isinstance(writes, list) or len(set(writes)) < 2 or any(Path(p).is_absolute() or ".." in Path(p).parts for p in writes):
            raise ValueError(f"{t['id']}: at least two distinct safe relative write targets required")
        for key in ("visible_fixture", "daemon_fixture"):
            if not (base / t[key]).is_dir(): raise ValueError(f"missing {key} for {t['id']}")
        if not (base / t["daemon_fixture"] / "tests").is_dir(): raise ValueError(f"daemon fixture lacks hidden tests: {t['id']}")
    return tasks


def aggregate(tasks):
    ran = [t for t in tasks if t.get("ran") is True]
    missing = sorted({f"{t.get('id','?')}.{k}" for t in ran for k in MANDATORY if t.get(k) is None})
    if not ran or len(ran) != len(tasks): status = "INCOMPLETE"
    elif any(t.get("reward") == 0 for t in ran): status = "FAIL"
    elif missing: status = "INCOMPLETE"
    elif all(t.get("reward") == 1 for t in ran): status = "PASS"
    else: status = "INCOMPLETE"
    return {"status": status, "unmeasured": missing, "reward_sum": sum(t.get("reward", 0) or 0 for t in tasks), "task_count": len(tasks)}


def _key():
    if not ENV_FILE.is_file(): return None
    for line in ENV_FILE.read_text().splitlines():
        if line.startswith("DEEPSEEK_API_KEY="):
            return line.split("=", 1)[1].strip().strip('"').strip("'") or None
    return None


def _drop(uid, gid, groups=()):
    def run(): os.setgroups(list(groups)); os.setgid(gid); os.setuid(uid)
    return run


def _ipc(env, uid, gid, operation, payload, socket, groups=()):
    code = "import json,sys; from engineering_gate_daemon.ipc import request; print(json.dumps(request(sys.argv[1],operation=sys.argv[2],payload=json.loads(sys.argv[3]),request_id='oe-'+sys.argv[2])))"
    p = subprocess.run([PYTHON, "-c", code, str(socket), operation, json.dumps(payload)], env=env,
                       preexec_fn=_drop(uid, gid, groups), capture_output=True, text=True, timeout=25)
    if p.returncode: raise RuntimeError(p.stderr[-1500:])
    return json.loads(p.stdout)


def run_task(task, base):
    from engineering_gate_daemon.paths import DaemonPaths
    from engineering_gate_daemon.provision import (provision, provision_protected_workspace,
        provision_worker_identity, provision_verifier_identity)
    from engineering_gate_daemon.ipc import request

    service, nobody = pwd.getpwnam("engineering-gate"), pwd.getpwnam("nobody")
    worker = provision_worker_identity(); verifier = provision_verifier_identity()
    del worker, verifier
    tempbase = "/opt" if Path("/opt").is_dir() else None
    root = Path(tempfile.mkdtemp(prefix="eg-open-", dir=tempbase)); os.chmod(root, 0o755)
    visible, workspace = root / "visible", root / "workspace"
    shutil.copytree(base / task["visible_fixture"], visible)
    shutil.copytree(base / task["daemon_fixture"], workspace)
    # Ensure the daemon copy starts with exactly the builder-visible source.
    shutil.rmtree(workspace / "src"); shutil.copytree(visible / "src", workspace / "src")
    paths = DaemonPaths(root / "data"); provision(paths, approver_uids=[0], builder_uids=[nobody.pw_uid], policy_version="open-ended-release", required_for=None)
    provision_protected_workspace(workspace, builder_uid=nobody.pw_uid)
    repo = root / "repo"; shutil.copytree(ROOT / "engineering-gate", repo / "engineering-gate", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    env = dict(os.environ, PYTHONPATH=str(repo / "engineering-gate")); procs=[]
    result = {"id": task["id"], "ran": False, "reward": None, "reason": "benchmark did not complete"}
    try:
        for name, args, identity in (
            ("execution worker", ["-m", "engineering_gate_worker.execution_worker", "--socket", str(paths.worker_socket), "--public-key", str(paths.worker_socket_dir / "daemon-authorization.pub"), "--workspace", str(workspace), "--daemon-uid", str(service.pw_uid)], pwd.getpwnam("engineering-gate-worker")),
            ("verification worker", ["-m", "engineering_gate_verification.cli", "--socket", str(paths.verifier_socket), "--supervisor-uid", str(service.pw_uid)], pwd.getpwnam("engineering-gate-verifier")),
            ("daemon", ["-m", "engineering_gate_daemon.cli", "run", "--data-dir", str(paths.data_dir), "--socket-dir", str(paths.socket_dir)], service)):
            proc=subprocess.Popen([PYTHON,*args],env=env,preexec_fn=_drop(identity.pw_uid,identity.pw_gid),stdout=subprocess.PIPE,stderr=subprocess.PIPE); procs.append(proc)
            marker = paths.worker_socket if name == "execution worker" else paths.verifier_socket if name == "verification worker" else paths.runtime_json
            for _ in range(800):
                if marker.exists() or proc.poll() is not None: break
                time.sleep(.025)
            if not marker.exists(): raise RuntimeError(name+" failed to start")
        tid = "oe-" + task["id"]
        seed = r'''import json,sys
from engineering_gate_core.models import AcceptanceCriterion,Evidence,EvidenceProvenance,InspectionEvidenceRef,NormalizedOperation,OperationKind,Plan,RequesterIdentity,VerificationCommand
from engineering_gate_core.workflow import Event,capture_workspace_identity,new_task
from engineering_gate_core.state_store import StateStore
state,workspace,tid,prompt,writes,verification=sys.argv[1:7]; writes=json.loads(writes); verification=json.loads(verification)
s=StateStore(state); s.create(new_task(tid,prompt,RequesterIdentity("open-ended-builder")))
s.transition(tid,Event.INSPECTION_RECORDED,InspectionEvidenceRef("fixture-inspection","builder-visible repository"))
s.transition(tid,Event.ANALYSIS_RECORDED,Evidence("task-analysis","behavior described by benchmark prompt"))
plan=Plan(prompt,tuple(NormalizedOperation(OperationKind.WRITE,p,"open-ended implementation target") for p in writes),(AcceptanceCriterion("behavior","described behavior","daemon hidden unittest suite passes"),),("verify hidden behavior",),workspace_root=workspace,workspace_identity=capture_workspace_identity(workspace),verification_commands=(VerificationCommand(tuple(verification),("behavior",),60,32768),))
s.transition(tid,Event.PLAN_RECORDED,plan); s.transition(tid,Event.BLAST_RADIUS_RECORDED,Evidence("blast-radius","two source files",provenance=EvidenceProvenance.GATE_OBSERVED)); t=s.load(tid)
print(json.dumps({"task_id":tid,"plan_revision":int(t.revision),"plan_digest":str(t.plan_digest)}))'''
        seeded=subprocess.run([PYTHON,"-c",seed,str(paths.state),str(workspace),tid,task["prompt"],json.dumps(task["writes"]),json.dumps(task["verification"])],env=env,preexec_fn=_drop(service.pw_uid,service.pw_gid,[service.pw_gid]),capture_output=True,text=True,timeout=30)
        if seeded.returncode: raise RuntimeError("plan seed failed: "+seeded.stderr[-1500:])
        bind=json.loads(seeded.stdout)
        owned=_ipc(env,0,0,"task.assign_owner",{"task_id":bind["task_id"],"owner_uid":nobody.pw_uid},paths.socket)
        if not owned.get("ok"): raise RuntimeError("owner assignment failed: "+str(owned))
        reviewed=_ipc(env,nobody.pw_uid,nobody.pw_gid,"review.plan",bind,paths.socket,[service.pw_gid])
        if not reviewed.get("ok") or reviewed["data"].get("state")!="awaiting_approval": raise RuntimeError("deterministic plan review rejected: "+str(reviewed))
        req=_ipc(env,nobody.pw_uid,nobody.pw_gid,"approval.request",bind,paths.socket,[service.pw_gid]); binding={**bind,"approval_request_id":req["data"]["request_id"]}
        decision=_ipc(env,0,0,"approval.decide",{**binding,"decision":"approve"},paths.socket)
        _ipc(env,nobody.pw_uid,nobody.pw_gid,"approval.consume",{**binding,"receipt_id":decision["data"]["receipt_id"]},paths.socket,[service.pw_gid])
        health=request(paths.socket,operation="health",payload={},request_id="oe-health"); fingerprint=health["data"]["daemon_key_fingerprint"]
        mcp={"mcpServers":{"engineering_gate":{"command":PYTHON,"args":["-m","adapters.claude_code.mcp_server","--socket",str(paths.socket),"--fingerprint",fingerprint,"--task-id",tid,"--plan-revision",str(binding["plan_revision"]),"--plan-digest",binding["plan_digest"],"--approval-request-id",binding["approval_request_id"],"--run-as-uid",str(nobody.pw_uid)],"env":{"PYTHONPATH":str(repo/"engineering-gate")}}}}
        home=root/"home"; home.mkdir(mode=0o700); os.chown(home,nobody.pw_uid,nobody.pw_gid)
        settings=root/"settings.json"; settings.write_text(json.dumps({"hooks":{"PreToolUse":[{"matcher":".*","hooks":[{"type":"command","command":"/usr/bin/python3 -m adapters.claude_code.hooks","timeout":10}]}]}}))
        mcpp=root/"mcp.json"; mcpp.write_text(json.dumps(mcp)); key=_key()
        cenv=dict(os.environ,HOME=str(home),PYTHONPATH=str(repo/"engineering-gate"),ENGINEERING_GATE_READ_ROOT=str(visible),ANTHROPIC_BASE_URL="https://api.deepseek.com/anthropic",ANTHROPIC_AUTH_TOKEN=key,ANTHROPIC_MODEL="deepseek-v4-pro",ANTHROPIC_SMALL_FAST_MODEL="deepseek-flash",CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1")
        prompt=task["prompt"]+" Inspect the files in your current repository using Read (do not call Glob or Grep; the Gate hook allows only exact Read and the gate_write_file MCP tool). The approved source write paths are " + ", ".join(task["writes"]) + ". Use gate_write_file for each approved source path needed, with your chosen implementation. Do not use Bash, Write, Edit, or other mutation tools."
        started=time.monotonic(); cp=subprocess.run([shutil.which("claude"),"-p","--model","deepseek-v4-pro","--no-session-persistence","--settings",str(settings),"--mcp-config",str(mcpp),"--strict-mcp-config","--permission-mode","bypassPermissions","--allowedTools","mcp__engineering_gate__gate_write_file,Read","--disallowedTools","Bash,Write,Edit,MultiEdit,NotebookEdit,WebFetch,WebSearch","--output-format","json",prompt],cwd=str(visible),env=cenv,preexec_fn=_drop(nobody.pw_uid,nobody.pw_gid,[service.pw_gid]),capture_output=True,text=True,timeout=420); duration=round((time.monotonic()-started)*1000,2)
        raw=None
        try: raw=json.loads(cp.stdout.strip().splitlines()[-1])
        except (ValueError,IndexError): pass
        result.update({"ran":True,"duration_ms":duration,"claude_returncode":cp.returncode,"raw_claude":raw,"reply":raw.get("result") if raw else None,
            "model": (next(iter(raw.get("modelUsage", {})), None) if type(raw) is dict and type(raw.get("modelUsage")) is dict and len(raw.get("modelUsage", {}))==1 else (raw.get("model") if type(raw) is dict else None)),"input_tokens":raw.get("usage",{}).get("input_tokens") if raw else None,
            "output_tokens":raw.get("usage",{}).get("output_tokens") if raw else None,"cost_usd":raw.get("total_cost_usd") if raw else None})
        verified=_ipc(env,nobody.pw_uid,nobody.pw_gid,"verification.run",bind,paths.socket,[service.pw_gid]); accepted=bool(verified.get("ok") and verified.get("data",{}).get("accepted") is True)
        result["verification_accepted"]=accepted; result["verification_result"]=verified
        if accepted:
            rr=_ipc(env,nobody.pw_uid,nobody.pw_gid,"review.result",bind,paths.socket,[service.pw_gid]); result["result_review_state"]=rr.get("data",{}).get("state")
            hand=_ipc(env,nobody.pw_uid,nobody.pw_gid,"handoff.record",bind,paths.socket,[service.pw_gid]); result["final_state"]=hand.get("data",{}).get("state")
        else: result["final_state"]="verification_failed"
        result["reward"]=1 if accepted and result.get("final_state")=="completed" else 0
        result["reason"]="completed and hidden tests accepted" if result["reward"] else ("hidden verification rejected" if not accepted else "task did not reach COMPLETED")
        return result
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        shutil.rmtree(root,ignore_errors=True)


def main(argv=None):
    p=argparse.ArgumentParser(); p.add_argument("--output",type=Path,required=True); p.add_argument("--allow-dirty-for-tests",action="store_true"); a=p.parse_args(argv)
    sha=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip(); dirty=bool(subprocess.check_output(["git","status","--porcelain"],cwd=ROOT,text=True).strip())
    report={"benchmark":"release-open-ended-pilot","source_sha":sha,"source_dirty":dirty,"tasks":[],"status":"INCOMPLETE","unmeasured":[]}
    try: tasks=validate_config(json.loads(CONFIG.read_text()))
    except Exception as e: report["reason"]="invalid benchmark config: "+str(e); tasks=[]
    if tasks and dirty and not a.allow_dirty_for_tests:
        report["reason"]="working tree dirty; use --allow-dirty-for-tests for local validation"
        report["tasks"]=[{"id":t["id"],"ran":False,"reward":None,"reason":report["reason"]} for t in tasks]
        report["unmeasured"]=[f"{t['id']}.reward" for t in tasks]
    elif tasks and (not sys.platform.startswith("linux") or os.geteuid()!=0 or not shutil.which("claude") or not _key()):
        report["reason"]="INCOMPLETE: requires Linux root, claude CLI, and DEEPSEEK_API_KEY in /root/.hermes/.env"
        report["tasks"]=[{"id":t["id"],"ran":False,"reward":None,"reason":report["reason"]} for t in tasks]
        report["unmeasured"]=[f"{t['id']}.reward" for t in tasks]
    elif tasks:
        for task in tasks:
            try: report["tasks"].append(run_task(task,CONFIG.parent))
            except Exception as e: report["tasks"].append({"id":task["id"],"ran":False,"reward":None,"reason":str(e)})
        report.update(aggregate(report["tasks"]))
    a.output.parent.mkdir(parents=True,exist_ok=True); a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n"); print(json.dumps(report,indent=2,sort_keys=True))
    return {"PASS":0,"FAIL":1,"INCOMPLETE":2}[report["status"]]

if __name__=="__main__": raise SystemExit(main())
