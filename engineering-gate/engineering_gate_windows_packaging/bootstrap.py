"""Disposable SYSTEM scheduled task runner and SYSTEM-side provisioning helper."""
from __future__ import annotations
import json, os, subprocess, sys, time, uuid

SYSTEM = "S-1-5-18"
LOCAL_SERVICE = "S-1-5-19"

HELPER = r'''import json, sys, traceback
from pathlib import Path
root=Path(sys.argv[1]); marker=Path(sys.argv[2]); mode=sys.argv[3]
result={"ok":False,"mode":mode}
if mode in ("cleanup", "check"):
 try:
  targets=[Path(x) for x in sys.argv[4:]]
  if mode == "cleanup":
   import shutil
   for d in targets:
    if d.exists():
     shutil.rmtree(d)
   result.update(ok=all(not d.exists() for d in targets),removed=[str(x) for x in targets])
  else:
   result.update(ok=True,exists={str(x): x.exists() for x in targets})
 except Exception as e:
  result.update(error=type(e).__name__+": "+str(e),trace=traceback.format_exc()[-3000:])
 marker.write_text(json.dumps(result,sort_keys=True),encoding="utf-8")
 raise SystemExit(0)
try:
 from engineering_gate_platform.windows import WindowsAuthorityPlatform
 try:
     from engineering_gate_daemon.config import config_payload, load_config
 except ImportError:
     from ..engineering_gate_daemon.config import config_payload, load_config
 try:
     from engineering_gate_daemon.paths import DaemonPaths
 except ImportError:
     from ..engineering_gate_daemon.paths import DaemonPaths
 p=WindowsAuthorityPlatform(); ident=p.current_identity()
 if mode in ("provision", "inspect"):
  data=Path(sys.argv[4]); run=Path(sys.argv[5]); approvers=json.loads(sys.argv[6]); builders=json.loads(sys.argv[7]); oversight=json.loads(sys.argv[8]); preserve=sys.argv[9]=="1"
  if mode=="provision":
   for d in (data,run):
    p.ensure_private_dir(d,identity=ident,mode=0o700)
   paths=DaemonPaths(data,run)
   if paths.config.exists() or paths.config.is_symlink():
    if not preserve: raise RuntimeError("existing daemon config requires explicit allow-existing-config")
    load_config(paths)
   else:
    cfg=config_payload(approver_uids=approvers,builder_uids=builders,oversight_uids=oversight)
    p.create_private_file(paths.config,(json.dumps(cfg,sort_keys=True,indent=2)+"\n").encode(),identity=ident,mode=0o600)
   result.update(ok=True,config=str(paths.config))
  else:
   paths=DaemonPaths(data,run)
   p.validate_private_dir(data,identity=ident,mode=0o700); p.validate_private_dir(run,identity=ident,mode=0o700)
   cfg=load_config(paths)
   checked=[]
   for item in data.iterdir():
    if item.name in ("daemon-config.json","daemon-private.pem","daemon-public.pem") and item.exists():
     p.validate_private_file(item,identity=ident,mode=0o600 if item.name!="daemon-public.pem" else 0o644); checked.append(item.name)
   result.update(ok=True,config_exists=paths.config.exists(),approver_count=len(cfg.approver_uids),checked_files=checked)
   import hashlib, sqlite3
   result["config_sha256"]=hashlib.sha256(paths.config.read_bytes()).hexdigest()
   schemas={}
   for name in ("state","approvals","permits","verification","reviews","operations"):
    dbpath=getattr(paths,name)
    if dbpath.exists():
     db=sqlite3.connect("file:"+str(dbpath)+"?mode=ro",uri=True)
     try:
      row=db.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
      schemas[name]={"schema_version":row[0] if row else None,"integrity_check":db.execute("PRAGMA integrity_check").fetchone()[0]}
     except sqlite3.Error: schemas[name]=None
     finally: db.close()
   result["schema_versions"]=schemas
 elif mode in ("backup", "restore"):
  data=Path(sys.argv[4]); run=Path(sys.argv[5]); paths=DaemonPaths(data,run)
  try:
      from engineering_gate_daemon.backup import backup_state, restore_state
  except ImportError:
      from ..engineering_gate_daemon.backup import backup_state, restore_state
  if mode=="backup":
   target=backup_state(paths); result.update(ok=True,backup_path=str(target),backup_exists=target.is_file())
  else:
   report=restore_state(paths,Path(sys.argv[6])); result.update(ok=True,report=report)
 elif mode=="audit-export":
  import sqlite3
  data=Path(sys.argv[4]); output=Path(sys.argv[5]); output.parent.mkdir(parents=True,exist_ok=True)
  specs={"approvals.sqlite3":{"approval_audit":"*","approval_receipts":"receipt_id,task_id,plan_revision,plan_digest,approval_request_id,approver_uid,approver_gid,policy_version,decision,issued_at,expires_at,consumed_at","policy_waivers":"waiver_id,task_id,plan_revision,plan_digest,approval_request_id,policy_version,risk_level,decision,issued_at,expires_at,consumed_at"},"permits.sqlite3":{"permit_audit":"*"},"reviews.sqlite3":{"review_evidence":"id,cache_key,payload_digest,created_at"},"verification.sqlite3":{"evidence":"id,task_id,revision,plan_digest,accepted,created"},"operations.sqlite3":{"telemetry":"id,task_id,event,created","tasks":"task_id,revision,digest,risk,budget,started,status,reason,corrections,no_progress,review_failures,model_calls,tokens,cost,cancelled,escalation_required,escalation_verified"}}
  exported={}; counts={}
  for filename,tables in specs.items():
   dbpath=data/filename
   if not dbpath.exists(): continue
   db=sqlite3.connect("file:"+str(dbpath)+"?mode=ro",uri=True); db.row_factory=sqlite3.Row
   try:
    for table,columns in tables.items():
     exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone()
     if not exists: continue
     cols="*" if columns=="*" else columns
     rows=[dict(r) for r in db.execute("SELECT "+cols+" FROM \""+table+"\" ORDER BY rowid LIMIT 10000")]
     exported[table]=rows; counts[table]=len(rows)
   finally: db.close()
  payload={"schema":"engineering-gate.audit-export.v1","tables":exported,"counts":counts}
  output.write_text(json.dumps(payload,sort_keys=True,indent=2)+"\n",encoding="utf-8")
  result.update(ok=True,output=str(output),counts=counts)
except Exception as e: result.update(error=type(e).__name__+": "+str(e),trace=traceback.format_exc()[-3000:])
marker.write_text(json.dumps(result,sort_keys=True),encoding="utf-8")
'''


def run_bootstrap(root, mode, *, service_sid=SYSTEM, data_dir=None, socket_dir=None, approvers=(), builders=(), oversight=(), preserve=True, cleanup=(), source=None, output=None):
    if os.name != "nt": raise RuntimeError("SYSTEM bootstrap requires native Windows")
    users = {SYSTEM: "SYSTEM", LOCAL_SERVICE: r"NT AUTHORITY\LocalService"}
    if service_sid not in users: raise ValueError("unsupported Windows service SID")
    root.mkdir(parents=True, exist_ok=True)
    work = root / (".bootstrap-" + uuid.uuid4().hex)
    work.mkdir()
    helper, cmd, marker = work / "helper.py", work / "task.cmd", work / "result.json"
    task = "EngineeringGateW5" + uuid.uuid4().hex[:16]
    try:
        who = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], check=True, capture_output=True, text=True, timeout=10).stdout
        admin_sid = who.strip().strip('"').split('","')[-1].strip('"')
        if not admin_sid.startswith("S-1-"): raise RuntimeError("unable to identify current administrator SID")
        if service_sid != SYSTEM:
            subprocess.run(["icacls", str(root), "/grant", f"*{service_sid}:(OI)(CI)RX", "/T", "/C", "/Q"], check=True, capture_output=True, text=True, timeout=60)
        subprocess.run(["icacls", str(work), "/inheritance:r", "/grant:r", f"*{admin_sid}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", f"*{service_sid}:(OI)(CI)M"], check=True, capture_output=True, text=True, timeout=15)
        helper.write_text(HELPER, encoding="utf-8")
        args = [str(root), str(marker), mode]
        if mode in ("provision", "inspect"):
            args = [str(root), str(marker), mode, str(data_dir), str(socket_dir), json.dumps(list(approvers)), json.dumps(list(builders)), json.dumps(list(oversight)), "1" if preserve else "0"]
        elif mode in ("cleanup", "check"): args += [str(x) for x in cleanup]
        elif mode in ("backup", "restore"): args += [str(data_dir), str(socket_dir)] + ([str(source)] if mode=="restore" else [])
        elif mode == "audit-export": args += [str(data_dir), str(output)]
        command = subprocess.list2cmdline([sys.executable, str(helper), *args])
        cmd.write_text("@echo off\r\n" + command + "\r\n", encoding="utf-8")
        create = ["schtasks", "/Create", "/TN", task, "/SC", "ONCE", "/ST", "23:59", "/SD", "01/01/2030", "/RU", users[service_sid]]
        if service_sid == SYSTEM: create += ["/RL", "HIGHEST"]
        create += ["/F", "/TR", str(cmd)]
        subprocess.run(create, check=True, capture_output=True, text=True, timeout=30)
        subprocess.run(["schtasks", "/Run", "/TN", task], check=True, capture_output=True, text=True, timeout=30)
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            if marker.exists():
                result = json.loads(marker.read_text(encoding="utf-8"))
                if not result.get("ok"): raise RuntimeError("SYSTEM bootstrap failed: " + result.get("error", "unknown error"))
                return result
            time.sleep(.2)
        raise TimeoutError("SYSTEM bootstrap marker timed out")
    finally:
        try:
            subprocess.run(["schtasks", "/Delete", "/TN", task, "/F"], capture_output=True, text=True, timeout=30)
        finally:
            import shutil
            shutil.rmtree(work, ignore_errors=True)
