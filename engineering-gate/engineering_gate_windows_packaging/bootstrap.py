"""Disposable SYSTEM scheduled task runner and SYSTEM-side provisioning helper."""
from __future__ import annotations
import json, os, subprocess, sys, time, uuid

SYSTEM = "S-1-5-18"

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
 from engineering_gate_daemon.config import config_payload, load_config
 from engineering_gate_daemon.paths import DaemonPaths
 p=WindowsAuthorityPlatform(expected_service_sid="S-1-5-18"); ident=p.configured_service_identity("w5-bootstrap")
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
except Exception as e: result.update(error=type(e).__name__+": "+str(e),trace=traceback.format_exc()[-3000:])
marker.write_text(json.dumps(result,sort_keys=True),encoding="utf-8")
'''


def run_bootstrap(root, mode, *, data_dir=None, socket_dir=None, approvers=(), builders=(), oversight=(), preserve=True, cleanup=()):
    if os.name != "nt": raise RuntimeError("SYSTEM bootstrap requires native Windows")
    root.mkdir(parents=True, exist_ok=True)
    helper = root / ("w5_helper_" + uuid.uuid4().hex + ".py")
    cmd = root / ("w5_task_" + uuid.uuid4().hex + ".cmd")
    marker = root / ("w5_result_" + uuid.uuid4().hex + ".json")
    helper.write_text(HELPER, encoding="utf-8")
    task = "EngineeringGateW5" + uuid.uuid4().hex[:16]
    args = [str(root), str(marker), mode]
    if mode in ("provision", "inspect"):
        args = [str(root), str(marker), mode, str(data_dir), str(socket_dir), json.dumps(list(approvers)), json.dumps(list(builders)), json.dumps(list(oversight)), "1" if preserve else "0"]
    elif mode in ("cleanup", "check"): args += [str(x) for x in cleanup]
    command = subprocess.list2cmdline([sys.executable, str(helper), *args])
    cmd.write_text("@echo off\r\n" + command + "\r\n", encoding="utf-8")
    try:
        subprocess.run(["schtasks", "/Create", "/TN", task, "/SC", "ONCE", "/ST", "23:59", "/SD", "01/01/2030", "/RU", "SYSTEM", "/RL", "HIGHEST", "/F", "/TR", str(cmd)], check=True, capture_output=True, text=True, timeout=30)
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
        subprocess.run(["schtasks", "/Delete", "/TN", task, "/F"], capture_output=True, text=True, timeout=30)
        helper.unlink(missing_ok=True); cmd.unlink(missing_ok=True); marker.unlink(missing_ok=True)
