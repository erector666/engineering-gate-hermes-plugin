from __future__ import annotations
import hashlib, json, os, re, shutil, stat, subprocess, tempfile
from pathlib import Path
from .manifests import load_manifests

ROOT=Path(__file__).resolve().parents[2]
UNIT_NAMES=("engineering-gate-daemon","engineering-gate-worker","engineering-gate-verifier","engineering-gate-reviewer")
VERSION_RE=re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\Z")
SCHEMAS={"state":5,"operations":2,"reviews":1,"approvals":1,"permits":1,"verification":1}

def _version(v):
    if not isinstance(v,str) or not VERSION_RE.fullmatch(v): raise ValueError("invalid semantic version")
    return v
def _check_path(path, *, directory=None, owner=None, mode=True):
    p=Path(path); s=p.lstat()
    if stat.S_ISLNK(s.st_mode) or (directory is True and not stat.S_ISDIR(s.st_mode)) or (directory is False and not stat.S_ISREG(s.st_mode)): raise ValueError(f"unsafe path: {p}")
    if owner is not None and s.st_uid not in owner: raise PermissionError(f"wrong owner: {p}")
    if mode and stat.S_IMODE(s.st_mode)&0o022: raise PermissionError(f"writable by group/world: {p}")
    return s
def _canonical_prefix(prefix):
    p=Path(prefix)
    if not p.is_absolute(): raise ValueError("prefix must be absolute")
    cur=Path(p.anchor)
    for part in p.parts[1:]:
        cur/=part
        if cur.exists() or cur.is_symlink(): _check_path(cur,directory=True,owner=None,mode=False)
    return p
def _atomic_symlink(target,link):
    link=Path(link); tmp=link.with_name("."+link.name+"."+next(tempfile._get_candidate_names()))
    os.symlink(os.path.relpath(target,link.parent),tmp); os.replace(tmp,link)
def _safe_copytree(src,dst):
    src,dst=Path(src),Path(dst)
    dst.mkdir(mode=0o755)
    for item in sorted(src.iterdir(),key=lambda p:p.name):
        st=item.lstat()
        if stat.S_ISLNK(st.st_mode): raise ValueError(f"symlink in source: {item}")
        out=dst/item.name
        if stat.S_ISDIR(st.st_mode): _safe_copytree(item,out); os.chmod(out,0o755)
        elif stat.S_ISREG(st.st_mode):
            with item.open("rb") as r, out.open("xb") as w: shutil.copyfileobj(r,w)
            os.chmod(out,0o644)
        else: raise ValueError(f"special file in source: {item}")
def _entry(path,root):
    st=path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid not in {0,os.geteuid()} or stat.S_IMODE(st.st_mode)&0o022: raise ValueError(f"unsafe release file: {path}")
    return {"path":path.relative_to(root).as_posix(),"sha256":hashlib.sha256(path.read_bytes()).hexdigest(),"mode":oct(stat.S_IMODE(st.st_mode)),"owner":st.st_uid}
def _unit(user,module,release,data_dir,*,name,unit_prefix="engineering-gate",socket_dir=None):
    if name.endswith("daemon"): command=f"/usr/bin/python3 -m {module} run --data-dir {data_dir}"
    elif name.endswith("worker"): command=f"/usr/bin/python3 -m {module} --socket ${{EG_WORKER_SOCKET}} --public-key ${{EG_DAEMON_PUBLIC_KEY}} --workspace ${{EG_WORKSPACE}} --daemon-uid ${{EG_DAEMON_UID}}"
    elif name.endswith("verifier"): command=f"/usr/bin/python3 -m {module} --socket ${{EG_VERIFIER_SOCKET}} --supervisor-uid ${{EG_SUPERVISOR_UID}}"
    else: command=f"/usr/bin/python3 -m {module} --socket ${{EG_REVIEWER_SOCKET}} --daemon-uid ${{EG_DAEMON_UID}} --socket-gid ${{EG_GATE_GID}} --identity ${{EG_REVIEWER_IDENTITY_FILE}} --private-key-file ${{EG_REVIEWER_PRIVATE_KEY_FILE}} --backend-config ${{EG_REVIEWER_BACKEND_CONFIG}}"
    extras={"daemon":"/var/lib/engineering-gate-run","worker":"/var/lib/engineering-gate-worker-run","verifier":"/var/lib/engineering-gate-verifier-run","reviewer":"/var/lib/engineering-gate-reviewer-run"}; kind=name.removeprefix(unit_prefix+"-")
    parent=Path(data_dir).parent
    if kind == "daemon":
        extra_paths=f"{socket_dir or (parent/'engineering-gate-run')} {parent/'engineering-gate-worker-run'} {parent/'engineering-gate-verifier-run'} {parent/'engineering-gate-snapshots'}"
    elif kind == "worker": extra_paths=str(parent/'engineering-gate-worker-run')
    elif kind == "verifier": extra_paths=str(parent/'engineering-gate-verifier-run')
    else: extra_paths=str(parent/'engineering-gate-reviewer-run')
    template=(ROOT/"packaging/templates/systemd.service.in").read_text()
    vals={"component":module,"user":user,"data_dir":data_dir,"extra_write_paths":extra_paths,"release":release,"release_version":Path(release).name,"environment_file":"" if kind=="daemon" else f"EnvironmentFile=/etc/{unit_prefix}/{kind}.env\n","command":command,"unit_prefix":unit_prefix}
    for k,v in vals.items(): template=template.replace("{{"+k+"}}",str(v))
    if "{{" in template: raise ValueError("unresolved unit template")
    return template
def _units(release,data_dir,unit_prefix="engineering-gate",socket_dir=None):
    specs={"daemon":("engineering-gate","engineering_gate_daemon.cli"),"worker":("engineering-gate-worker","engineering_gate_worker.execution_worker"),"verifier":("engineering-gate-verifier","engineering_gate_verification.cli"),"reviewer":("engineering-gate-reviewer","reviewer_service.milestone_service")}
    result={}
    for kind,(user,module) in specs.items():
        name=f"{unit_prefix}-{kind}"; content=_unit(user,module,release,data_dir,name=name,unit_prefix=unit_prefix,socket_dir=socket_dir)
        if f"WorkingDirectory={release}" not in content or f"PYTHONPATH={release}/engineering-gate" not in content or f"Environment=EG_RELEASE_VERSION={Path(release).name}" not in content: raise ValueError("unsafe generated unit")
        result[name]=content
    return result
def _write_unit(path,content):
    path=Path(path); fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),0o644)
    try: os.write(fd,content.encode()); os.fchown(fd,0,0); os.fchmod(fd,0o644)
    finally: os.close(fd)
def _system_apply(units,systemd_dir,action,runner=None):
    d=Path(systemd_dir); _check_path(d,directory=True,owner={0})
    for name,content in units.items():
        p=d/(name+".service")
        if p.exists() or p.is_symlink():
            st=_check_path(p,directory=False,owner={0})
            if stat.S_IMODE(st.st_mode)!=0o644: raise PermissionError(f"unsafe unit mode: {p}")
            tmp=d/("."+p.name+".new"); fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),0o644)
            try: os.write(fd,content.encode()); os.fchown(fd,0,0); os.fchmod(fd,0o644)
            finally: os.close(fd)
            os.replace(tmp,p)
        else: _write_unit(p,content)
    run=runner or (lambda args: subprocess.run(args,check=True,capture_output=True,text=True))
    run(["systemctl","daemon-reload"])
    for name in units:
        if action in ("reload-only",):
            continue
        if action == "start-daemon":
            if name.endswith("daemon"): run(["systemctl","start",name+".service"])
        else:
            run(["systemctl",action,name+".service"])
    return [x+".service" for x in units]
def install(prefix,version="1.0.0",*,manifests=None,apply_system=False,_switch=True,systemd_dir="/etc/systemd/system",data_dir="/var/lib/engineering-gate",socket_dir="/var/lib/engineering-gate-run",unit_prefix="engineering-gate",systemctl=None,approver_uids=(),builder_uids=(),oversight_uids=(),policy_version="missing-policy-v0",required_for=None,approval_ttl_seconds=300):
    version=_version(version); prefix=_canonical_prefix(prefix)
    if apply_system and os.geteuid()!=0: raise PermissionError("--apply-system requires root")
    manifests=Path(manifests) if manifests else ROOT/"packaging/manifests"; load_manifests(manifests)
    prefix.mkdir(parents=True,exist_ok=True,mode=0o755)
    releases=prefix/"releases"
    if not releases.exists(): releases.mkdir(mode=0o755)
    _check_path(prefix,directory=True,owner={0,os.geteuid()}); _check_path(releases,directory=True,owner={0,os.geteuid()})
    release=releases/version
    if release.exists() or release.is_symlink(): raise FileExistsError(release)
    release.mkdir(mode=0o755) # atomic mkdir: an existing symlink cannot be followed
    try:
        _safe_copytree(ROOT/"engineering-gate",release/"engineering-gate")
        _safe_copytree(manifests,release/"manifests"); (release/"packaging").mkdir(mode=0o755); _safe_copytree(ROOT/"packaging/templates",release/"packaging/templates")
        units=_units(release,data_dir,unit_prefix,socket_dir)
        entries=[_entry(p,release) for p in sorted(release.rglob("*")) if p.is_file()]
        for name,content in units.items():
            p=release/(name+".service"); p.write_text(content); os.chmod(p,0o644); entries.append(_entry(p,release))
        owned={"schema_version":1,"version":version,"state_schemas":SCHEMAS,"files":sorted(entries,key=lambda x:x["path"])}
        (release/"install-manifest.json").write_text(json.dumps(owned,sort_keys=True,indent=2)+"\n"); os.chmod(release/"install-manifest.json",0o644)
        if apply_system:
            try:
                from engineering_gate_daemon.paths import DaemonPaths
            except ImportError:
                from ..engineering_gate_daemon.paths import DaemonPaths
            try:
                from engineering_gate_daemon.provision import provision
            except ImportError:
                from ..engineering_gate_daemon.provision import provision
            paths=DaemonPaths(Path(data_dir),Path(socket_dir))
            existing=paths.config.exists() or paths.daemon_private_key.exists()
            provision(paths,approver_uids=approver_uids,builder_uids=builder_uids,oversight_uids=oversight_uids,policy_version=policy_version,required_for=required_for,approval_ttl_seconds=approval_ttl_seconds,preserve_existing=existing)
            _system_apply(units,systemd_dir,"start-daemon",systemctl)
        if _switch: _atomic_symlink(release,prefix/"current")
        return {"release":str(release),"current":str(prefix/"current"),"files":len(entries)}
    except BaseException:
        shutil.rmtree(release,ignore_errors=True); raise
def _owned(release):
    release=Path(release); _check_path(release,directory=True,owner={0,os.geteuid()})
    for p in [release,*release.rglob("*")]:
        s=p.lstat()
        if stat.S_ISLNK(s.st_mode) or not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)) or s.st_uid not in {0,os.geteuid()} or stat.S_IMODE(s.st_mode)&0o022: raise ValueError(f"unsafe release tree: {p}")
    mf=release/"install-manifest.json"; st=_check_path(mf,directory=False,owner={0,os.geteuid()})
    if stat.S_IMODE(st.st_mode)!=0o644: raise ValueError("unsafe install manifest mode")
    m=json.loads(mf.read_text())
    if set(m)!={"schema_version","version","state_schemas","files"} or m["schema_version"]!=1 or _version(m["version"])!=release.name: raise ValueError("invalid install manifest")
    expected={}
    for e in m["files"]:
        rel=e.get("path",""); q=Path(rel)
        if not rel or q.is_absolute() or ".." in q.parts or rel in expected: raise ValueError("invalid manifest path")
        expected[rel]=e
    actual={p.relative_to(release).as_posix() for p in release.rglob("*") if p.is_file() and p!=mf}
    if actual!=set(expected): raise ValueError("release file set mismatch")
    for rel,e in expected.items():
        p=release/rel
        if p.resolve(strict=True).parent!=p.parent.resolve(strict=True): raise ValueError("manifest traversal")
        s=p.lstat()
        if not stat.S_ISREG(s.st_mode) or e.get("owner")!=s.st_uid or oct(stat.S_IMODE(s.st_mode))!=e.get("mode") or hashlib.sha256(p.read_bytes()).hexdigest()!=e.get("sha256"): raise ValueError(f"release integrity failure: {rel}")
    return m
def _live_schemas(data_dir):
    import sqlite3
    result={}
    files={"state":"state.sqlite3","operations":"operations.sqlite3","reviews":"reviews.sqlite3","approvals":"approvals.sqlite3","permits":"permits.sqlite3","verification":"verification.sqlite3"}
    for key,file in files.items():
        p=Path(data_dir)/file
        if p.exists():
            try:
                service_uid=__import__("pwd").getpwnam("engineering-gate").pw_uid
                owners={0,os.geteuid(),service_uid}
            except KeyError:
                owners={0,os.geteuid()}
            _check_path(p,directory=False,owner=owners)
            with sqlite3.connect(f"file:{p}?mode=ro",uri=True) as db:
                if key == "verification":
                    tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                    if not {"frozen","evidence"} <= tables: raise ValueError("verification schema unsupported")
                    result[key]=1
                else:
                    result[key]=int(db.execute("select value from metadata where key='schema_version'").fetchone()[0])
    return result
def _supports(release,data_dir):
    m=_owned(release); live=_live_schemas(data_dir)
    for key,value in live.items():
        if m["state_schemas"].get(key,0)<value: raise ValueError(f"target release does not support live {key} schema {value}")
    return m
def _current(prefix):
    p=Path(prefix)/"current"
    if not p.is_symlink(): raise ValueError("current must be a symlink")
    target=p.resolve(strict=True)
    if target.parent!=(Path(prefix)/"releases").resolve(strict=True): raise ValueError("current escapes releases")
    _owned(target); return target
def _wait_health(socket_dir, expected_version, timeout=60):
    # Bounded startup readiness under concurrent host disk/CPU load.
    import time
    try:
        from engineering_gate_daemon.ipc import request
    except ImportError:
        from ..engineering_gate_daemon.ipc import request
    deadline=time.monotonic()+timeout; last=None
    while time.monotonic()<deadline:
        try:
            h=request(Path(socket_dir)/"gate.sock",operation="health",payload={},request_id="installer-health")
            last=h
            if isinstance(h,dict) and h.get("ok") and isinstance(h.get("data"),dict) and h["data"].get("release_version")==expected_version:
                return h
        except Exception as exc: last=repr(exc)
        time.sleep(0.1)
    raise RuntimeError(f"service health version mismatch/unavailable: {last}")
def upgrade(prefix,version,*,manifests=None,apply_system=False,systemd_dir="/etc/systemd/system",data_dir="/var/lib/engineering-gate",socket_dir="/var/lib/engineering-gate-run",unit_prefix="engineering-gate",systemctl=None,approver_uids=(),builder_uids=(),oversight_uids=(),policy_version="missing-policy-v0",required_for=None,approval_ttl_seconds=300):
    prefix=Path(prefix); old=_current(prefix); oldm=load_manifests(old/"manifests")
    result=install(prefix,version,manifests=manifests,_switch=False,systemd_dir=systemd_dir,data_dir=data_dir,socket_dir=socket_dir,unit_prefix=unit_prefix)
    new=Path(result["release"]); backup=None
    try:
        cand=load_manifests(new/"manifests")
        for name,item in cand.items():
            if not set(item["protocol_versions"])&set(oldm[name]["protocol_versions"]): raise ValueError(f"upgrade protocol incompatible with {name}")
        _supports(new,data_dir)
        active_units=[]
        old_units={p.stem:p.read_text() for p in old.glob("*.service")}
        new_units={p.stem:p.read_text() for p in new.glob("*.service")}
        def _sc(args,check=True):
            if systemctl is not None: return systemctl(args)
            return subprocess.run(args,check=check,capture_output=True,text=True)
        if apply_system:
            import sys as _sys
            try:
                from engineering_gate_daemon.paths import DaemonPaths
            except ImportError:
                from ..engineering_gate_daemon.paths import DaemonPaths
            try:
                from engineering_gate_daemon.provision import provision
            except ImportError:
                from ..engineering_gate_daemon.provision import provision
            paths=DaemonPaths(Path(data_dir),Path(socket_dir)); existing=paths.config.exists() or paths.daemon_private_key.exists()
            provision(paths,approver_uids=approver_uids,builder_uids=builder_uids,oversight_uids=oversight_uids,policy_version=policy_version,required_for=required_for,approval_ttl_seconds=approval_ttl_seconds,preserve_existing=existing)
            for name in new_units:
                probe=_sc(["systemctl","is-active","--quiet",name+".service"],check=False)
                if getattr(probe,"returncode",0)==0: active_units.append(name)
            for name in active_units: _sc(["systemctl","stop",name+".service"])
            if (Path(data_dir)/"state.sqlite3").exists():
                env=dict(os.environ); env["PYTHONPATH"]=str(new/"engineering-gate")
                python="/usr/bin/python3" if Path("/usr/bin/python3").exists() else _sys.executable
                bak=subprocess.run(["runuser","-u","engineering-gate","--",python,"-m","engineering_gate_daemon.cli","backup","--data-dir",str(data_dir)],env=env,capture_output=True,text=True,check=True)
                backup=json.loads(bak.stdout.strip().splitlines()[-1])["backup"]
        marker=Path(prefix)/"upgrade-state.json"; marker.write_text(json.dumps({"previous_release":str(old),"new_release":str(new),"state_backup":backup},sort_keys=True)+"\n"); os.chmod(marker,0o600)
        if apply_system:
            _system_apply(new_units,systemd_dir,"reload-only",systemctl)
            for name in active_units: _sc(["systemctl","start",name+".service"])
        _atomic_symlink(new,Path(prefix)/"current")
        if apply_system:
            h=_wait_health(socket_dir,version)
            if h.get("data",{}).get("release_version")!=version: raise RuntimeError("upgraded service health version mismatch")
        dashboard={"present":False}
        if apply_system:
            from .dashboard import refresh_dashboard_units
            dashboard=refresh_dashboard_units(prefix,new,systemd_dir=systemd_dir,apply_system=True,runner=_sc)
        return {**result,"previous":str(old),"state_preserved":True,"state_backup":backup,"dashboard":dashboard}
    except BaseException:
        if apply_system:
            try:
                _atomic_symlink(old,Path(prefix)/"current")
                _system_apply(old_units,systemd_dir,"reload-only",systemctl)
                for name in active_units: _sc(["systemctl","start",name+".service"])
            except Exception: pass
        raise
def rollback(prefix,version=None,*,restore_backup=False,apply_system=False,systemd_dir="/etc/systemd/system",data_dir="/var/lib/engineering-gate",socket_dir="/var/lib/engineering-gate-run",unit_prefix="engineering-gate",systemctl=None):
    prefix=Path(prefix); old=_current(prefix); releases=prefix/"releases"
    choices=sorted(p for p in releases.iterdir() if p.is_dir() and p!=old); target=releases/_version(version) if version else (choices[-1] if choices else None)
    if target is None: raise FileNotFoundError("no previous release")
    _supports(target,data_dir)
    if restore_backup:
        marker=json.loads((prefix/"upgrade-state.json").read_text()); backup=marker.get("state_backup")
        if not backup or not Path(backup).is_file(): raise FileNotFoundError("compatible state backup unavailable")
        # Backup restore is deliberately delegated to the established protected-state restore command.
    if restore_backup: raise NotImplementedError("protected backup restore is unavailable in staged rollback")
    units={p.stem:p.read_text() for p in target.glob("*.service")}
    if apply_system: _system_apply(units,systemd_dir,"try-restart",systemctl)
    _atomic_symlink(target,prefix/"current")
    dashboard={"present":False}
    if apply_system:
        try:
            h=_wait_health(socket_dir,target.name)
            if h.get("data",{}).get("release_version")!=target.name: raise RuntimeError("rollback health version mismatch")
            from .dashboard import refresh_dashboard_units
            dashboard=refresh_dashboard_units(prefix,target,systemd_dir=systemd_dir,apply_system=True,runner=systemctl)
        except BaseException:
            _atomic_symlink(old,prefix/"current"); _system_apply({p.stem:p.read_text() for p in old.glob("*.service")},systemd_dir,"try-restart",systemctl); raise
    return {"current":str(target),"state_preserved":True,"backup_restore":None,"dashboard":dashboard}
def uninstall(prefix,*,purge=False,systemd_dir="/etc/systemd/system",unit_prefix="engineering-gate"):
    prefix=_canonical_prefix(prefix); releases=prefix/"releases"; removed=[]
    cur=prefix/"current"; current_target=None
    if cur.is_symlink():
        current_target=cur.resolve(strict=True)
        if current_target.parent!=releases.resolve(strict=True): raise ValueError("current points outside releases")
    if releases.exists():
        _check_path(releases,directory=True,owner={0,os.geteuid()})
        validated=[(p,_owned(p)) for p in sorted(releases.iterdir())]
        for p,m in validated:
            for entry in m["files"]: (p/entry["path"]).unlink()
            (p/"install-manifest.json").unlink()
            for q in sorted(p.rglob("*"),key=lambda x:len(x.parts),reverse=True):
                if q.is_dir(): q.rmdir()
            p.rmdir(); removed.append(m["version"])
    if current_target is not None: cur.unlink()
    sd=Path(systemd_dir)
    if sd.exists():
        _check_path(sd,directory=True,owner={0})
        for kind in ("daemon","worker","verifier","reviewer","dashboard-indexer","dashboard-server"):
            unit=sd/f"{unit_prefix}-{kind}.service"
            if unit.exists() or unit.is_symlink():
                _check_path(unit,directory=False,owner={0})
                unit.unlink()
    if purge: raise PermissionError("purge requires explicit daemon data purge tooling; protected data preserved")
    return {"removed_releases":removed,"protected_data_preserved":True}
