from __future__ import annotations
import hashlib, json, os, shutil, stat, tempfile
from pathlib import Path
from .manifests import load_manifests

ROOT = Path(__file__).resolve().parents[2]
UNIT_NAMES = ("engineering-gate-daemon", "engineering-gate-worker", "engineering-gate-verifier", "engineering-gate-reviewer")

def _atomic_symlink(target, link):
    link = Path(link); tmp = link.with_name(link.name + ".new")
    try: tmp.unlink()
    except FileNotFoundError: pass
    os.symlink(os.path.relpath(target, link.parent), tmp); os.replace(tmp, link)

def _unit(user, module, release, data_dir, *, name):
    if name == "engineering-gate-daemon":
        command=f"/usr/bin/python3 -m {module} run --data-dir {data_dir}"
    elif name == "engineering-gate-worker":
        command=f"/usr/bin/python3 -m {module} --socket ${{EG_WORKER_SOCKET}} --public-key ${{EG_DAEMON_PUBLIC_KEY}} --workspace ${{EG_WORKSPACE}} --daemon-uid ${{EG_DAEMON_UID}}"
    elif name == "engineering-gate-verifier":
        command=f"/usr/bin/python3 -m {module} --socket ${{EG_VERIFIER_SOCKET}} --supervisor-uid ${{EG_SUPERVISOR_UID}}"
    else:
        command=f"/usr/bin/python3 -m {module} --socket ${{EG_REVIEWER_SOCKET}} --ledger ${{EG_REVIEWER_LEDGER}} --private-key ${{EG_REVIEWER_PRIVATE_KEY}} --api-key-file ${{EG_REVIEWER_API_KEY_FILE}} --key-id ${{EG_REVIEWER_KEY_ID}} --client-uid ${{EG_REVIEWER_CLIENT_UID}} --socket-gid ${{EG_GATE_GID}}"
    env="" if name == "engineering-gate-daemon" else f"EnvironmentFile=/etc/engineering-gate/{name}.env\n"
    extra={"engineering-gate-daemon":"/var/lib/engineering-gate-run","engineering-gate-worker":"/var/lib/engineering-gate-worker-run","engineering-gate-verifier":"/var/lib/engineering-gate-verifier-run","engineering-gate-reviewer":"/var/lib/engineering-gate-reviewer-run"}[name]
    template=(ROOT/"packaging/templates/systemd.service.in").read_text()
    for key,value in {"component":module,"user":user,"data_dir":data_dir,"extra_write_paths":extra,"release":release,"environment_file":env,"command":command}.items():
        template=template.replace("{{"+key+"}}",str(value))
    if "{{" in template: raise ValueError("systemd template has unresolved variables")
    return template

def install(prefix, version="1.0.0", *, manifests=None, apply_system=False, _switch=True):
    prefix=Path(prefix).absolute()
    if apply_system and os.geteuid()!=0: raise PermissionError("--apply-system requires root")
    default_manifests=ROOT/"packaging/manifests"
    if not default_manifests.exists(): default_manifests=ROOT/"manifests"
    manifests = Path(manifests) if manifests else default_manifests
    load_manifests(manifests)
    release=prefix/"releases"/version
    if release.exists(): raise FileExistsError(release)
    release.mkdir(parents=True, mode=0o755)
    source=ROOT/"engineering-gate"
    shutil.copytree(source, release/"engineering-gate", ignore=shutil.ignore_patterns("__pycache__","*.pyc"))
    shutil.copytree(manifests, release/"manifests")
    shutil.copytree(ROOT/"packaging/templates",release/"packaging/templates")
    entries=[]
    for p in sorted(x for x in release.rglob("*") if x.is_file()):
        mode=0o644
        os.chmod(p,mode); entries.append({"path":str(p.relative_to(release)),"sha256":hashlib.sha256(p.read_bytes()).hexdigest(),"mode":oct(mode)})
    owned={"schema_version":1,"version":version,"files":entries}
    (release/"install-manifest.json").write_text(json.dumps(owned,sort_keys=True,indent=2)+"\n"); os.chmod(release/"install-manifest.json",0o644)
    prefix.mkdir(parents=True,exist_ok=True)
    units={"engineering-gate-daemon":("engineering-gate","engineering_gate_daemon.cli"),"engineering-gate-worker":("engineering-gate-worker","engineering_gate_worker.execution_worker"),"engineering-gate-verifier":("engineering-gate-verifier","engineering_gate_verification.cli"),"engineering-gate-reviewer":("engineering-gate-reviewer","reviewer_service.service")}
    for name,(user,module) in units.items():
        content=_unit(user,module,release,"/var/lib/engineering-gate",name=name)
        if not all(x in content for x in (f"User={user}","NoNewPrivileges=true","ProtectSystem=strict")): raise ValueError("unsafe unit template")
        (release/(name+".service")).write_text(content); os.chmod(release/(name+".service"),0o644)
    for p in sorted(release.glob("*.service")):
        entries.append({"path":p.name,"sha256":hashlib.sha256(p.read_bytes()).hexdigest(),"mode":"0o644"})
    owned["files"]=entries
    (release/"install-manifest.json").write_text(json.dumps(owned,sort_keys=True,indent=2)+"\n")
    if apply_system:
        from engineering_gate_daemon.paths import DaemonPaths
        from engineering_gate_daemon.provision import provision
        provision(DaemonPaths(Path("/var/lib/engineering-gate")), approver_uids=(), builder_uids=())
        for name in units: shutil.copy2(release/(name+".service"), Path("/etc/systemd/system")/(name+".service"))
    if _switch: _atomic_symlink(release,prefix/"current")
    return {"release":str(release),"current":str(prefix/"current"),"files":len(entries)}

def _owned(release):
    release=Path(release)
    manifest=json.loads((release/"install-manifest.json").read_text())
    for entry in manifest["files"]:
        p=release/entry["path"]
        if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest()!=entry["sha256"] or oct(stat.S_IMODE(p.stat().st_mode))!=entry["mode"]: raise ValueError("release integrity failure")
    return manifest

def uninstall(prefix, *, purge=False):
    prefix=Path(prefix).absolute(); current=prefix/"current"
    releases=list((prefix/"releases").glob("*")) if (prefix/"releases").exists() else []
    manifests=[_owned(release) for release in releases]
    if current.is_symlink(): current.unlink()
    marker=prefix/"upgrade-state.json"
    if marker.exists() and not marker.is_symlink(): marker.unlink()
    removed=[]
    for release,manifest in zip(releases,manifests):
        for entry in manifest["files"]: (release/entry["path"]).unlink()
        (release/"install-manifest.json").unlink()
        for p in sorted(release.rglob("*"),reverse=True):
            if p.is_dir(): p.rmdir()
        release.rmdir(); removed.append(manifest["version"])
    if purge: raise PermissionError("purge requires explicit daemon data purge tooling; protected data preserved")
    return {"removed_releases":removed,"protected_data_preserved":True}

def upgrade(prefix, version, *, manifests=None, apply_system=False):
    if apply_system and os.geteuid()!=0: raise PermissionError("--apply-system requires root")
    prefix=Path(prefix).absolute(); current=prefix/"current"
    old=current.resolve(strict=True)
    result=install(prefix,version,manifests=manifests,_switch=False)
    previous=load_manifests(old/"manifests")
    candidate=load_manifests(Path(result["release"])/"manifests")
    for name,item in candidate.items():
        if not (set(item["protocol_versions"]) & set(previous[name]["protocol_versions"])):
            raise ValueError(f"upgrade protocol is incompatible with installed {name}")
    from engineering_gate_daemon.backup import backup_state
    from engineering_gate_daemon.paths import DaemonPaths
    data=prefix/"data"; data.mkdir(mode=0o700,exist_ok=True)
    # Staged upgrades retain state; system cutovers back up the protected DB before pointer switch.
    backup=None
    if apply_system and Path("/var/lib/engineering-gate/state.sqlite3").exists():
        backup=backup_state(DaemonPaths(Path("/var/lib/engineering-gate")))
    if apply_system:
        from engineering_gate_daemon.paths import DaemonPaths
        from engineering_gate_daemon.provision import provision
        provision(DaemonPaths(Path("/var/lib/engineering-gate")),approver_uids=(),builder_uids=())
        systemd=Path("/etc/systemd/system"); systemd.mkdir(parents=True,exist_ok=True)
        for unit in Path(result["release"]).glob("*.service"): shutil.copy2(unit,systemd/unit.name)
    metadata={"previous_release":str(old),"new_release":result["release"],"state_backup":backup}
    marker=prefix/"upgrade-state.json"; marker.write_text(json.dumps(metadata,sort_keys=True,indent=2)+"\n"); os.chmod(marker,0o600)
    _atomic_symlink(result["release"],current)
    return {**result,"previous":str(old),"state_preserved":True,"state_backup":backup}

def rollback(prefix, version=None, *, restore_backup=False):
    prefix=Path(prefix).absolute(); releases=prefix/"releases"
    choices=sorted(p for p in releases.iterdir() if p.is_dir() and p.name!=(prefix/"current").resolve().name)
    target=(releases/version) if version else (choices[-1] if choices else None)
    if target is None: raise FileNotFoundError("no previous release")
    _owned(target)
    restored=None
    if restore_backup:
        marker=json.loads((prefix/"upgrade-state.json").read_text())
        backup=marker.get("state_backup")
        if not backup: raise FileNotFoundError("upgrade state backup is unavailable")
        if os.geteuid()!=0: raise PermissionError("restoring protected daemon state requires root")
        if not Path(backup).is_file(): raise FileNotFoundError(backup)
        import shutil
        if shutil.which("runuser") is None: raise RuntimeError("runuser is required to restore service-owned daemon state")
    if restore_backup:
        if os.geteuid()==0:
            import subprocess
            env=dict(os.environ); env["PYTHONPATH"]=str((prefix/"current/engineering-gate").resolve())
            run=subprocess.run(["runuser","-u","engineering-gate","--","/usr/bin/python3","-m","engineering_gate_daemon.cli","restore","--data-dir","/var/lib/engineering-gate","--source",backup],env=env,capture_output=True,text=True,check=True)
            restored=json.loads(run.stdout)
        else:
            from engineering_gate_daemon.backup import restore_state
            from engineering_gate_daemon.paths import DaemonPaths
            restored=restore_state(DaemonPaths(Path("/var/lib/engineering-gate")),backup)
    _atomic_symlink(target,prefix/"current")
    return {"current":str(target),"state_preserved":not restore_backup,"backup_restore":restored}
