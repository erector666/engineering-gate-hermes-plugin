import argparse, grp, json, os, pwd, socket, sqlite3, stat, uuid
from pathlib import Path
from .manifests import load_manifests
from .installer import install, uninstall, upgrade, rollback

_ROOT=Path(__file__).resolve().parents[2]
_DEFAULT_MANIFESTS=_ROOT/"packaging/manifests"
if not _DEFAULT_MANIFESTS.exists(): _DEFAULT_MANIFESTS=_ROOT/"manifests"

def _health(data_dir, manifests):
    errors=[]
    try: components=load_manifests(manifests); manifest_status={"valid":True,"components":sorted(components)}
    except Exception as e: manifest_status={"valid":False,"error":str(e)}; errors.append("component_manifests")
    data=Path(data_dir); checks={"data_dir":False,"key_permissions":False,"socket_permissions":False,"database":False,"systemd_units":{"applicable":False,"present":None},"daemon_ipc":False}; summaries={}
    try:
        service=pwd.getpwnam("engineering-gate"); group=grp.getgrnam("engineering-gate")
        st=data.lstat(); checks["data_dir"]=stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and (st.st_uid,st.st_gid)==(service.pw_uid,group.gr_gid) and stat.S_IMODE(st.st_mode)==0o700
        key=data/"keys/daemon-authorization.key"; keyinfo=key.lstat() if key.exists() else None
        checks["key_permissions"]=keyinfo is not None and stat.S_ISREG(keyinfo.st_mode) and not stat.S_ISLNK(keyinfo.st_mode) and (keyinfo.st_uid,keyinfo.st_gid)==(service.pw_uid,group.gr_gid) and stat.S_IMODE(keyinfo.st_mode)==0o600
        db=data/"state.sqlite3"
        if db.exists():
            with sqlite3.connect(f"file:{db}?mode=ro",uri=True) as conn:
                tables={r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                checks["database"]={"metadata","task_state"}<=tables and conn.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
                if checks["database"]: checks["database"]=conn.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()==("5",)
                if checks["database"]: summaries["task_count"]=conn.execute("SELECT COUNT(*) FROM task_state").fetchone()[0]
        for filename, table in (("operations.sqlite3","tasks"),("verification.sqlite3","evidence"),("reviews.sqlite3","review_evidence")):
            candidate=data/filename
            if candidate.exists():
                with sqlite3.connect(f"file:{candidate}?mode=ro",uri=True) as conn:
                    names={r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                    if table in names:
                        summaries[filename]={"records":conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]}
                        if filename=="operations.sqlite3" and "telemetry" in names:
                            summaries[filename]["telemetry_records"]=conn.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0]
        sd=Path("/etc/systemd/system"); systemd_applicable=Path("/run/systemd/system").exists() or any((sd/(n+".service")).exists() for n in ("engineering-gate-daemon","engineering-gate-worker","engineering-gate-verifier","engineering-gate-reviewer"))
        checks["systemd_units"]={"applicable":systemd_applicable,"present":all((sd/(n+".service")).exists() for n in ("engineering-gate-daemon","engineering-gate-worker","engineering-gate-verifier","engineering-gate-reviewer")) if systemd_applicable else None}
        sock=data.parent/"engineering-gate-run/gate.sock"; sockinfo=sock.lstat() if sock.exists() else None
        checks["socket_permissions"]=sockinfo is not None and stat.S_ISSOCK(sockinfo.st_mode) and (sockinfo.st_uid,sockinfo.st_gid)==(service.pw_uid,group.gr_gid) and stat.S_IMODE(sockinfo.st_mode)==0o660
        if sock.exists():
            try:
                from engineering_gate_daemon.ipc import request
            except ImportError:
                from ..engineering_gate_daemon.ipc import request
            result=request(sock,operation="health",payload={},request_id="packaging-health-"+uuid.uuid4().hex)
            checks["daemon_ipc"]=isinstance(result,dict) and bool(result.get("ok",True))
    except Exception: pass
    errors += [k for k,v in checks.items() if (not v if k!="systemd_units" else v["applicable"] and not v["present"])]
    return {"ok":not errors,"components":manifest_status,"checks":checks,"read_only_summaries":summaries,"errors":errors}

def migrate_hermes(source, data_dir, *, dry_run=False):
    try:
        from engineering_gate_daemon.paths import DaemonPaths
    except ImportError:
        from ..engineering_gate_daemon.paths import DaemonPaths
    try:
        from engineering_gate_daemon.migration import migrate_legacy
    except ImportError:
        from ..engineering_gate_daemon.migration import migrate_legacy
    source=Path(source)
    if not source.exists(): raise FileNotFoundError("legacy Hermes state is missing")
    data=Path(data_dir); paths=DaemonPaths(data)
    if dry_run: return migrate_legacy(paths,source,dry_run=True)
    migrate_legacy(paths,source,dry_run=True)
    if not dry_run:
        backups=data/"backups"; backups.mkdir(mode=0o700,parents=True,exist_ok=True); os.chmod(backups,0o700)
        target=backups/(Path(source).name+".pre-hermes-migration")
        if target.exists(): raise FileExistsError(target)
        import shutil
        shutil.copyfile(source,target); os.chmod(target,0o600)
        report=migrate_legacy(paths,source,dry_run=False)
        report["legacy_source_backup"]=str(target)
        report_path=data/"legacy-migration-report.json"
        report_path.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n"); os.chmod(report_path,0o600)
    return report

def dashboard_provision(prefix, *, data_dir, socket_dir, state_dir, registry_path,
                        operator_id="dashboard-operator", task_scopes=("*",), token=None,
                        overwrite=False, user="engineering-gate-dashboard",
                        group="engineering-gate-dashboard", host="127.0.0.1", port=8765,
                        unit_prefix="engineering-gate", apply_system=False,
                        systemd_dir="/etc/systemd/system"):
    try:
        from engineering_gate_oversight_service.provision_dashboard import create_operator_registry, dashboard_units, validate_dashboard_identity
    except ImportError:
        from ..engineering_gate_oversight_service.provision_dashboard import create_operator_registry, dashboard_units, validate_dashboard_identity
    from .dashboard import write_dashboard_config
    from .installer import _current, _system_apply
    release=_current(prefix)
    identity=validate_dashboard_identity(user,group)
    created=create_operator_registry(state_dir,registry_path,operator_id=operator_id,
                                     task_scopes=task_scopes,token=token,overwrite=overwrite)
    units=dashboard_units(release,data_dir=data_dir,socket_dir=socket_dir,state_dir=state_dir,
                          registry_path=registry_path,user=user,group=group,host=host,port=port,
                          unit_prefix=unit_prefix)
    if apply_system:
        if os.geteuid()!=0: raise PermissionError("--apply-system requires root")
        _system_apply({name.removesuffix(".service"):content for name,content in units.items()},
                      systemd_dir,"reload-only")
    write_dashboard_config(prefix,data_dir=data_dir,socket_dir=socket_dir,state_dir=state_dir,
        registry_path=registry_path,user=user,group=group,host=host,port=port,unit_prefix=unit_prefix)
    return {"ok":True,"registry":created["registry"],"operator_id":created["operator_id"],
            "token":created["token"],"units":sorted(units),"applied":bool(apply_system),
            "dashboard_uid":identity["uid"],"dashboard_gid":identity["gid"]}

def dashboard_health_cli(state_dir, registry_path):
    try:
        from engineering_gate_oversight_service.provision_dashboard import dashboard_health
    except ImportError:
        from ..engineering_gate_oversight_service.provision_dashboard import dashboard_health
    return dashboard_health(state_dir,registry_path)


def main(argv=None):
    p=argparse.ArgumentParser(prog="engineering-gate-packaging"); p.add_argument("command",choices=("health","diagnose","version","list-components","install","uninstall","upgrade","rollback","migrate-hermes","dashboard-provision","dashboard-health"))
    p.add_argument("--prefix",default="/opt/engineering-gate"); p.add_argument("--version"); p.add_argument("--data-dir",default="/var/lib/engineering-gate"); p.add_argument("--socket-dir",default="/var/lib/engineering-gate-run"); p.add_argument("--systemd-dir",default="/etc/systemd/system"); p.add_argument("--unit-prefix",default="engineering-gate"); p.add_argument("--manifests",default=str(_DEFAULT_MANIFESTS)); p.add_argument("--apply-system",action="store_true"); p.add_argument("--purge",action="store_true"); p.add_argument("--restore-backup",action="store_true"); p.add_argument("--source"); p.add_argument("--dry-run",action="store_true")
    p.add_argument("--dashboard-state-dir"); p.add_argument("--dashboard-registry"); p.add_argument("--oversight-uid",action="append",type=int,default=[]); p.add_argument("--dashboard-operator",default="dashboard-operator"); p.add_argument("--dashboard-task-scope",action="append",default=[]); p.add_argument("--dashboard-token"); p.add_argument("--dashboard-overwrite",action="store_true"); p.add_argument("--dashboard-user",default="engineering-gate-dashboard"); p.add_argument("--dashboard-group",default="engineering-gate-dashboard"); p.add_argument("--dashboard-host",default="127.0.0.1"); p.add_argument("--dashboard-port",type=int,default=8765)
    a=p.parse_args(argv)
    if a.command in ("health","diagnose"): out=_health(a.data_dir,a.manifests)
    elif a.command=="version": out={"packaging":"1.0.0","components":{k:v["version"] for k,v in load_manifests(a.manifests).items()}}
    elif a.command=="list-components": out={"components":load_manifests(a.manifests)}
    elif a.command=="install": out=install(a.prefix,a.version or "1.0.0",manifests=a.manifests,apply_system=a.apply_system,systemd_dir=a.systemd_dir,data_dir=a.data_dir,socket_dir=a.socket_dir,unit_prefix=a.unit_prefix,oversight_uids=tuple(a.oversight_uid))
    elif a.command=="uninstall": out=uninstall(a.prefix,purge=a.purge,systemd_dir=a.systemd_dir,unit_prefix=a.unit_prefix)
    elif a.command=="upgrade":
        if not a.version: raise ValueError("upgrade requires --version")
        out=upgrade(a.prefix,a.version,manifests=a.manifests,apply_system=a.apply_system,systemd_dir=a.systemd_dir,data_dir=a.data_dir,socket_dir=a.socket_dir,unit_prefix=a.unit_prefix,oversight_uids=tuple(a.oversight_uid))
    elif a.command=="rollback": out=rollback(a.prefix,a.version,restore_backup=a.restore_backup,apply_system=a.apply_system,systemd_dir=a.systemd_dir,data_dir=a.data_dir,socket_dir=a.socket_dir,unit_prefix=a.unit_prefix)
    elif a.command=="dashboard-provision":
        if not a.dashboard_state_dir or not a.dashboard_registry: raise ValueError("dashboard-provision requires --dashboard-state-dir and --dashboard-registry")
        out=dashboard_provision(a.prefix,data_dir=a.data_dir,socket_dir=a.socket_dir,
            state_dir=a.dashboard_state_dir,registry_path=a.dashboard_registry,
            operator_id=a.dashboard_operator,task_scopes=tuple(a.dashboard_task_scope) or ("*",),
            token=a.dashboard_token,overwrite=a.dashboard_overwrite,user=a.dashboard_user,
            group=a.dashboard_group,host=a.dashboard_host,port=a.dashboard_port,
            unit_prefix=a.unit_prefix,apply_system=a.apply_system,systemd_dir=a.systemd_dir)
    elif a.command=="dashboard-health":
        if not a.dashboard_state_dir or not a.dashboard_registry: raise ValueError("dashboard-health requires --dashboard-state-dir and --dashboard-registry")
        out=dashboard_health_cli(a.dashboard_state_dir,a.dashboard_registry)
    else:
        if not a.source: raise ValueError("migrate-hermes requires --source")
        out=migrate_hermes(a.source,a.data_dir,dry_run=a.dry_run)
    print(json.dumps(out,sort_keys=True)); return 0 if out.get("ok",True) else 1
if __name__=="__main__": raise SystemExit(main())
