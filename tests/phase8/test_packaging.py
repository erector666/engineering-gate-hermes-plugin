import json, os, sqlite3, stat, sys
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"engineering-gate"))
from engineering_gate_packaging.manifests import load_manifests
from engineering_gate_packaging.installer import install,uninstall,upgrade,rollback,_owned,_system_apply
from engineering_gate_packaging.cli import _health
from engineering_gate_packaging.manifests import EXPECTED_OPERATION_TYPES

ROOT=Path(__file__).resolve().parents[2]
MAN=ROOT/"packaging/manifests"

def test_manifests_and_unsupported_claim_rejected(tmp_path):
    assert load_manifests(MAN)["hermes-adapter"]["capabilities"]["mutation_surfaces"]==["gate_write_file"]
    bad=tmp_path/"m"; bad.mkdir()
    d=json.loads((MAN/"hermes-adapter.json").read_text()); d["capabilities"]["mutation_surfaces"].append("deployment")
    (bad/"bad.json").write_text(json.dumps(d))
    with pytest.raises(ValueError): load_manifests(bad)
    incompatible=tmp_path/"incompatible"; incompatible.mkdir()
    for path in MAN.glob("*.json"):
        d=json.loads(path.read_text())
        if d["component"]=="hermes-adapter": d["compatibility"]["daemon_version"]=">=3.0.0,<4.0.0"
        (incompatible/path.name).write_text(json.dumps(d))
    with pytest.raises(ValueError): load_manifests(incompatible)

def test_manifest_entrypoints_and_operation_types(tmp_path):
    manifests = load_manifests(MAN)
    assert set(manifests) == EXPECTED_OPERATION_TYPES.keys()
    for name, manifest in manifests.items():
        assert manifest["capabilities"]["supported_operation_types"] == EXPECTED_OPERATION_TYPES[name]
    assert manifests["verification-worker"]["entrypoint"] == "engineering_gate_verification.cli:main"
    assert manifests["verification-supervisor"]["entrypoint"] == "engineering_gate_verification.supervisor:dispatch"
    assert manifests["verification-worker"]["entrypoint"] != manifests["verification-supervisor"]["entrypoint"]
    assert manifests["execution-worker"]["capabilities"]["mutation_surfaces"] == []
    assert manifests["verification-worker"]["capabilities"]["mutation_surfaces"] == []
    assert manifests["hermes-adapter"]["capabilities"]["mutation_surfaces"] == ["gate_write_file"]
    assert manifests["claude-code-adapter"]["capabilities"]["mutation_surfaces"] == ["write_file"]

@pytest.mark.parametrize("operations", [
    ["unauthorized_operation"],
    ["authorized_file_write", "authorized_file_write"],
    ["restricted_verification_command"],
])
def test_manifest_rejects_invalid_operation_types(tmp_path, operations):
    for path in MAN.glob("*.json"):
        data = json.loads(path.read_text())
        if data["component"] == "execution-worker":
            data["capabilities"]["supported_operation_types"] = operations
        (tmp_path / path.name).write_text(json.dumps(data))
    with pytest.raises(ValueError, match="operation"):
        load_manifests(tmp_path)

@pytest.mark.parametrize("entrypoint", ["missing_package.module:main", "engineering_gate_daemon.cli:missing"])
def test_manifest_rejects_unresolvable_entrypoint(tmp_path, entrypoint):
    for path in MAN.glob("*.json"):
        data = json.loads(path.read_text())
        if data["component"] == "daemon":
            data["entrypoint"] = entrypoint
        (tmp_path / path.name).write_text(json.dumps(data))
    with pytest.raises(ValueError, match="entrypoint"):
        load_manifests(tmp_path)

def test_install_upgrade_rollback_uninstall(tmp_path):
    prefix=tmp_path/"prefix"
    a=install(prefix,"1.0.0",manifests=MAN); current=prefix/"current"
    assert current.resolve()==Path(a["release"])
    manifest=json.loads((Path(a["release"])/"install-manifest.json").read_text())
    assert manifest["files"] and all(len(x["sha256"])==64 for x in manifest["files"])
    assert stat.S_IMODE((Path(a["release"])/"engineering-gate/engineering_gate_packaging/cli.py").stat().st_mode)==0o644
    units=[(Path(a["release"])/(x+".service")).read_text() for x in ("engineering-gate-daemon","engineering-gate-worker","engineering-gate-verifier","engineering-gate-reviewer")]
    assert len({next(line for line in u.splitlines() if line.startswith("User=")) for u in units})==4
    assert all("NoNewPrivileges=true" in u and "ProtectSystem=strict" in u for u in units)
    upgrade(prefix,"1.0.1",manifests=MAN); assert current.resolve().name=="1.0.1"
    with pytest.raises(FileNotFoundError): rollback(prefix,"1.0.0",restore_backup=True)
    assert current.resolve().name=="1.0.1"
    rollback(prefix,"1.0.0"); assert current.resolve().name=="1.0.0"
    assert uninstall(prefix)=={"removed_releases":["1.0.0","1.0.1"],"protected_data_preserved":True}

def test_manifest_integrity_and_diagnostics_fail_closed(tmp_path):
    prefix=tmp_path/"p"; a=install(prefix,manifests=MAN)
    old=Path(a["release"]); upgrade(prefix,"1.0.1",manifests=MAN)
    target=old/"engineering-gate/engineering_gate_core/models.py"; target.write_text("tampered")
    with pytest.raises(ValueError): rollback(prefix,"1.0.0")
    report=_health(tmp_path/"missing",MAN)
    assert not report["ok"] and "database" in report["errors"]

def test_manifest_rejects_extra_files_and_unsafe_paths(tmp_path):
    a=install(tmp_path/"p",manifests=MAN); release=Path(a["release"])
    (release/"unexpected").write_text("extra")
    with pytest.raises(ValueError): _owned(release)
    (release/"unexpected").unlink()
    data=json.loads((release/"install-manifest.json").read_text()); data["files"][0]["path"]="../escape"
    (release/"install-manifest.json").write_text(json.dumps(data))
    with pytest.raises(ValueError): _owned(release)

def test_generated_units_and_injected_systemctl(tmp_path):
    calls=[]; a=install(tmp_path/"prefix",version="3.4.5",manifests=MAN)
    systemd=tmp_path/"systemd"; systemd.mkdir(mode=0o755)
    import os
    os.chmod(systemd,0o755)
    from engineering_gate_packaging.installer import _units
    units=_units(Path(a["release"]),"/tmp/gate-data","eg-test","/tmp/gate-sock")
    _system_apply(units,systemd,"restart",lambda args:calls.append(args))
    assert calls[0]==["systemctl","daemon-reload"]
    assert all(x[1]=="restart" and x[2].startswith("eg-test-") for x in calls[1:])
    assert "EG_RELEASE_VERSION=3.4.5" in (systemd/"eg-test-daemon.service").read_text()

def test_adr_metric_missing_is_incomplete():
    sys.path.insert(0,str(ROOT/"benchmarks/phase8"))
    from run_phase8_acceptance import evaluate
    report=evaluate({"task_completion_rate":1.0},{}, {})
    assert report["status"]=="INCOMPLETE" and "authorization_latency_p95_ms" in report["unmeasured"]

def test_schema_incompatibility_refused_before_pointer_switch(tmp_path):
    from engineering_gate_packaging.installer import _supports
    prefix=tmp_path/"prefix"; a=install(prefix,manifests=MAN)
    data=tmp_path/"data"; data.mkdir()
    with sqlite3.connect(data/"state.sqlite3") as db:
        db.execute("CREATE TABLE metadata(key TEXT,value TEXT)"); db.execute("INSERT INTO metadata VALUES('schema_version','6')")
    with pytest.raises(ValueError,match="does not support live state schema"):
        _supports(Path(a["release"]),data)
    assert (prefix/"current").resolve()==Path(a["release"])

def test_missing_adapter_does_not_change_enforcement():
    # Adapter manifest is metadata only; the real OS workspace boundary remains independent.
    import os, pwd
    from engineering_gate_daemon.provision import provision_protected_workspace, provision_worker_identity
    worker_uid,_=provision_worker_identity(); builder=pwd.getpwnam("nobody").pw_uid
    workspace=Path(__import__('tempfile').mkdtemp(prefix="eg-phase8-os-")); (workspace/"artifact").write_text("protected")
    result=provision_protected_workspace(workspace,builder_uid=builder)
    info=workspace.stat()
    assert result["worker_uid"]==worker_uid and info.st_uid==worker_uid
    assert stat.S_IMODE(info.st_mode)&0o022==0
    assert (workspace/"artifact").stat().st_uid==worker_uid

def test_migrate_hermes_dry_run_and_import_invalidates_authority(tmp_path):
    from dataclasses import replace
    from engineering_gate_core.models import RequesterIdentity, TaskState, PlanRevision, ApprovalRequest, PlanDigest
    from engineering_gate_core.workflow import new_task
    from engineering_gate_core.state_store import StateStore, _record_json
    from engineering_gate_daemon.paths import DaemonPaths
    from engineering_gate_packaging.cli import migrate_hermes
    source=tmp_path/"legacy.sqlite3"; StateStore(source)
    rec=new_task("legacy-task","legacy",RequesterIdentity("builder"))
    rec=replace(rec,state=TaskState.IMPLEMENTING,revision=PlanRevision(1),approval_request=ApprovalRequest(rec.task_id,PlanRevision(1),PlanDigest("a"*64),"r"))
    with sqlite3.connect(source) as db: db.execute("INSERT INTO task_state VALUES(?,?)",("legacy-task",_record_json(rec)))
    data=tmp_path/"data"; data.mkdir(mode=0o700)
    dry=migrate_hermes(source,data,dry_run=True); assert dry["legacy_tasks"]==1 and not (data/"state.sqlite3").exists()
    result=migrate_hermes(source,data); assert result["invalidated_approvals_leases"]>=1
    report_path=data/"legacy-migration-report.json"; backup=list((data/"backups").glob("*"))[0]
    assert report_path.exists() and report_path.stat().st_mode&0o777==0o600 and backup.read_bytes()==source.read_bytes()
    assert json.loads(report_path.read_text())["legacy_source_backup"]==str(backup)


def test_hermes_manifest_and_installed_adapter_exclude_legacy_telegram_authority(tmp_path):
    artifact = install(tmp_path / "hermes-package", manifests=MAN)
    release = Path(artifact["release"])
    manifest = json.loads((MAN / "hermes-adapter.json").read_text())
    assert manifest["entrypoint"] == "adapters.hermes:register"
    assert manifest["capabilities"]["mutation_surfaces"] == ["gate_write_file"]
    assert manifest["capabilities"]["intervention"]["native_kinds"] == []
    assert all("telegram" not in dependency.lower() for dependency in manifest["dependencies"])
    plugin_yaml = (release / "engineering-gate" / "plugin.yaml").read_text().lower()
    assert "telegram" not in plugin_yaml and "python-telegram-bot" not in plugin_yaml
    hermes = release / "engineering-gate" / "adapters" / "hermes"
    assert not any((hermes / name).exists() for name in (
        "approval.py", "approval_sidecar.py", "execution.py", "telegram_approval.py", "context.py"))
