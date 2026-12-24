#!/usr/bin/env python3
"""Disposable Linux/systemd Phase 8 acceptance validation.

Uses a fresh temp prefix, temp protected data/socket dirs, and uniquely named
transient unit files under /run/systemd/system. It never touches
/var/lib/engineering-gate, /etc/systemd/system, or Hermes units. Requires root.
"""
from __future__ import annotations
import argparse, hashlib, json, os, pwd, secrets, shutil, sqlite3, subprocess, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))
from engineering_gate_packaging.installer import install, upgrade, rollback, uninstall
from engineering_gate_packaging.cli import _health
from engineering_gate_daemon.ipc import request

SERVICE = pwd.getpwnam("engineering-gate")
NOBODY = pwd.getpwnam("nobody")
PYTHON = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
SYSTEMD_DIR = Path("/run/systemd/system")


def _hash_file(path):
    p = Path(path)
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None


def _state_logical_digest(path):
    p = Path(path)
    if not p.exists():
        return None
    con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
    try:
        rows = con.execute("SELECT task_id,payload FROM task_state ORDER BY task_id").fetchall()
        raw = json.dumps({"tasks": rows}, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(raw).hexdigest()
    finally:
        con.close()


def _drop(uid, gid, groups=()):
    def run():
        os.setgroups(list(groups)); os.setgid(gid); os.setuid(uid)
    return run


def _systemctl(args, *, check=True):
    return subprocess.run(["systemctl", *args], capture_output=True, text=True, check=check)


def _wait_health(socket_path, expected_version, timeout=60):
    # Startup can legitimately exceed 20s under concurrent disk/CPU load; use
    # the same 60s bounded readiness window as the daemon/worker lifecycle tests.
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        if Path(socket_path).exists():
            try:
                result = request(Path(socket_path), operation="health", payload={}, request_id="phase8-disposable-health")
                last = result
                data = result.get("data") if isinstance(result, dict) else None
                if result.get("ok") and isinstance(data, dict) and data.get("release_version") == expected_version:
                    return result
            except Exception as exc:
                last = repr(exc)
        time.sleep(0.1)
    raise RuntimeError(f"service did not become healthy at version {expected_version}: {last}")


def run():
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        raise RuntimeError("disposable systemd acceptance requires root on Linux")
    if not Path("/run/systemd/system").exists():
        raise RuntimeError("systemd runtime is unavailable")
    root = Path(tempfile.mkdtemp(prefix="eg-phase8-disposable-", dir="/run"))
    os.chmod(root, 0o755)
    prefix = root / "prefix"
    data_dir = root / "data"
    socket_dir = root / "engineering-gate-run"
    unit_prefix = "egphase8-" + secrets.token_hex(4)
    daemon_unit = f"{unit_prefix}-daemon.service"
    report = {"source_sha": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              "root": str(root), "unit_prefix": unit_prefix, "steps": {}}
    cleanup_units = []
    try:
        # Fresh install provisions identities, protected temp data, keys/config and real unit files.
        SYSTEMD_DIR.mkdir(mode=0o755, exist_ok=True)
        install(prefix, "1.0.0", apply_system=True, systemd_dir=SYSTEMD_DIR,
                data_dir=str(data_dir), socket_dir=str(socket_dir), unit_prefix=unit_prefix,
                approver_uids=[0], builder_uids=[NOBODY.pw_uid], policy_version="phase8-disposable")
        cleanup_units = [f"{unit_prefix}-{kind}.service" for kind in ("daemon", "worker", "verifier", "reviewer")]
        report["steps"]["install"] = {"release": str(prefix / "releases/1.0.0"), "unit": daemon_unit,
                                      "units": {name: (SYSTEMD_DIR / name).exists() for name in cleanup_units}}
        health = _wait_health(socket_dir / "gate.sock", "1.0.0")
        report["steps"]["startup_health_v1"] = health
        verify = subprocess.run(["systemd-analyze", "verify", str(SYSTEMD_DIR / daemon_unit)], capture_output=True, text=True)
        report["steps"]["unit_verify_v1"] = {"returncode": verify.returncode, "stderr": verify.stderr[-1000:]}
        if verify.returncode != 0:
            raise RuntimeError("systemd-analyze failed for daemon unit: " + verify.stderr)
        config_hash_v1 = _hash_file(data_dir / "daemon-config.json")
        key_hash_v1 = _hash_file(data_dir / "keys/daemon-authorization.key")
        if config_hash_v1 is None or key_hash_v1 is None:
            raise RuntimeError("fresh install did not provision protected config/key")
        # Stop for offline migration, then restart before upgrade/rollback service checks.
        _systemctl(["stop", daemon_unit])
        legacy = root / "legacy-state.sqlite3"
        seed = r'''
import sqlite3, sys
from dataclasses import replace
from engineering_gate_core.models import RequesterIdentity, TaskState, PlanRevision, ApprovalRequest, PlanDigest
from engineering_gate_core.workflow import new_task
from engineering_gate_core.state_store import StateStore, _record_json
path=sys.argv[1]; StateStore(path)
rec=new_task("legacy-task","legacy",RequesterIdentity("builder"))
rec=replace(rec,state=TaskState.IMPLEMENTING,revision=PlanRevision(1),approval_request=ApprovalRequest(rec.task_id,PlanRevision(1),PlanDigest("a"*64),"r"))
with sqlite3.connect(path) as db: db.execute("INSERT INTO task_state VALUES(?,?)",("legacy-task",_record_json(rec)))
'''
        seeded_legacy = subprocess.run([PYTHON, "-c", seed, str(legacy)],
                                       env=dict(os.environ, PYTHONPATH=str(ROOT / "engineering-gate")),
                                       capture_output=True, text=True)
        if seeded_legacy.returncode != 0:
            raise RuntimeError("legacy fixture creation failed: " + seeded_legacy.stderr)
        os.chown(legacy, SERVICE.pw_uid, SERVICE.pw_gid); os.chmod(legacy, 0o600)
        env = dict(os.environ, PYTHONPATH=str(prefix / "current/engineering-gate"))
        mig = subprocess.run(["runuser", "-u", "engineering-gate", "--", PYTHON, "-m", "engineering_gate_packaging.cli",
                              "migrate-hermes", "--data-dir", str(data_dir), "--source", str(legacy)],
                             env=env, capture_output=True, text=True)
        if mig.returncode != 0:
            raise RuntimeError("migration failed: " + mig.stderr[-2000:])
        migration = json.loads(mig.stdout.strip().splitlines()[-1])
        if migration.get("legacy_tasks") != 1 or migration.get("invalidated_approvals_leases", 0) < 1:
            raise RuntimeError("migration report did not invalidate legacy authority")
        report["steps"]["migration"] = migration
        _systemctl(["start", daemon_unit])
        health = _wait_health(socket_dir / "gate.sock", "1.0.0")
        report["steps"]["restart_after_migration"] = health
        state_hash_before = _state_logical_digest(data_dir / "state.sqlite3")
        # Upgrade to a sibling release; actual unit restart must change running health version.
        upgrade(prefix, "1.0.1", apply_system=True, systemd_dir=SYSTEMD_DIR,
                data_dir=str(data_dir), socket_dir=str(socket_dir), unit_prefix=unit_prefix,
                approver_uids=[0], builder_uids=[NOBODY.pw_uid], policy_version="phase8-disposable")
        health_v2 = _wait_health(socket_dir / "gate.sock", "1.0.1")
        report["steps"]["upgrade_startup_health_v2"] = health_v2
        report["steps"]["preserved_during_upgrade"] = {
            "config": _hash_file(data_dir / "daemon-config.json") == config_hash_v1,
            "key": _hash_file(data_dir / "keys/daemon-authorization.key") == key_hash_v1,
            "state": _state_logical_digest(data_dir / "state.sqlite3") == state_hash_before,
        }
        if not all(report["steps"]["preserved_during_upgrade"].values()):
            raise RuntimeError("upgrade did not preserve protected config/key/state")
        # Rollback must rewrite units, restart actual service and report old version.
        rollback(prefix, "1.0.0", apply_system=True, systemd_dir=SYSTEMD_DIR,
                 data_dir=str(data_dir), socket_dir=str(socket_dir), unit_prefix=unit_prefix)
        health_rb = _wait_health(socket_dir / "gate.sock", "1.0.0")
        report["steps"]["rollback_startup_health_v1"] = health_rb
        report["steps"]["preserved_after_rollback"] = {
            "config": _hash_file(data_dir / "daemon-config.json") == config_hash_v1,
            "key": _hash_file(data_dir / "keys/daemon-authorization.key") == key_hash_v1,
            "state": _state_logical_digest(data_dir / "state.sqlite3") == state_hash_before,
        }
        if not all(report["steps"]["preserved_after_rollback"].values()):
            raise RuntimeError("rollback did not preserve protected config/key/state")
        _systemctl(["stop", daemon_unit])
        result = uninstall(prefix, systemd_dir=SYSTEMD_DIR, unit_prefix=unit_prefix)
        if (prefix / "current").exists() or list((prefix / "releases").iterdir()):
            raise RuntimeError("uninstall left release/current state")
        if any((SYSTEMD_DIR / name).exists() for name in cleanup_units):
            raise RuntimeError("uninstall left unit files")
        report["steps"]["uninstall"] = {"result": result, "data_dir_preserved": data_dir.is_dir(),
                                        "unit_files_removed": True, "current_removed": True}
        _systemctl(["daemon-reload"], check=False)
        report["status"] = "PASS"
        report["measured"] = True
        return report
    finally:
        for name in cleanup_units:
            try: _systemctl(["stop", name], check=False)
            except Exception: pass
            try: (SYSTEMD_DIR / name).unlink()
            except FileNotFoundError: pass
        try: _systemctl(["daemon-reload"], check=False)
        except Exception: pass
        shutil.rmtree(root, ignore_errors=True)


def main():
    p = argparse.ArgumentParser(); p.add_argument("--output", type=Path)
    a = p.parse_args()
    try:
        result = run()
    except Exception as exc:
        result = {"status": "FAIL", "measured": False, "error": repr(exc)}
        if a.output:
            a.output.parent.mkdir(parents=True, exist_ok=True); a.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print(json.dumps(result, indent=2, sort_keys=True)); return 1
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if a.output:
        a.output.parent.mkdir(parents=True, exist_ok=True); a.output.write_text(encoded)
    print(encoded); return 0


if __name__ == "__main__":
    raise SystemExit(main())
