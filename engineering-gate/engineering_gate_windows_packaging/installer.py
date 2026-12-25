"""Windows release staging and LocalSystem SCM lifecycle."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
SYSTEM = "S-1-5-18"
VERSION_RE = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")


class PlatformUnavailable(RuntimeError):
    pass


def _windows_admin():
    if os.name != "nt":
        raise PlatformUnavailable("native Windows is required")
    try:
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            raise PlatformUnavailable("elevated administrator rights are required")
    except PlatformUnavailable:
        raise
    except Exception as exc:
        raise PlatformUnavailable("unable to verify Windows elevation") from exc


def _version(value):
    if not isinstance(value, str) or not VERSION_RE.fullmatch(value):
        raise ValueError("version must be a semantic version in MAJOR.MINOR.PATCH form")
    return value


def _no_reparse(path):
    p = Path(path)
    st = p.lstat()
    if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
        raise ValueError(f"reparse point or symlink rejected: {p}")
    return st


def _copy_tree(source, destination):
    source, destination = Path(source), Path(destination)
    _no_reparse(source)
    destination.mkdir()
    for p in sorted(source.iterdir()):
        st = _no_reparse(p)
        if p.name == "__pycache__" or p.suffix == ".pyc":
            continue
        out = destination / p.name
        if stat.S_ISDIR(st.st_mode):
            _copy_tree(p, out)
        elif stat.S_ISREG(st.st_mode):
            shutil.copyfile(p, out)
        else:
            raise ValueError(f"special file rejected: {p}")


def _manifest(release, version):
    files = []
    for p in sorted(Path(release).rglob("*")):
        st = _no_reparse(p)
        if stat.S_ISDIR(st.st_mode):
            continue
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"special staged file rejected: {p}")
        files.append({"path": p.relative_to(release).as_posix(), "sha256": hashlib.sha256(p.read_bytes()).hexdigest(), "size": st.st_size})
    payload = {"schema_version": 1, "version": version, "files": files}
    target = Path(release) / "install-manifest.json"
    target.write_text(json.dumps(payload, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return payload


def verify_release(release):
    release = Path(release)
    raw = json.loads((release / "install-manifest.json").read_text(encoding="utf-8"))
    if raw.get("schema_version") != 1 or _version(raw.get("version")) != release.name:
        raise ValueError("invalid install manifest identity")
    expected = {}
    for item in raw.get("files", []):
        rel = item.get("path")
        q = Path(rel or "")
        if not rel or q.is_absolute() or ".." in q.parts or rel in expected or rel == "install-manifest.json":
            raise ValueError("invalid install manifest path")
        expected[rel] = item
    actual = set()
    for p in release.rglob("*"):
        if "__pycache__" in p.parts or p.suffix == ".pyc":
            continue
        st = _no_reparse(p)
        if stat.S_ISREG(st.st_mode):
            if p.name != "install-manifest.json":
                actual.add(p.relative_to(release).as_posix())
        elif not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"special release object: {p}")
    if actual != set(expected):
        raise ValueError("release file set mismatch")
    for rel, item in expected.items():
        p = release / rel
        st = _no_reparse(p)
        if not stat.S_ISREG(st.st_mode) or st.st_size != item.get("size") or hashlib.sha256(p.read_bytes()).hexdigest() != item.get("sha256"):
            raise ValueError(f"release integrity failure: {rel}")
    return raw


def _write_json(path, value):
    path = Path(path)
    tmp = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    tmp.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _task(root, mode, data_dir=None, socket_dir=None, approvers=(), builders=(), oversight=(), preserve=True):
    from .bootstrap import run_bootstrap
    return run_bootstrap(Path(root), mode, data_dir=data_dir, socket_dir=socket_dir,
                         approvers=approvers, builders=builders, oversight=oversight, preserve=preserve)


def install(prefix, version, *, data_dir, socket_dir, service_name="EngineeringGateSharedAuthority", service_sid=SYSTEM,
            approver_sids=(), builder_sids=(), oversight_sids=(), manifests=None, allow_existing_config=False):
    _windows_admin()
    if service_sid != SYSTEM:
        raise PlatformUnavailable("only LocalSystem service_sid S-1-5-18 is supported")
    version = _version(version)
    if not approver_sids:
        raise ValueError("at least one approver SID is required for installer health access")
    prefix = Path(prefix).absolute()
    manifests = Path(manifests) if manifests else ROOT / "packaging" / "manifests"
    from engineering_gate_packaging.manifests import load_manifests
    load_manifests(manifests)
    for ancestor in [prefix, *prefix.parents]:
        if ancestor.exists(): _no_reparse(ancestor)
    release = prefix / "releases" / version
    release.parent.mkdir(parents=True, exist_ok=True)
    if release.exists(): raise FileExistsError(release)
    pth = Path(sys.base_prefix) / "Lib" / "site-packages" / ("engineering_gate_release_" + re.sub(r"[^A-Za-z0-9_]", "_", service_name) + ".pth")
    installed = False
    try:
        release.mkdir()
        _copy_tree(ROOT / "engineering-gate", release / "engineering-gate")
        _copy_tree(manifests, release / "manifests")
        mf = _manifest(release, version)
        verify_release(release)
        if pth.exists(): raise FileExistsError(pth)
        pth.write_text(str(release / "engineering-gate") + "\n", encoding="utf-8")
        import win32service, win32serviceutil
        win32serviceutil.InstallService("engineering_gate_windows.shared_authority_service.SharedAuthorityService", service_name,
            "Engineering Gate Shared Authority", startType=win32service.SERVICE_DEMAND_START,
            errorControl=win32service.SERVICE_ERROR_NORMAL, userName=None)
        installed = True
        for key, value in (("data_dir", data_dir), ("socket_dir", socket_dir), ("service_sid", service_sid), ("release_version", version)):
            win32serviceutil.SetServiceCustomOption(service_name, key, str(value))
        _task(prefix, "provision", data_dir, socket_dir, approver_sids, builder_sids, oversight_sids, allow_existing_config)
        win32serviceutil.StartService(service_name)
        from engineering_gate_daemon.ipc import request
        from engineering_gate_platform.windows import WindowsAuthorityPlatform
        authority = WindowsAuthorityPlatform(expected_service_sid=SYSTEM)
        deadline, last = time.monotonic() + 60, None
        while time.monotonic() < deadline:
            try:
                last = request(str(Path(socket_dir) / "gate.sock"), operation="health", payload={}, request_id=uuid.uuid4().hex, platform=authority)
                if last.get("ok") and isinstance(last.get("data"), dict) and type(last["data"].get("schema_version")) is int:
                    break
            except Exception as exc: last = repr(exc)
            time.sleep(.25)
        else: raise RuntimeError(f"service health failed: {last}")
        state = {"version": version, "release": str(release), "service_name": service_name, "data_dir": str(data_dir),
                 "socket_dir": str(socket_dir), "service_sid": service_sid, "release_pth": str(pth), "staged_file_count": len(mf["files"])}
        _write_json(prefix / "current.json", state)
        _write_json(prefix / "install-state.json", state)
        return {"ok": True, "state": state, "health": last}
    except BaseException:
        if installed:
            try:
                _stop_service(service_name)
            except Exception: pass
            try:
                import win32serviceutil
                win32serviceutil.RemoveService(service_name)
            except Exception: pass
        pth.unlink(missing_ok=True)
        shutil.rmtree(release, ignore_errors=True)
        for p in (prefix / "current.json", prefix / "install-state.json"):
            p.unlink(missing_ok=True)
        raise


def _read_state(prefix):
    p = Path(prefix) / "install-state.json"
    state = json.loads(p.read_text(encoding="utf-8"))
    if state.get("release") != str(Path(prefix) / "releases" / state.get("version", "")):
        raise ValueError("install state release path mismatch")
    return state


def _stop_service(service_name, timeout=30):
    import subprocess
    try:
        import win32serviceutil
        win32serviceutil.StopService(service_name)
    except Exception:
        pass
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        query = subprocess.run(["sc.exe", "query", service_name], capture_output=True, text=True, timeout=10)
        if query.returncode != 0 or "STOPPED" in query.stdout:
            return True
        time.sleep(.25)
    return False


def health(prefix): return diagnose(prefix)


def diagnose(prefix):
    _windows_admin()
    results, errors = {}, []
    state = _read_state(prefix)
    try:
        _task(Path(prefix), "inspect", state["data_dir"], state["socket_dir"], preserve=True)
        results["protected_data"] = {"ok": True}
    except Exception as exc: errors.append("protected data: " + str(exc))
    try:
        results["manifest"] = verify_release(state["release"])
    except Exception as exc: errors.append("manifest: " + str(exc))
    try:
        import win32service
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        svc = win32service.OpenService(scm, state["service_name"], win32service.SERVICE_QUERY_STATUS)
        status = win32service.QueryServiceStatus(svc)
        results["service_running"] = status[1] == win32service.SERVICE_RUNNING
        if not results["service_running"]: errors.append("service is not RUNNING")
    except Exception as exc: errors.append("SCM: " + str(exc))
    try:
        from engineering_gate_daemon.ipc import request
        from engineering_gate_platform.windows import WindowsAuthorityPlatform
        h = request(str(Path(state["socket_dir"]) / "gate.sock"), operation="health", payload={}, request_id=uuid.uuid4().hex,
                    platform=WindowsAuthorityPlatform(expected_service_sid=SYSTEM))
        results["ipc_health"] = h
        if not h.get("ok"): errors.append("IPC health failed")
        elif h.get("data", {}).get("release_version") != state["version"]: errors.append("IPC release_version mismatch")
    except Exception as exc: errors.append("IPC: " + str(exc))
    return {"ok": not errors, "checks": results, "errors": errors, "state": state}


def uninstall(prefix):
    _windows_admin()
    state = _read_state(prefix)
    import win32serviceutil
    _stop_service(state["service_name"])
    win32serviceutil.RemoveService(state["service_name"])
    Path(state["release_pth"]).unlink(missing_ok=True)
    shutil.rmtree(state["release"], ignore_errors=False)
    for name in ("current.json", "install-state.json"):
        (Path(prefix) / name).unlink(missing_ok=True)
    return {"ok": True, "data_preserved": True, "data_dir": state["data_dir"], "socket_dir": state["socket_dir"]}

