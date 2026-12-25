"""Launch the native Windows verification worker under an AppContainer."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid

SYSTEM_SID = "S-1-5-18"


def _win():
    if os.name != "nt":
        raise OSError("Windows verification worker requires native Windows")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    userenv = ctypes.WinDLL("userenv", use_last_error=True)
    return kernel, adv, userenv


class _STARTUPINFO(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR), ("lpDesktop", wintypes.LPWSTR),
                ("lpTitle", wintypes.LPWSTR), ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
                ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD), ("dwXCountChars", wintypes.DWORD),
                ("dwYCountChars", wintypes.DWORD), ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD), ("lpReserved2", ctypes.c_void_p),
                ("hStdInput", wintypes.HANDLE), ("hStdOutput", wintypes.HANDLE), ("hStdError", wintypes.HANDLE)]


class _STARTUPINFOEX(ctypes.Structure):
    _fields_ = [("StartupInfo", _STARTUPINFO), ("lpAttributeList", ctypes.c_void_p)]


class _SECURITY_CAPABILITIES(ctypes.Structure):
    _fields_ = [("AppContainerSid", ctypes.c_void_p), ("Capabilities", ctypes.c_void_p),
                ("CapabilityCount", wintypes.DWORD), ("Reserved", wintypes.DWORD)]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
                ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD)]


def _sid_pointer(adv, kernel, sid):
    adv.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    adv.ConvertStringSidToSidW.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel.LocalFree.restype = wintypes.HLOCAL
    ptr = ctypes.c_void_p()
    if not adv.ConvertStringSidToSidW(sid, ctypes.byref(ptr)):
        raise ctypes.WinError(ctypes.get_last_error())
    return ptr


def _start_appcontainer(kernel, exe, sidptr, args, cwd, *, restricted=False):
    size = ctypes.c_size_t()
    kernel.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
    buf = ctypes.create_string_buffer(size.value)
    if not kernel.InitializeProcThreadAttributeList(buf, 1, 0, ctypes.byref(size)):
        raise ctypes.WinError(ctypes.get_last_error())
    caps = _SECURITY_CAPABILITIES(sidptr, None, 0, 0)
    si = _STARTUPINFOEX()
    si.StartupInfo.cb = ctypes.sizeof(_STARTUPINFOEX)
    si.lpAttributeList = ctypes.cast(buf, ctypes.c_void_p)
    pi = _PROCESS_INFORMATION()
    cmd = ctypes.create_unicode_buffer(subprocess.list2cmdline([str(exe), *map(str, args)]))
    if not kernel.UpdateProcThreadAttribute(buf, 0, 0x00020009, ctypes.byref(caps), ctypes.sizeof(caps), None, None):
        raise ctypes.WinError(ctypes.get_last_error())
    if restricted:
        import win32security
        token = win32security.OpenProcessToken(ctypes.windll.kernel32.GetCurrentProcess(),
            win32security.TOKEN_DUPLICATE | win32security.TOKEN_ASSIGN_PRIMARY | win32security.TOKEN_QUERY)
        admin_sid = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)
        restricted_token = win32security.CreateRestrictedToken(token, win32security.DISABLE_MAX_PRIVILEGE,
            [(admin_sid, win32security.SE_GROUP_USE_FOR_DENY_ONLY)], [], [])
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        adv.CreateProcessAsUserW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPWSTR,
            ctypes.c_void_p, ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p,
            wintypes.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(_PROCESS_INFORMATION)]
        adv.CreateProcessAsUserW.restype = wintypes.BOOL
        try:
            if not adv.CreateProcessAsUserW(int(restricted_token), None, cmd, None, None, False,
                                            0x00080000, None, str(cwd), ctypes.byref(si), ctypes.byref(pi)):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            restricted_token.Close()
            token.Close()
        return pi
    if not kernel.CreateProcessW(None, cmd, None, None, False, 0x00080000, None, str(cwd),
                                 ctypes.byref(si), ctypes.byref(pi)):
        raise ctypes.WinError(ctypes.get_last_error())
    return pi


def _wait_process(kernel, pi, timeout):
    if kernel.WaitForSingleObject(pi.hProcess, int(timeout * 1000)) != 0:
        kernel.TerminateProcess(pi.hProcess, 0xDEAD)
        raise TimeoutError("verification worker process timeout")
    code = wintypes.DWORD()
    kernel.GetExitCodeProcess(pi.hProcess, ctypes.byref(code))
    return code.value


def _close_process(kernel, pi):
    if pi.hThread:
        kernel.CloseHandle(pi.hThread)
    if pi.hProcess:
        kernel.CloseHandle(pi.hProcess)


def _grant_acl(path, grants, *, recursive=False):
    p = Path(path)
    args = ["icacls", str(p)]
    if recursive:
        args += ["/T", "/C", "/Q"]
    else:
        args += ["/inheritance:r"]
    is_dir = p.is_dir()
    for sid, right in grants:
        flags = "(OI)(CI)" if is_dir else ""
        args += ["/grant:r", f"*{sid}:{flags}{right}"]
    result = subprocess.run(args, capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise RuntimeError("icacls failed: " + (result.stderr or result.stdout)[-300:])


def run_worker_job(job, *, runtime_python, code_root, verifier_sid, controller_sid, timeout=120,
                   cancellation_marker=None, cancellation_public_key=None):
    if os.name != "nt":
        raise OSError("Windows verification worker requires native Windows")
    kernel, adv, _ = _win()
    runtime_python = Path(runtime_python)
    code_root = Path(code_root)
    if not runtime_python.is_file() or not code_root.is_dir():
        raise ValueError("verification runtime or code root is unavailable")
    work = Path(tempfile.mkdtemp(prefix="engineering-gate-verify-"))
    pointer = None
    pi = None
    try:
        _grant_acl(work, [(controller_sid, "F"), (SYSTEM_SID, "F"), (verifier_sid, "RX")])
        input_dir = work / "input"
        outdir = work / "out"
        input_dir.mkdir()
        outdir.mkdir()
        _grant_acl(input_dir, [(controller_sid, "F"), (SYSTEM_SID, "F"), (verifier_sid, "RX")])
        _grant_acl(outdir, [(controller_sid, "F"), (SYSTEM_SID, "F"), (verifier_sid, "M")])
        job_path = input_dir / ("job-" + uuid.uuid4().hex + ".json")
        output_path = outdir / ("result-" + uuid.uuid4().hex + ".json")
        job = dict(job)
        job["output_path"] = str(output_path)
        if cancellation_marker is not None:
            if cancellation_public_key is None:
                raise ValueError("cancellation public key required with marker")
            marker_file = input_dir / "cancel.marker"
            key_file = input_dir / "cancel.pub"
            marker_file.write_bytes(bytes(cancellation_marker))
            key_file.write_bytes(bytes(cancellation_public_key))
            _grant_acl(marker_file, [(controller_sid, "F"), (SYSTEM_SID, "F"), (verifier_sid, "RX")])
            _grant_acl(key_file, [(controller_sid, "F"), (SYSTEM_SID, "F"), (verifier_sid, "RX")])
            job["cancellation_marker"] = str(marker_file)
            job["cancellation_public_key"] = str(key_file)
        job_path.write_text(json.dumps(job, sort_keys=True), encoding="utf-8")
        _grant_acl(job_path, [(controller_sid, "F"), (SYSTEM_SID, "F"), (verifier_sid, "RX")])
        pointer = _sid_pointer(adv, kernel, verifier_sid)
        old_pythonpath = os.environ.get("PYTHONPATH")
        os.environ["PYTHONPATH"] = str(code_root) + ((os.pathsep + old_pythonpath) if old_pythonpath else "")
        try:
            restricted = bool(ctypes.windll.shell32.IsUserAnAdmin())
            pi = _start_appcontainer(kernel, runtime_python, pointer,
                ["-m", "engineering_gate_windows_verification.worker",
                 "--job", str(job_path), "--output", str(output_path)],
                outdir, restricted=restricted)
        finally:
            if old_pythonpath is None:
                os.environ.pop("PYTHONPATH", None)
            else:
                os.environ["PYTHONPATH"] = old_pythonpath
        code = _wait_process(kernel, pi, timeout)
        _close_process(kernel, pi)
        pi = None
        if not output_path.is_file():
            raise RuntimeError("verification worker produced no result")
        document = json.loads(output_path.read_text(encoding="utf-8"))
        if not document.get("ok"):
            raise RuntimeError("verification worker failed: " + str(document.get("error", "worker error"))[:300])
        return document["result"]
    finally:
        if pi is not None:
            _close_process(kernel, pi)
        if pointer is not None:
            kernel.LocalFree(pointer)
        shutil.rmtree(work, ignore_errors=True)


__all__ = ["run_worker_job"]
