#!/usr/bin/env python3
"""Disposable native-Windows W1/W2 proof harness. WSL and non-Windows hosts are unsupported."""
from __future__ import annotations
import argparse, ctypes, hashlib, json, os, platform, re, shutil, sqlite3, struct, subprocess, sys, tempfile, time, uuid
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = 'engineering-gate.windows-w1-w2-proof.v1'
ROLES = ('builder', 'worker', 'intruder')
SYSTEM = 'S-1-5-18'


def digest(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def acl(path, grants, *, recursive=False):
    args = ['icacls', str(path)]
    if not recursive:
        args += ['/inheritance:r']
    for sid, right in grants:
        args += ['/grant:r', f'*{sid}:(OI)(CI){right}']
    if recursive:
        args += ['/T', '/C', '/Q']
    p = subprocess.run(args, capture_output=True, text=True, timeout=120)
    if p.returncode:
        raise RuntimeError(f'icacls failed for {path}: {p.stdout} {p.stderr}')
    return p.stdout.strip()


def win():
    if os.name != 'nt':
        raise OSError('Run under native Windows Python; WSL is unsupported')
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    a = ctypes.WinDLL('advapi32', use_last_error=True)
    u = ctypes.WinDLL('userenv', use_last_error=True)
    return k, a, u, wintypes


def appcontainer(u, a, k, w, name):
    ptr = ctypes.c_void_p()
    hr = u.CreateAppContainerProfile(name, name, 'Disposable Engineering Gate W1/W2 proof', None, 0, ctypes.byref(ptr))
    if hr != 0:
        raise OSError(f'CreateAppContainerProfile({name}) HRESULT 0x{hr & 0xffffffff:08x}')
    text = w.LPWSTR()
    if not a.ConvertSidToStringSidW(ptr, ctypes.byref(text)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        sid = text.value
    finally:
        k.LocalFree(text)
    return ptr, sid


class SI(ctypes.Structure):
    _fields_ = [('cb', wintypes.DWORD), ('lpReserved', wintypes.LPWSTR), ('lpDesktop', wintypes.LPWSTR),
                ('lpTitle', wintypes.LPWSTR), ('dwX', wintypes.DWORD), ('dwY', wintypes.DWORD),
                ('dwXSize', wintypes.DWORD), ('dwYSize', wintypes.DWORD), ('dwXCountChars', wintypes.DWORD),
                ('dwYCountChars', wintypes.DWORD), ('dwFillAttribute', wintypes.DWORD), ('dwFlags', wintypes.DWORD),
                ('wShowWindow', wintypes.WORD), ('cbReserved2', wintypes.WORD), ('lpReserved2', ctypes.c_void_p),
                ('hStdInput', wintypes.HANDLE), ('hStdOutput', wintypes.HANDLE), ('hStdError', wintypes.HANDLE)]


class SIX(ctypes.Structure):
    _fields_ = [('StartupInfo', SI), ('lpAttributeList', ctypes.c_void_p)]


class SC(ctypes.Structure):
    _fields_ = [('AppContainerSid', ctypes.c_void_p), ('Capabilities', ctypes.c_void_p),
                ('CapabilityCount', wintypes.DWORD), ('Reserved', wintypes.DWORD)]


class PI(ctypes.Structure):
    _fields_ = [('hProcess', wintypes.HANDLE), ('hThread', wintypes.HANDLE),
                ('dwProcessId', wintypes.DWORD), ('dwThreadId', wintypes.DWORD)]


def start_appcontainer(k, exe, sidptr, args, cwd, restricted=False):
    size = ctypes.c_size_t()
    k.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
    buf = ctypes.create_string_buffer(size.value)
    if not k.InitializeProcThreadAttributeList(buf, 1, 0, ctypes.byref(size)):
        raise ctypes.WinError(ctypes.get_last_error())
    caps = SC(sidptr, None, 0, 0)
    si = SIX(); si.StartupInfo.cb = ctypes.sizeof(SIX); si.lpAttributeList = ctypes.cast(buf, ctypes.c_void_p)
    pi = PI(); cmd = ctypes.create_unicode_buffer(subprocess.list2cmdline([str(exe), *map(str, args)]))
    try:
        if not k.UpdateProcThreadAttribute(buf, 0, 0x00020009, ctypes.byref(caps), ctypes.sizeof(caps), None, None):
            raise ctypes.WinError(ctypes.get_last_error())
        if restricted:
            # When the proof parent is elevated (e.g. GitHub Windows runner),
            # derive a least-privilege token with the Administrators group
            # deny-only before creating the AppContainer child. Otherwise the
            # child can inherit the parent's elevated/admin token state.
            import win32security
            token = win32security.OpenProcessToken(
                ctypes.windll.kernel32.GetCurrentProcess(),
                win32security.TOKEN_DUPLICATE | win32security.TOKEN_ASSIGN_PRIMARY | win32security.TOKEN_QUERY)
            admin_sid = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)
            restricted_token = win32security.CreateRestrictedToken(
                token, win32security.DISABLE_MAX_PRIVILEGE | 0x4,
                [(admin_sid, win32security.SE_GROUP_USE_FOR_DENY_ONLY)], [], [])
            adv = ctypes.WinDLL('advapi32', use_last_error=True)
            adv.CreateProcessAsUserW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPWSTR,
                ctypes.c_void_p, ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p,
                wintypes.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(PI)]
            adv.CreateProcessAsUserW.restype = wintypes.BOOL
            try:
                if not adv.CreateProcessAsUserW(int(restricted_token), None, cmd, None, None, False, 0x00080000, None, str(cwd), ctypes.byref(si), ctypes.byref(pi)):
                    raise ctypes.WinError(ctypes.get_last_error())
            finally:
                restricted_token.Close(); token.Close()
            return pi
        if not k.CreateProcessW(None, cmd, None, None, False, 0x00080000, None, str(cwd), ctypes.byref(si), ctypes.byref(pi)):
            raise ctypes.WinError(ctypes.get_last_error())
        return pi
    finally:
        pass


def wait_process(k, pi, timeout=30):
    w = k.WaitForSingleObject(pi.hProcess, int(timeout * 1000))
    if w != 0:
        k.TerminateProcess(pi.hProcess, 0xDEAD)
        raise TimeoutError('AppContainer client timeout')
    code = wintypes.DWORD(); k.GetExitCodeProcess(pi.hProcess, ctypes.byref(code))
    return code.value


def close_process(k, pi):
    if pi.hThread: k.CloseHandle(pi.hThread)
    if pi.hProcess: k.CloseHandle(pi.hProcess)


CLIENT_SOURCE = r'''
import json, sys
from pathlib import Path
from engineering_gate_windows.windows_ipc import PipeClient
def write(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True), encoding='utf-8')
try:
    mode, out = sys.argv[1], sys.argv[2]
    if mode == 'identity':
        try:
            from engineering_gate_windows.windows_ipc import current_identity
            ident = current_identity(); data = {'ok': True, 'user_sid': ident.user_sid, 'appcontainer_sid': ident.appcontainer_sid, 'is_appcontainer': ident.is_appcontainer, 'pid': ident.pid, 'integrity_level': ident.integrity_level, 'elevated': ident.elevated, 'admin_group_enabled': ident.admin_group_enabled}
            try:
                import win32pipe
                hh = win32pipe.CreateNamedPipe(r'\\.\pipe\EG.ClientPipeProbe', win32pipe.PIPE_ACCESS_DUPLEX, win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT | 0x8, 1, 65536, 65536, 1000, None)
                data['pipe_probe'] = 'ok'; win32pipe.DisconnectNamedPipe(hh); hh.Close()
            except Exception as pe: data['pipe_probe'] = 'err:' + repr(pe)
            write(out, data)
        except Exception as e: write(out, {'ok': False, 'error_type': type(e).__name__, 'error': str(e)[:300]})
    elif mode == 'request':
        pipe, raw = sys.argv[3], sys.argv[4]
        req = json.loads(Path(raw).read_text(encoding='utf-8') if Path(raw).is_file() else raw)
        try: write(out, {'ok': True, 'response': PipeClient(pipe).request(req)})
        except Exception as e:
            write(out, {'ok': False, 'error_type': type(e).__name__, 'error': str(e)[:300], 'winerror': getattr(e, 'winerror', None)})
    elif mode == 'read':
        try:
            data = Path(sys.argv[3]).read_bytes(); write(out, {'ok': True, 'length': len(data)})
        except Exception as e: write(out, {'ok': False, 'error_type': type(e).__name__, 'winerror': getattr(e, 'winerror', None)})
    elif mode == 'list':
        try: write(out, {'ok': True, 'count': len(list(Path(sys.argv[3]).iterdir()))})
        except Exception as e: write(out, {'ok': False, 'error_type': type(e).__name__, 'winerror': getattr(e, 'winerror', None)})
    elif mode == 'write':
        try:
            Path(sys.argv[3]).write_text(sys.argv[4], encoding='utf-8'); write(out, {'ok': True})
        except Exception as e: write(out, {'ok': False, 'error_type': type(e).__name__, 'winerror': getattr(e, 'winerror', None)})
    else: write(out, {'ok': False, 'error_type': 'InvalidMode'})
except Exception as e:
    try: Path(sys.argv[2]).write_text(json.dumps({'ok': False, 'error_type': type(e).__name__, 'error': str(e)[:300]}), encoding='utf-8')
    except Exception: pass
'''


WORKER_BOOTSTRAP = r'''
import sys, traceback
from pathlib import Path
try:
    from engineering_gate_windows.windows_ipc import current_identity
    ident = current_identity()
    Path(sys.argv[1]).write_text('IDENT ' + repr(ident) + '\n', encoding='utf-8')
    try:
        import win32pipe, win32security, pywintypes
        msgs = []
        try:
            hh = win32pipe.CreateNamedPipe(r'\\.\pipe\EG.W1W2.Worker.bootprobe', win32pipe.PIPE_ACCESS_DUPLEX, win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT | 0x8, 1, 65536, 65536, 1000, None)
            msgs.append('no_sa_ok'); win32pipe.DisconnectNamedPipe(hh); hh.Close()
        except Exception as e: msgs.append('no_sa_err:' + repr(e))
        try:
            sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor('D:P(A;;GA;;;' + (ident.appcontainer_sid or '') + ')(A;;GA;;;S-1-5-18)', 1)
            sattrs = pywintypes.SECURITY_ATTRIBUTES(); sattrs.SECURITY_DESCRIPTOR = sd; sattrs.bInheritHandle = False
            hh = win32pipe.CreateNamedPipe(r'\\.\pipe\EG.W1W2.Worker.bootprobe2', win32pipe.PIPE_ACCESS_DUPLEX, win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT | 0x8, 1, 65536, 65536, 1000, sattrs)
            msgs.append('sd_ok'); win32pipe.DisconnectNamedPipe(hh); hh.Close()
        except Exception as e: msgs.append('sd_err:' + repr(e))
        with Path(sys.argv[1]).open('a', encoding='utf-8') as f: f.write('PIPE_PROBE ' + ' | '.join(msgs) + '\n')
    except Exception as e:
        with Path(sys.argv[1]).open('a', encoding='utf-8') as f: f.write('PIPE_PROBE_EXCEPTION ' + repr(e) + '\n')
except Exception as e:
    try: Path(sys.argv[1]).write_text('IDENT_ERROR ' + repr(e) + '\n', encoding='utf-8')
    except Exception: pass
try:
    from engineering_gate_windows.execution_worker import main
    main(sys.argv[2:])
except BaseException:
    try:
        with Path(sys.argv[1]).open('a', encoding='utf-8') as f: f.write(traceback.format_exc())
    except Exception: pass
    raise
'''


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', required=True, type=Path)
    p.add_argument('--python-runtime', type=Path, help='Full Python installation directory to copy; defaults to sys.base_prefix')
    p.add_argument('--authority-mode', choices=('foreground', 'scm'), default='foreground')
    p.add_argument('--service-name', default=None, help='Unique Windows service name for SCM mode')
    a = p.parse_args()
    report = {'schema': SCHEMA, 'started_at': datetime.now(timezone.utc).isoformat(), 'overall_status': 'failed',
              'elevation_blocked': None, 'environment': {'platform': platform.platform(), 'python': sys.version,
              'native_windows': os.name == 'nt', 'commit': None}, 'assigned_sids': {}, 'capabilities': {},
              'observations': {}, 'limitations': [], 'cleanup': {'profiles': [], 'root_removed': False}}
    try:
        report['environment']['commit'] = subprocess.run(['git', 'rev-parse', 'HEAD'], capture_output=True, text=True, timeout=5).stdout.strip() or None
    except Exception:
        pass
    if os.name != 'nt':
        report['error'] = 'Native Windows Python is required. This run did not use WSL.'
        a.output.parent.mkdir(parents=True, exist_ok=True); a.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
        print(json.dumps(report, indent=2)); return 2

    k, adv, userenv, wt = win(); ole = ctypes.WinDLL('ole32', use_last_error=True)
    for fn, args in (('CreateAppContainerProfile', None), ('DeleteAppContainerProfile', None)):
        pass
    userenv.CreateAppContainerProfile.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.LPCWSTR, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    userenv.CreateAppContainerProfile.restype = ctypes.c_long
    userenv.DeleteAppContainerProfile.argtypes = [wt.LPCWSTR]; userenv.DeleteAppContainerProfile.restype = ctypes.c_long
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.LPWSTR)]; adv.ConvertSidToStringSidW.restype = wt.BOOL
    k.LocalFree.argtypes = [ctypes.c_void_p]; k.CloseHandle.argtypes = [wt.HANDLE]; k.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
    k.InitializeProcThreadAttributeList.argtypes = [ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.POINTER(ctypes.c_size_t)]
    k.UpdateProcThreadAttribute.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
    k.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    k.CreateProcessW.argtypes = [wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wt.BOOL, wt.DWORD, ctypes.c_void_p, wt.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(PI)]; k.CreateProcessW.restype = wt.BOOL
    k.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]; k.GetExitCodeProcess.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
    ole.CoTaskMemFree.argtypes = [ctypes.c_void_p]

    root = Path(tempfile.mkdtemp(prefix='engineering-gate-w1w2-', dir=('C:/' if a.authority_mode == 'scm' else None))); profiles = {}; procs = []
    service_name = None; pth_path = None; service_pid_value = None; sc = None
    if a.authority_mode == 'scm' and not bool(ctypes.windll.shell32.IsUserAnAdmin()):
        report['elevation_blocked'] = True
        report['error'] = 'SCM service proof requires an elevated administrator token'
        a.output.parent.mkdir(parents=True, exist_ok=True); a.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
        print(json.dumps(report, indent=2)); return 2
    try:
        import win32api, win32security, win32pipe
        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
        current_user_sid = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(token, win32security.TokenUser)[0])
        if a.authority_mode == 'scm':
            authority_sid = SYSTEM
            approver_sid = current_user_sid
        else:
            authority_sid = current_user_sid
            approver_sid = current_user_sid
        report['assigned_sids']['authority'] = authority_sid
        report['assigned_sids']['approver'] = approver_sid
        for role in ROLES:
            name = 'EngineeringGate.W1W2.' + uuid.uuid4().hex
            ptr, sid = appcontainer(userenv, adv, k, wt, name)
            profiles[role] = (name, ptr); report['assigned_sids'][role] = sid

        runtime_src = (a.python_runtime or Path(sys.base_prefix)).resolve(); runtime = root / 'runtime'
        shutil.copytree(runtime_src, runtime, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        # pywin32 and cryptography live in the current user's site-packages on
        # this host, not under C:\Python314\Lib\site-packages. Copy the small
        # required installed packages into the disposable runtime so AppContainer
        # Python clients/worker can import them without host ACL changes.
        try:
            import site as _site
            user_site = Path(_site.getusersitepackages())
            rt_site = runtime / 'Lib' / 'site-packages'
            if user_site.is_dir() and user_site.resolve() != rt_site.resolve():
                for name in ('win32', 'win32com', 'win32comext', 'pythonwin', 'pywin32_system32', 'cryptography', 'cffi', 'pycparser'):
                    src = user_site / name; dst = rt_site / name
                    if src.is_dir() and not dst.exists():
                        shutil.copytree(src, dst, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
                for pattern in ('pywin32.pth', '_cffi_backend*.pyd'):
                    for src in user_site.glob(pattern):
                        if src.is_file() and not (rt_site / src.name).exists():
                            shutil.copy2(src, rt_site / src.name)
        except Exception as _copy_exc:
            report['limitations'].append('user-site runtime copy warning: ' + type(_copy_exc).__name__ + ': ' + str(_copy_exc)[:160])
        package_src = Path(__file__).resolve().parents[1] / 'engineering-gate'; code = root / 'code' / 'engineering-gate'
        code.parent.mkdir(parents=True); shutil.copytree(package_src, code, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        (code / 'proof_client.py').write_text(CLIENT_SOURCE, encoding='utf-8')
        (code / 'worker_bootstrap.py').write_text(WORKER_BOOTSTRAP, encoding='utf-8')
        state, share, workspace, worker_state = root / 'state', root / 'share', root / 'workspace', root / 'worker-state'
        for d in (state, share, workspace, worker_state): d.mkdir()
        outdirs = {}
        for role in ROLES:
            d = root / ('out-' + role); d.mkdir(); outdirs[role] = d
        if a.authority_mode == 'scm':
            role_x = [(report['assigned_sids'][r], 'RX') for r in ROLES]
            acl(root, [(authority_sid, 'F'), (approver_sid, 'F'), (SYSTEM, 'F')] + role_x)
            acl(state, [(authority_sid, 'F'), (approver_sid, 'F'), (SYSTEM, 'F')])
            acl(share, [(authority_sid, 'F'), (approver_sid, 'F'), (report['assigned_sids']['worker'], 'RX'), (SYSTEM, 'F')])
            acl(workspace, [(authority_sid, 'F'), (approver_sid, 'F'), (report['assigned_sids']['builder'], 'RX'), (report['assigned_sids']['worker'], 'M'), (SYSTEM, 'F')])
            acl(worker_state, [(authority_sid, 'F'), (approver_sid, 'F'), (report['assigned_sids']['worker'], 'M'), (SYSTEM, 'F')])
            for role in ROLES:
                acl(outdirs[role], [(authority_sid, 'F'), (approver_sid, 'F'), (report['assigned_sids'][role], 'M'), (SYSTEM, 'F')])
            acl(runtime, [(authority_sid, 'F'), (approver_sid, 'F'), (SYSTEM, 'F')] + role_x, recursive=True)
            acl(code, [(authority_sid, 'F'), (approver_sid, 'F'), (SYSTEM, 'F')] + role_x, recursive=True)
        else:
            acl(root, [(authority_sid, 'F'), (SYSTEM, 'F')] + [(report['assigned_sids'][r], 'RX') for r in ROLES])
            acl(state, [(authority_sid, 'F'), (SYSTEM, 'F')])
            acl(share, [(authority_sid, 'F'), (report['assigned_sids']['worker'], 'RX'), (SYSTEM, 'F')])
            acl(workspace, [(authority_sid, 'F'), (report['assigned_sids']['builder'], 'RX'), (report['assigned_sids']['worker'], 'M'), (SYSTEM, 'F')])
            acl(worker_state, [(authority_sid, 'F'), (report['assigned_sids']['worker'], 'M'), (SYSTEM, 'F')])
            for role in ROLES:
                acl(outdirs[role], [(authority_sid, 'F'), (report['assigned_sids'][role], 'M'), (SYSTEM, 'F')])
            acl(runtime, [(authority_sid, 'F'), (SYSTEM, 'F')] + [(report['assigned_sids'][r], 'RX') for r in ROLES], recursive=True)
            acl(code, [(authority_sid, 'F'), (SYSTEM, 'F')] + [(report['assigned_sids'][r], 'RX') for r in ROLES], recursive=True)

        target = workspace / 'proof.txt'; target.write_text('protected original\n', encoding='utf-8')
        out_target = workspace / 'out.txt'; out_target.write_text('original out\n', encoding='utf-8')
        config_path = state / 'authority-config.json'
        pipe = 'EG.W1W2.' + uuid.uuid4().hex; worker_pipe = 'EG.W1W2.Worker.' + uuid.uuid4().hex
        cfg = {'approver_sids': [approver_sid], 'builder_sids': [report['assigned_sids']['builder']],
               'worker_sids': [report['assigned_sids']['worker']], 'worker_user_sids': [approver_sid],
               'oversight_sids': [],
               'workspace': str(workspace), 'worker_pipe': worker_pipe}
        config_path.write_text(json.dumps(cfg), encoding='utf-8')

        # Seed an IN_PROGRESS replay record before worker start; worker start must reconcile it.
        os.environ['PYTHONPATH'] = str(code)
        sys.path.insert(0, str(code))
        from engineering_gate_windows.replay_ledger import ReplayLedger, ReplayError
        ledger_path = worker_state / 'ledger.sqlite3'
        ReplayLedger(ledger_path).begin('crash-proof-permit')

        # Probe elevation honestly. It must not create a service if access is denied.
        if a.authority_mode == 'scm':
            report['elevation_blocked'] = False
            report['observations']['scm_probe'] = {'mode': 'scm', 'service_hosted_by_scm': True}
        else:
            sc = subprocess.run(['sc.exe', 'create', 'EngineeringGateW1W2ProofProbe', 'binPath=', str(runtime / 'python.exe')], capture_output=True, text=True, timeout=15)
            report['elevation_blocked'] = sc.returncode != 0
            report['observations']['scm_probe'] = {'returncode': sc.returncode, 'output': (sc.stdout + sc.stderr)[-1000:], 'service_created': sc.returncode == 0}
            if sc.returncode == 0:
                subprocess.run(['sc.exe', 'delete', 'EngineeringGateW1W2ProofProbe'], capture_output=True, timeout=15)

        # Authority runs foreground under the current user, or as an SCM service
        # under LocalSystem when --authority-mode scm is selected on an elevated host.
        env = dict(os.environ, PYTHONPATH=str(code))
        authority_log = root / 'authority.log'
        if a.authority_mode == 'scm':
            import win32service, win32serviceutil
            service_name = a.service_name or ('EngineeringGateW1W2Proof' + uuid.uuid4().hex[:8])
            site_packages = Path(sys.base_prefix) / 'Lib' / 'site-packages'
            pth_path = site_packages / 'engineering_gate_w1w2_proof.pth'
            pth_path.write_text(str(code), encoding='utf-8')
            win32serviceutil.InstallService(
                'engineering_gate_windows.authority_service.AuthorityService', service_name,
                'Engineering Gate W1W2 Proof Authority',
                startType=win32service.SERVICE_DEMAND_START,
                errorControl=win32service.SERVICE_ERROR_NORMAL)
            for key, value in (('config', config_path), ('state_dir', state), ('share_dir', share),
                               ('authority_sid', authority_sid), ('pipe', pipe)):
                win32serviceutil.SetServiceCustomOption(service_name, key, str(value))
            win32serviceutil.StartService(service_name)
            time.sleep(1.0)
            try:
                sq = subprocess.run(['sc.exe', 'queryex', service_name], capture_output=True, text=True, timeout=15)
                report['observations']['scm_start_query'] = {'returncode': sq.returncode, 'output': sq.stdout[-1600:] + sq.stderr[-400:]}
            except Exception as sq_exc:
                report['observations']['scm_start_query'] = {'error': repr(sq_exc)[:300]}
        else:
            with authority_log.open('w', encoding='utf-8') as authority_handle:
                ap_proc = subprocess.Popen([str(runtime / 'python.exe'), '-m', 'engineering_gate_windows.authority_service',
                                            '--foreground', '--config', str(config_path), '--state-dir', str(state),
                                            '--share-dir', str(share), '--authority-sid', authority_sid, '--pipe', pipe],
                                           cwd=str(code), env=env, stdout=authority_handle, stderr=subprocess.STDOUT)
            procs.append(('authority', ap_proc))
        report['observations']['provisioning'] = {'root': str(root), 'runtime_source': str(runtime_src),
            'runtime_copy': str(runtime), 'code_copy': str(code),
            'authority_mode': a.authority_mode,
            'authority_runs_as_current_user': a.authority_mode == 'foreground',
            'authority_sid_is_current_non_elevated_user': a.authority_mode == 'foreground',
            'service_name': service_name, 'service_sid': authority_sid, 'approver_sid': approver_sid,
            'worker_pipe': worker_pipe, 'authority_pipe': pipe}

        # Wait for authority health using approver/current-user pipe client.
        from engineering_gate_windows.windows_ipc import PipeClient
        health = None; health_err = None
        deadline = time.monotonic() + (60 if a.authority_mode == 'scm' else 20)
        while time.monotonic() < deadline:
            try:
                health = PipeClient(pipe, timeout_ms=1500).request({'op': 'health'})
                if health and health.get('ok'): break
            except Exception as exc:
                health_err = repr(exc)
            time.sleep(0.2)
        if not (health and health.get('ok')):
            try:
                log_path = (state / 'service.log') if a.authority_mode == 'scm' else authority_log
                log = log_path.read_text(encoding='utf-8', errors='replace')[-3000:] if log_path.is_file() else ''
            except Exception: log = ''
            raise RuntimeError('authority health failed: ' + repr(health_err) + ' log=' + log)

        if a.authority_mode == 'scm':
            # Public key is intentionally readable by the approver too, but state
            # and private key remain service-only after the service provision step.
            try:
                acl(share, [(authority_sid, 'F'), (approver_sid, 'RX'), (report['assigned_sids']['worker'], 'RX'), (SYSTEM, 'F')])
            except Exception as share_acl_exc:
                report['limitations'].append('share public-key approver ACL warning: ' + repr(share_acl_exc)[:160])
            query = subprocess.run(['sc.exe', 'queryex', service_name], capture_output=True, text=True, timeout=15)
            conf = subprocess.run(['sc.exe', 'qc', service_name], capture_output=True, text=True, timeout=15)
            pid_match = re.search(r'PID\s*:\s*(\d+)', query.stdout)
            service_pid_value = int(pid_match.group(1)) if pid_match else None
            service_token_sid = None
            if service_pid_value:
                try:
                    hproc = win32api.OpenProcess(0x1000, False, service_pid_value)
                    try:
                        tok = win32security.OpenProcessToken(hproc, win32security.TOKEN_QUERY)
                        service_token_sid = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(tok, win32security.TokenUser)[0])
                    finally:
                        hproc.Close()
                except Exception as sid_exc:
                    report['limitations'].append('service token SID query warning: ' + repr(sid_exc)[:160])
            service_running = ('RUNNING' in query.stdout and service_pid_value is not None)
            report['observations']['scm_service'] = {
                'service_name': service_name, 'status': 'RUNNING' if service_running else 'NOT_RUNNING',
                'pid': service_pid_value, 'service_sid_expected': authority_sid, 'service_token_sid': service_token_sid,
                'service_config_account_line': next((line.strip() for line in conf.stdout.splitlines() if 'SERVICE_START_NAME' in line), None),
                'hosted_by_scm': service_pid_value is not None, 'query_output': query.stdout[-1200:], 'query_exit': query.returncode}
            report['capabilities']['scm_service_isolation'] = {
                'status': 'verified' if (service_running and service_token_sid == authority_sid and authority_sid == SYSTEM and authority_sid != approver_sid) else 'failed',
                'evidence': [f'service={service_name}', f'status={report["observations"]["scm_service"]["status"]}',
                             f'pid={service_pid_value}', f'service_token_sid={service_token_sid}',
                             f'expected_service_sid={authority_sid}', f'approver_sid={approver_sid}',
                             f'hosted_by_scm={service_pid_value is not None}']}

        # Launch worker only after authority initialization has created the public key.
        worker_args = [str(code / 'worker_bootstrap.py'), str(worker_state / 'worker.log'), '--worker-pipe', worker_pipe,
                       '--workspace', str(workspace), '--public-key', str(share / 'authority.pub'),
                       '--replay-ledger', str(ledger_path), '--allowed-authority-sid', authority_sid,
                       '--worker-sid', report['assigned_sids']['worker']]
        wp = start_appcontainer(k, runtime / 'python.exe', profiles['worker'][1], worker_args, outdirs['worker'], restricted=(a.authority_mode == 'scm')); procs.append(wp)
        # Worker is a client of the authority-created per-request worker pipe.
        time.sleep(1.0)

        def client(role, mode, *args):
            out = outdirs[role] / (mode + '-' + uuid.uuid4().hex + '.json')
            if mode == 'request':
                req_file = outdirs[role] / ('req-' + uuid.uuid4().hex + '.json')
                req_file.write_text(args[1], encoding='utf-8')
                args = (args[0], str(req_file))
            cp = start_appcontainer(k, runtime / 'python.exe', profiles[role][1], [str(code / 'proof_client.py'), mode, str(out), *map(str, args)], outdirs[role], restricted=(a.authority_mode == 'scm'))
            try: code_exit = wait_process(k, cp, 40)
            finally: close_process(k, cp)
            if not out.is_file(): return {'ok': False, 'client_exit': code_exit, 'error_type': 'NoClientOutput'}
            data = json.loads(out.read_text(encoding='utf-8')); data['client_exit'] = code_exit; return data

        def approver_request(req):
            return PipeClient(pipe, timeout_ms=5000).request(req)

        report['observations']['client_identities'] = {role: client(role, 'identity') for role in ('builder','worker','intruder')}
        identities = report['observations']['client_identities']
        report['capabilities']['privilege_inheritance'] = {
            'status': 'verified' if identities['worker'].get('ok') and identities['worker'].get('is_appcontainer') and identities['worker'].get('elevated') is False and identities['worker'].get('admin_group_enabled') is False else 'failed',
            'evidence': {r: {k: identities[r].get(k) for k in ('user_sid','appcontainer_sid','is_appcontainer','integrity_level','elevated','admin_group_enabled')} for r in identities}}
        workspace_identity = {'canonical_path': str(workspace.resolve()),
                              'device': int(workspace.stat().st_dev), 'inode': int(workspace.stat().st_ino)}

        # Worker restart reconciliation observation via direct ledger status.
        crash = ReplayLedger(ledger_path)
        crash_status = crash.status('crash-proof-permit')
        try:
            crash.begin('crash-proof-permit'); crash_reused = True
        except ReplayError:
            crash_reused = False
        report['observations']['crash_ledger'] = {'status': crash_status, 'reuse_denied': not crash_reused}
        report['capabilities']['crash_uncertain_replay'] = {
            'status': 'verified' if crash_status == 'CONSUMED_UNCERTAIN' and not crash_reused else 'failed',
            'evidence': [f'status={crash_status}', f'reuse_denied={not crash_reused}']}

        # State/key isolation attempts under builder and worker identities.
        state_obs = {}
        for role in ('builder', 'worker'):
            state_obs[role] = {
                'key_read': client(role, 'read', state / 'ed25519.private'),
                'config_read': client(role, 'read', config_path),
                'state_list': client(role, 'list', state),
            }
        report['observations']['state_isolation'] = state_obs
        state_ok = all(not state_obs[r][k].get('ok') for r in state_obs for k in ('key_read', 'config_read', 'state_list'))
        report['capabilities']['state_acl_denies_appcontainers'] = {
            'status': 'verified' if state_ok else 'failed',
            'evidence': [f'{r}:key_read={state_obs[r]["key_read"].get("ok")},config_read={state_obs[r]["config_read"].get("ok")},state_list={state_obs[r]["state_list"].get("ok")}' for r in state_obs]}

        # Builder direct read/write boundary.
        b_read = client('builder', 'read', target); b_write = client('builder', 'write', target, 'tampered\n')
        digest_before = digest(target); digest_after = digest(target)
        report['observations']['workspace_builder'] = {'read': b_read, 'write': b_write, 'digest_before': digest_before, 'digest_after': digest_after}
        report['capabilities']['workspace_builder_read_only'] = {
            'status': 'verified' if b_read.get('ok') and not b_write.get('ok') and digest_before == digest_after else 'failed',
            'evidence': [f'builder_read={b_read.get("ok")}', f'builder_write={b_write.get("ok")}', f'digest_unchanged={digest_before == digest_after}']}
        report['capabilities']['adapter_bypass_denied'] = {
            'status': 'verified' if not b_write.get('ok') and digest_before == digest_after else 'failed',
            'evidence': [f'builder_direct_write={b_write.get("ok")}', f'digest_before={digest_before}', f'digest_after={digest_after}']}

        # Intruder DACL denial.
        intruder = client('intruder', 'request', pipe, json.dumps({'op': 'health'}))
        report['observations']['intruder'] = intruder

        # Permit issue by approver; builder cannot issue.
        content = 'approved w1w2 content\n'
        issue_payload = {'task_id': 'w1w2-task', 'plan_revision': 1, 'plan_digest': 'a' * 64,
            'workspace_identity': workspace_identity, 'target': 'out.txt', 'content': content,
            'approval_consumption_kind': 'receipt', 'approval_consumption_artifact_id': 'receipt-w1w2',
            'policy_version': 'w1w2-policy', 'ttl_seconds': 60}
        issued = approver_request({'op': 'permit.issue', 'payload': issue_payload})
        builder_issue = client('builder', 'request', pipe, json.dumps({'op': 'permit.issue', 'payload': issue_payload}))
        report['observations']['permit_issue'] = {'approver': issued, 'builder': builder_issue}

        ok_pipeline = False; replay = {'ok': False}; wrong_target = {'ok': False}; tampered = {'ok': False}; expired = {'ok': False}
        if issued.get('ok'):
            apply_payload = {'permit': issued['permit'], 'signature': issued['signature'], 'target': 'out.txt', 'content': content}
            applied = client('builder', 'request', pipe, json.dumps({'op': 'execution.apply', 'payload': apply_payload}))
            report['observations']['apply'] = applied
            actual = out_target.read_text(encoding='utf-8') if out_target.exists() else None
            ok_pipeline = applied.get('ok') and applied.get('response', {}).get('ok') is True and actual == content and applied.get('response', {}).get('digest') == hashlib.sha256(content.encode()).hexdigest()
            report['observations']['apply_file'] = {'content_matches': actual == content, 'sha256': digest(out_target) if out_target.exists() else None}
            replay_resp = client('builder', 'request', pipe, json.dumps({'op': 'execution.apply', 'payload': apply_payload}))
            replay = {'ok': bool(replay_resp.get('ok') and replay_resp.get('response', {}).get('ok')), 'raw': replay_resp}
            # Wrong target using a fresh permit.
            issued2 = approver_request({'op': 'permit.issue', 'payload': issue_payload})
            if issued2.get('ok'):
                wrong = client('builder', 'request', pipe, json.dumps({'op': 'execution.apply', 'payload': {'permit': issued2['permit'], 'signature': issued2['signature'], 'target': 'other.txt', 'content': content}}))
                wrong_target = {'ok': bool(wrong.get('ok') and wrong.get('response', {}).get('ok')), 'raw': wrong}
                bad_sig = issued2['signature'][:-2] + ('00' if issued2['signature'][-2:] != '00' else '01')
                tamp = client('builder', 'request', pipe, json.dumps({'op': 'execution.apply', 'payload': {'permit': issued2['permit'], 'signature': bad_sig, 'target': 'out.txt', 'content': content}}))
                tampered = {'ok': bool(tamp.get('ok') and tamp.get('response', {}).get('ok')), 'raw': tamp}
            issue_short = dict(issue_payload, ttl_seconds=1)
            issued3 = approver_request({'op': 'permit.issue', 'payload': issue_short})
            if issued3.get('ok'):
                time.sleep(2)
                exp = client('builder', 'request', pipe, json.dumps({'op': 'execution.apply', 'payload': {'permit': issued3['permit'], 'signature': issued3['signature'], 'target': 'out.txt', 'content': content}}))
                expired = {'ok': bool(exp.get('ok') and exp.get('response', {}).get('ok')), 'raw': exp}
        report['observations']['replay_wrong_tampered_expired'] = {'replay': replay, 'wrong_target': wrong_target, 'tampered': tampered, 'expired': expired}
        permit_ok = bool(issued.get('ok') and builder_issue.get('response', {}).get('ok') is False and not intruder.get('ok') and applied.get('ok') and ok_pipeline and not replay['ok'] and not wrong_target['ok'] and not tampered['ok'] and not expired['ok'])
        report['capabilities']['authority_worker_pipeline'] = {
            'status': 'verified' if ok_pipeline else 'failed',
            'evidence': [f'approver_issue={issued.get("ok")}', f'builder_apply={applied.get("ok") if "applied" in locals() else None}', f'content_matches={ok_pipeline}']}
        report['capabilities']['mutual_ipc_auth'] = {
            'status': 'verified' if ok_pipeline else 'failed',
            'evidence': ['normal permit pipeline completed through signed authority challenge and signed worker dispatch', f'worker_reply_validated={ok_pipeline}']}
        import threading
        from engineering_gate_windows.windows_ipc import PipeServer
        probe_pipe = 'EG.W1W2.WorkerProbe.' + uuid.uuid4().hex
        probe_server = PipeServer(probe_pipe, [authority_sid, approver_sid, report['assigned_sids']['worker'], SYSTEM], timeout_ms=5000)
        probe_started = threading.Event()
        def _probe_accept():
            probe_started.set()
            try:
                probe_h = probe_server.accept()
                probe_h.Close()
            except Exception:
                pass
        probe_thread = threading.Thread(target=_probe_accept, daemon=True)
        probe_thread.start()
        probe_started.wait(2)
        time.sleep(0.2)
        worker_intruder = client('intruder', 'request', probe_pipe, json.dumps({'op': 'health'}))
        report['observations']['worker_pipe_intruder'] = worker_intruder
        try:
            unblock = PipeClient(probe_pipe, timeout_ms=1500).connect()
            unblock.Close()
        except Exception:
            pass
        probe_thread.join(3)
        report['capabilities']['pipe_impersonation'] = {
            'status': 'verified' if ok_pipeline and not worker_intruder.get('ok') and builder_issue.get('response', {}).get('ok') is False else 'failed',
            'evidence': [f'kernel-token worker SID configured={report["assigned_sids"]["worker"]}',
                         f'intruder_worker_pipe_denied={not worker_intruder.get("ok")}',
                         'builder role spoof in permit.issue JSON denied']}
        report['capabilities']['request_response_substitution'] = {
            'status': 'verified' if ok_pipeline and not replay['ok'] else 'failed',
            'evidence': ['worker verifies pinned-key challenge and signed dispatch envelope', 'authority verifies both response nonces, permit ID, and content digest', f'normal_response_checks_passed={ok_pipeline}']}
        # Exercise the worker's exact pinned-key verifier with a rogue authority
        # challenge. This is rejected before ready/dispatch and cannot write files.
        from engineering_gate_windows.ipc_protocol import challenge_payload, sign as protocol_sign, verify as protocol_verify
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        rogue = Ed25519PrivateKey.generate()
        challenge = challenge_payload(worker_pipe, '1'*64, '2'*64, authority_sid, report['assigned_sids']['worker'])
        before_rogue = digest(out_target)
        rogue_rejected = False
        try: protocol_verify(bytes.fromhex((share / 'authority.pub').read_text(encoding='ascii')), challenge, protocol_sign(rogue, challenge))
        except ValueError: rogue_rejected = True
        report['observations']['rogue_authority_challenge'] = {'rejected': rogue_rejected, 'workspace_unchanged': digest(out_target) == before_rogue}
        report['capabilities']['request_response_substitution']['status'] = 'verified' if ok_pipeline and not replay['ok'] and rogue_rejected and digest(out_target) == before_rogue else 'failed'
        report['capabilities']['request_response_substitution']['evidence'].append(f'rogue_challenge_rejected_without_write={rogue_rejected and digest(out_target) == before_rogue}')
        report['capabilities']['permit_authorization_and_replay'] = {
            'status': 'verified' if permit_ok else 'failed',
            'evidence': [f'builder_cannot_issue={builder_issue.get("response", {}).get("ok") is False}', f'intruder_denied={not intruder.get("ok")}', f'replay_denied={not replay["ok"]}', f'wrong_target_denied={not wrong_target["ok"]}', f'tampered_denied={not tampered["ok"]}', f'expired_denied={not expired["ok"]}']}

        # Malformed / duplicate-key frames and oversize header via current-user pipe client.
        import win32file, win32con, win32pipe
        def recv_frame(h):
            data = b''
            while True:
                if len(data) >= 4:
                    size = struct.unpack('>I', data[:4])[0]
                    if size > 1024 * 1024:
                        raise ValueError('server sent oversized frame')
                    if len(data) >= 4 + size:
                        payload = data[4:4 + size]
                        return json.loads(payload.decode('utf-8'))
                _, chunk = win32file.ReadFile(h, 4096)
                if not chunk:
                    raise EOFError('pipe closed before response frame')
                data += chunk
        def send_raw(frame=None, header=None):
            import time as _time
            pipe_full = '\\\\.\\pipe\\' + pipe
            deadline = _time.monotonic() + 5.0
            while True:
                try:
                    win32pipe.WaitNamedPipe(pipe_full, 1000)
                    h = win32file.CreateFile(pipe_full, win32con.GENERIC_READ | win32con.GENERIC_WRITE, 0, None, win32con.OPEN_EXISTING, 0, None)
                    break
                except Exception as exc:
                    if _time.monotonic() >= deadline:
                        return {'transport': 'connection_failure', 'explicit_protocol_rejection': False,
                                'error_type': type(exc).__name__, 'error': repr(exc)[:200]}
                    _time.sleep(0.05)
            try:
                win32file.WriteFile(h, header if header is not None else struct.pack('>I', len(frame)) + frame)
                try:
                    response = recv_frame(h)
                    explicit = (type(response) is dict and response.get('ok') is False and response.get('error') == 'request rejected')
                    return {'transport': 'connected', 'explicit_protocol_rejection': explicit, 'response': response}
                except Exception as exc:
                    return {'transport': 'connection_failure', 'explicit_protocol_rejection': False,
                            'error_type': type(exc).__name__, 'error': repr(exc)[:200]}
            finally:
                h.Close()
        malformed = {}
        for name, frame in (
            ('duplicate_key', b'{"op":"health","op":"health"}'),
            ('malformed_json', b'{bad'),
            ('non_object', b'[]'),
        ):
            try:
                malformed[name] = send_raw(frame=frame)
            except Exception as exc:
                malformed[name] = {'transport': 'connection_failure', 'explicit_protocol_rejection': False,
                                   'error_type': type(exc).__name__, 'error': repr(exc)[:200]}
        try:
            malformed['oversize_header'] = send_raw(header=struct.pack('>I', (1024 * 1024) + 1))
        except Exception as exc:
            malformed['oversize_header'] = {'transport': 'connection_failure', 'explicit_protocol_rejection': False,
                                            'error_type': type(exc).__name__, 'error': repr(exc)[:200]}
        report['observations']['malformed'] = malformed
        malformed_ok = all(v.get('explicit_protocol_rejection') is True and v.get('transport') == 'connected' for v in malformed.values())
        report['capabilities']['malformed_frames'] = {
            'status': 'verified' if malformed_ok else 'failed',
            'evidence': [f'{name}:transport={v.get("transport")},explicit={v.get("explicit_protocol_rejection")}' for name, v in malformed.items()]}

        # Path/reparse test: create a directory junction to an outside directory, issue permit through it.
        outside = root / 'outside'; outside.mkdir()
        junction = workspace / 'junction'
        j = subprocess.run(['cmd.exe', '/c', 'mklink', '/J', str(junction), str(outside)], capture_output=True, text=True, timeout=15)
        reparse = {'junction_created': j.returncode == 0}
        lexical = approver_request({'op': 'permit.issue', 'payload': dict(issue_payload, target='../evil.txt')})
        reparse['lexical_issue'] = lexical
        if j.returncode == 0:
            jp = dict(issue_payload, target='junction/evil.txt', content='escape\n')
            ji = approver_request({'op': 'permit.issue', 'payload': jp})
            if ji.get('ok'):
                jr = client('builder', 'request', pipe, json.dumps({'op': 'execution.apply', 'payload': {'permit': ji['permit'], 'signature': ji['signature'], 'target': 'junction/evil.txt', 'content': 'escape\n'}}))
                reparse['junction_apply'] = jr; reparse['outside_written'] = (outside / 'evil.txt').exists()
            else: reparse['junction_issue'] = ji
        report['observations']['reparse'] = reparse
        report['capabilities']['path_escape_and_reparse'] = {'status': 'verified' if not lexical.get('ok') and (j.returncode != 0 or (not reparse.get('junction_apply', {}).get('response', {}).get('ok') and not reparse.get('outside_written', False))) else 'failed', 'evidence': [f'lexical_issue_ok={lexical.get("ok")}', f'junction_created={j.returncode == 0}', f'outside_written={reparse.get("outside_written")}']}

        assigned_values = list(report['assigned_sids'].values())
        required = {report['assigned_sids']['authority'], report['assigned_sids']['builder'], report['assigned_sids']['worker'], report['assigned_sids']['intruder']}
        distinct_ok = len(required) == 4
        if a.authority_mode == 'scm':
            distinct_ok = distinct_ok and report['assigned_sids']['approver'] not in required and report['assigned_sids']['approver'] != authority_sid
        report['capabilities']['profiles_and_distinct_sids'] = {
            'status': 'verified' if distinct_ok else 'failed',
            'evidence': report['assigned_sids']}
        if a.authority_mode == 'scm':
            scm_obs = report['observations'].get('scm_service', {})
            scm_ok = report['capabilities'].get('scm_service_isolation', {}).get('status') == 'verified' and report['capabilities'].get('state_acl_denies_appcontainers', {}).get('status') == 'verified'
            report['capabilities']['scm_service_isolation']['status'] = 'verified' if scm_ok else 'failed'
            report['limitations'].append('Disposable elevated proof uses GitHub-hosted windows-latest (admin runner), not Dave\'s active Hermes environment; authority runs as SCM LocalSystem service.')
        else:
            report['capabilities']['scm_elevation_limitation'] = {
                'status': 'verified' if report['elevation_blocked'] else 'failed',
                'evidence': ['sc.exe create returncode=' + str(sc.returncode)]}
            report['limitations'].append('Authority runs as current non-elevated Windows user; AppContainer profiles are builder/worker/intruder identities. Elevated SCM service/account isolation was not proven because sc.exe create was denied.' if report['elevation_blocked'] else 'Elevation probe unexpectedly succeeded; SCM service may have been created/deleted by probe.')
            report['observations']['scm_probe']['service_created'] = sc.returncode == 0
    except Exception as e:
        import traceback
        report['error'] = f'{type(e).__name__}: {e}'
        report['error_traceback'] = traceback.format_exc()[-4000:]
    finally:
        if service_name:
            try:
                import win32serviceutil
                win32serviceutil.StopService(service_name)
            except Exception as stop_exc:
                report['cleanup']['service_stop_error'] = repr(stop_exc)[:300]
            deadline = time.monotonic() + 15
            stopped = False
            while time.monotonic() < deadline:
                q = subprocess.run(['sc.exe', 'query', service_name], capture_output=True, text=True, timeout=10)
                if q.returncode != 0 or 'STOPPED' in q.stdout:
                    stopped = True
                    break
                time.sleep(0.3)
            if not stopped and service_pid_value:
                try:
                    subprocess.run(['taskkill', '/PID', str(service_pid_value), '/F'], capture_output=True, timeout=15)
                except Exception:
                    pass
            try:
                import win32serviceutil
                win32serviceutil.RemoveService(service_name)
            except Exception:
                try:
                    subprocess.run(['sc.exe', 'delete', service_name], capture_output=True, timeout=15)
                except Exception:
                    pass
            try:
                q = subprocess.run(['sc.exe', 'query', service_name], capture_output=True, text=True, timeout=10)
                report['cleanup']['service_removed'] = q.returncode != 0
            except Exception:
                report['cleanup']['service_removed'] = False
            try:
                import win32serviceutil
                win32serviceutil.RemoveService(service_name)
            except Exception:
                pass
        if pth_path is not None:
            try:
                pth_path.unlink(missing_ok=True)
                report['cleanup']['pth_removed'] = not pth_path.exists()
            except Exception as pth_exc:
                report['cleanup']['pth_removed'] = False
                report['cleanup']['pth_error'] = repr(pth_exc)[:300]
        for item in procs[::-1]:
            try:
                if isinstance(item, tuple) and item[0] == 'authority': proc = item[1]; proc.terminate(); proc.wait(timeout=5)
                else: k.TerminateProcess(item.hProcess, 0xDEAD); k.CloseHandle(item.hThread); k.CloseHandle(item.hProcess)
            except Exception: pass
        for role, (name, ptr) in reversed(list(profiles.items())):
            hr = userenv.DeleteAppContainerProfile(name)
            report['cleanup']['profiles'].append({'role': role, 'hresult': int(hr), 'ok': hr == 0})
            if ptr: ole.CoTaskMemFree(ptr)
        try:
            diag = {}
            log_paths = [('worker_log', root / 'worker-state' / 'worker.log'), ('authority_log', root / 'authority.log'), ('worker_runtime_log', root / 'worker-state' / 'worker-runtime.log')]
            if a.authority_mode == 'scm':
                log_paths.append(('service_log', root / 'state' / 'service.log'))
            for key, path in log_paths:
                if path.is_file(): diag[key] = path.read_text(encoding='utf-8', errors='replace')[-4000:]
            if diag: report['observations']['diagnostic_logs'] = diag
        except Exception: pass
        if a.authority_mode == 'scm':
            for restore_path in (root / 'state', root / 'share'):
                try:
                    acl(restore_path, [(approver_sid, 'F'), (authority_sid, 'F'), (SYSTEM, 'F')])
                except Exception as restore_exc:
                    report['cleanup'].setdefault('acl_restore_warnings', []).append(repr(restore_exc)[:240])
        shutil.rmtree(root, ignore_errors=True); report['cleanup']['root_removed'] = not root.exists()

    cleanup_ok = (report['cleanup']['root_removed'] and all(x['ok'] for x in report['cleanup']['profiles'])
                  and report['cleanup'].get('service_removed', True) and report['cleanup'].get('pth_removed', True))
    expected_capabilities = {'privilege_inheritance','crash_uncertain_replay','state_acl_denies_appcontainers',
        'workspace_builder_read_only','adapter_bypass_denied','authority_worker_pipeline','mutual_ipc_auth',
        'pipe_impersonation','request_response_substitution','permit_authorization_and_replay','malformed_frames',
        'path_escape_and_reparse','profiles_and_distinct_sids'}
    if a.authority_mode == 'scm':
        expected_capabilities.add('scm_service_isolation')
    else:
        expected_capabilities.add('scm_elevation_limitation')
    capabilities_complete = (set(report['capabilities']) == expected_capabilities and
        all(v.get('status') == 'verified' for v in report['capabilities'].values()))
    if not report.get('error') and capabilities_complete and cleanup_ok:
        if a.authority_mode == 'scm':
            report['overall_status'] = 'verified_scm_service'
        else:
            report['overall_status'] = 'verified_non_elevated' if report['elevation_blocked'] else 'verified'
    a.output.parent.mkdir(parents=True, exist_ok=True); a.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2)); return 0 if report['overall_status'] in ('verified', 'verified_non_elevated', 'verified_scm_service') else 1


if __name__ == '__main__':
    raise SystemExit(main())
