#!/usr/bin/env python3
"""Disposable native-Windows W3 verification-worker proof.

Runs the verification worker as a low-integrity AppContainer identity. The
worker itself validates the immutable snapshot/manifest, executes approved
python-unittest commands in a Job Object, enforces output/time/cancellation
caps and returns bounded evidence; an independent supervisor validates it.
"""
from __future__ import annotations
import argparse, ctypes, hashlib, json, os, platform, shutil, socket, subprocess, sys, tempfile, threading, time, uuid
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = 'engineering-gate.windows-w3-verification-proof.v1'
SYSTEM = 'S-1-5-18'


def digest(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def acl(path, grants, *, recursive=False):
    args = ['icacls', str(path)]
    is_dir = Path(path).is_dir()
    if not recursive:
        args += ['/inheritance:r']
    for sid, right in grants:
        flags = '(OI)(CI)' if is_dir else ''
        args += ['/grant:r', f'*{sid}:{flags}{right}']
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
    hr = u.CreateAppContainerProfile(name, name, 'Disposable Engineering Gate W3 proof', None, 0, ctypes.byref(ptr))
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
    if not k.UpdateProcThreadAttribute(buf, 0, 0x00020009, ctypes.byref(caps), ctypes.sizeof(caps), None, None):
        raise ctypes.WinError(ctypes.get_last_error())
    if restricted:
        import win32security
        token = win32security.OpenProcessToken(ctypes.windll.kernel32.GetCurrentProcess(),
            win32security.TOKEN_DUPLICATE | win32security.TOKEN_ASSIGN_PRIMARY | win32security.TOKEN_QUERY)
        admin_sid = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)
        restricted_token = win32security.CreateRestrictedToken(token, win32security.DISABLE_MAX_PRIVILEGE | 0x4,
            [(admin_sid, win32security.SE_GROUP_USE_FOR_DENY_ONLY)], [], [])
        adv = ctypes.WinDLL('advapi32', use_last_error=True)
        adv.CreateProcessAsUserW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPWSTR,
            ctypes.c_void_p, ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p,
            wintypes.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(PI)]
        adv.CreateProcessAsUserW.restype = wintypes.BOOL
        try:
            if not adv.CreateProcessAsUserW(int(restricted_token), None, cmd, None, None, False,
                                            0x00080000, None, str(cwd), ctypes.byref(si), ctypes.byref(pi)):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            restricted_token.Close(); token.Close()
        return pi
    if not k.CreateProcessW(None, cmd, None, None, False, 0x00080000, None, str(cwd), ctypes.byref(si), ctypes.byref(pi)):
        raise ctypes.WinError(ctypes.get_last_error())
    return pi


def wait_process(k, pi, timeout=45):
    if k.WaitForSingleObject(pi.hProcess, int(timeout * 1000)) != 0:
        k.TerminateProcess(pi.hProcess, 0xDEAD)
        raise TimeoutError('AppContainer process timeout')
    code = wintypes.DWORD(); k.GetExitCodeProcess(pi.hProcess, ctypes.byref(code))
    return code.value


def close_process(k, pi):
    if pi.hThread: k.CloseHandle(pi.hThread)
    if pi.hProcess: k.CloseHandle(pi.hProcess)


PROBE_SOURCE = r'''
import json, socket, sys
from pathlib import Path
def write(path, value): Path(path).write_text(json.dumps(value, sort_keys=True), encoding='utf-8')
mode, out = sys.argv[1], sys.argv[2]
try:
    if mode == 'write':
        try:
            Path(sys.argv[3]).write_text(sys.argv[4], encoding='utf-8'); write(out, {'ok': True})
        except Exception as e: write(out, {'ok': False, 'error_type': type(e).__name__, 'winerror': getattr(e, 'winerror', None)})
    elif mode == 'read':
        try: write(out, {'ok': True, 'length': len(Path(sys.argv[3]).read_bytes())})
        except Exception as e: write(out, {'ok': False, 'error_type': type(e).__name__, 'winerror': getattr(e, 'winerror', None)})
    elif mode == 'net':
        try:
            s = socket.create_connection((sys.argv[3], int(sys.argv[4])), timeout=2)
            s.close(); write(out, {'ok': True})
        except Exception as e: write(out, {'ok': False, 'error_type': type(e).__name__, 'error': str(e)[:200]})
    else: write(out, {'ok': False, 'error_type': 'InvalidMode'})
except Exception as e:
    try: write(out, {'ok': False, 'error_type': type(e).__name__, 'error': str(e)[:200]})
    except Exception: pass
'''

TEST_SOURCE = r'''
import os
import socket
import stat
import sys
import time
import unittest
from pathlib import Path

class AcceptanceTests(unittest.TestCase):
    def test_acceptance_ok(self):
        self.assertEqual(2 + 2, 4)

    def test_snapshot_readonly(self):
        with self.assertRaises(PermissionError):
            Path(__file__).open('a').write('x')

class TimeoutTests(unittest.TestCase):
    def test_sleep(self):
        time.sleep(8)
        self.assertTrue(True)

class OutputTests(unittest.TestCase):
    def test_flood(self):
        sys.stderr.write('output-flood-' + ('x' * 20000))
        sys.stderr.flush()
        self.assertTrue(True)

class CancelTests(unittest.TestCase):
    def test_sleep(self):
        time.sleep(8)
        self.assertTrue(True)

class MemoryTests(unittest.TestCase):
    def test_alloc(self):
        data = bytearray(256 * 1024 * 1024)
        self.assertEqual(len(data), 256 * 1024 * 1024)
'''


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', required=True, type=Path)
    p.add_argument('--python-runtime', type=Path)
    a = p.parse_args()
    report = {'schema': SCHEMA, 'started_at': datetime.now(timezone.utc).isoformat(),
              'overall_status': 'failed', 'environment': {'platform': platform.platform(),
              'python': sys.version, 'native_windows': os.name == 'nt'},
              'capabilities': {}, 'observations': {}, 'limitations': [], 'cleanup': {'profiles': [], 'root_removed': False}}
    if os.name != 'nt':
        report['error'] = 'Native Windows Python is required. This run did not use WSL.'
        a.output.parent.mkdir(parents=True, exist_ok=True); a.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
        print(json.dumps(report, indent=2)); return 2
    k, adv, userenv, wt = win(); ole = ctypes.WinDLL('ole32', use_last_error=True)
    userenv.CreateAppContainerProfile.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.LPCWSTR, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    userenv.CreateAppContainerProfile.restype = ctypes.c_long
    userenv.DeleteAppContainerProfile.argtypes = [wt.LPCWSTR]; userenv.DeleteAppContainerProfile.restype = ctypes.c_long
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.LPWSTR)]; adv.ConvertSidToStringSidW.restype = wt.BOOL
    k.LocalFree.argtypes = [ctypes.c_void_p]; k.CloseHandle.argtypes = [wt.HANDLE]; k.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
    k.InitializeProcThreadAttributeList.argtypes = [ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.POINTER(ctypes.c_size_t)]
    k.UpdateProcThreadAttribute.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
    k.CreateProcessW.argtypes = [wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wt.BOOL, wt.DWORD, ctypes.c_void_p, wt.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(PI)]; k.CreateProcessW.restype = wt.BOOL
    k.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]; k.GetExitCodeProcess.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
    ole.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    import win32api, win32security
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    controller_sid = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(token, win32security.TokenUser)[0])
    is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    report['assigned_sids'] = {'controller': controller_sid}
    root = Path(tempfile.mkdtemp(prefix='engineering-gate-w3-', dir=('C:/' if is_admin else None)))
    profiles = {}; procs = []
    try:
        name = 'EngineeringGate.W3.' + uuid.uuid4().hex
        ptr, verifier_sid = appcontainer(userenv, adv, k, wt, name)
        profiles['verifier'] = (name, ptr); report['assigned_sids']['verifier'] = verifier_sid
        runtime_src = (a.python_runtime or Path(sys.base_prefix)).resolve(); runtime = root / 'runtime'
        shutil.copytree(runtime_src, runtime, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        try:
            import site as _site
            user_site = Path(_site.getusersitepackages())
            rt_site = runtime / 'Lib' / 'site-packages'
            if user_site.is_dir() and user_site.resolve() != rt_site.resolve():
                for pkg in ('win32', 'win32com', 'win32comext', 'pythonwin', 'pywin32_system32', 'cryptography', 'cffi', 'pycparser'):
                    src = user_site / pkg; dst = rt_site / pkg
                    if src.is_dir() and not dst.exists():
                        shutil.copytree(src, dst, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
                for pattern in ('pywin32.pth', '_cffi_backend*.pyd'):
                    for src in user_site.glob(pattern):
                        if src.is_file() and not (rt_site / src.name).exists():
                            shutil.copy2(src, rt_site / src.name)
        except Exception as exc:
            report['limitations'].append('runtime package copy warning: ' + repr(exc)[:160])
        code = root / 'code' / 'engineering-gate'
        code.parent.mkdir(parents=True)
        shutil.copytree(Path(__file__).resolve().parents[1] / 'engineering-gate', code, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        (code / 'w3_probe.py').write_text(PROBE_SOURCE, encoding='utf-8')
        workspace = root / 'workspace'; snapshot_root = root / 'snapshots'; input_dir = root / 'input'
        outdir = root / 'out-verifier'; state_dir = root / 'state'
        for d in (workspace, snapshot_root, input_dir, outdir, state_dir):
            d.mkdir(parents=True)
        (workspace / 'tests').mkdir()
        (workspace / 'tests' / '__init__.py').write_text('', encoding='utf-8')
        (workspace / 'tests' / 'test_acceptance.py').write_text(TEST_SOURCE, encoding='utf-8')
        (workspace / 'README.txt').write_text('snapshot source\n', encoding='utf-8')
        (state_dir / 'secret.txt').write_text('controller secret\n', encoding='utf-8')
        acl(root, [(controller_sid, 'F'), (SYSTEM, 'F'), (verifier_sid, 'RX')])
        acl(runtime, [(controller_sid, 'F'), (SYSTEM, 'F'), (verifier_sid, 'RX')], recursive=True)
        acl(code, [(controller_sid, 'F'), (SYSTEM, 'F'), (verifier_sid, 'RX')], recursive=True)
        acl(workspace, [(controller_sid, 'F'), (SYSTEM, 'F'), (verifier_sid, 'RX')])
        acl(input_dir, [(controller_sid, 'F'), (SYSTEM, 'F'), (verifier_sid, 'RX')])
        acl(outdir, [(controller_sid, 'F'), (SYSTEM, 'F'), (verifier_sid, 'M')])
        acl(state_dir, [(controller_sid, 'F'), (SYSTEM, 'F')])
        sys.path.insert(0, str(code))
        os.environ['PYTHONPATH'] = str(code)
        from engineering_gate_windows_verification.snapshot import create_snapshot, verify_snapshot
        from engineering_gate_windows_verification.manifest import build_manifest
        from engineering_gate_windows_verification.evidence import validate_evidence
        from engineering_gate_windows_verification.adapters import selectors
        from engineering_gate_core.cancellation import build_cancellation_payload, write_cancellation_marker

        def make_snapshot(source=workspace):
            snap = create_snapshot(source, snapshot_root)
            acl(snap['path'], [(controller_sid, 'F'), (SYSTEM, 'F'), (verifier_sid, 'RX')], recursive=True)
            return snap

        def make_manifest(snap, selector, *, timeout=20, cap=65536, memory=128 * 1024 * 1024, active=4):
            test_file = 'tests/test_acceptance.py'
            file_digest = hashlib.sha256((Path(snap['path']) / test_file).read_bytes()).hexdigest()
            argv = [str(runtime / 'python.exe'), '-m', 'unittest', '-v', selector]
            test = {'test_id': 'test-1', 'criterion_ids': ['c1'], 'argv': argv, 'timeout_seconds': timeout,
                    'output_cap_bytes': cap, 'test_file_digests': [[test_file, file_digest]],
                    'adapter': 'python-unittest', 'required_test_ids': list(selectors(argv))}
            manifest = build_manifest(task_id='w3-task', plan_revision=1, plan_digest='a' * 64,
                                      snapshot=snap, acceptance_criteria=[['c1', 'acceptance criterion']],
                                      required_tests=[test])
            return manifest, {'memory_bytes': memory, 'active_process_limit': active,
                              'cpu_timeout_seconds': max(1, timeout)}

        def launch_probe(mode, *args):
            out = outdir / ('probe-' + mode + '-' + uuid.uuid4().hex + '.json')
            cp = start_appcontainer(k, runtime / 'python.exe', profiles['verifier'][1],
                                    [str(code / 'w3_probe.py'), mode, str(out), *map(str, args)], outdir, restricted=is_admin)
            try: code_exit = wait_process(k, cp, 20)
            finally: close_process(k, cp)
            if not out.is_file(): return {'ok': False, 'client_exit': code_exit, 'error_type': 'NoClientOutput'}
            data = json.loads(out.read_text(encoding='utf-8')); data['client_exit'] = code_exit; return data

        def run_worker(job, timeout=60):
            job_path = input_dir / ('job-' + uuid.uuid4().hex + '.json')
            job_path.write_text(json.dumps(job), encoding='utf-8')
            acl(job_path, [(controller_sid, 'F'), (SYSTEM, 'F'), (verifier_sid, 'RX')])
            out = outdir / ('result-' + uuid.uuid4().hex + '.json')
            cp = start_appcontainer(k, runtime / 'python.exe', profiles['verifier'][1],
                                    ['-m', 'engineering_gate_windows_verification.worker',
                                     '--job', str(job_path), '--output', str(out)], outdir, restricted=is_admin)
            try: code_exit = wait_process(k, cp, timeout)
            finally: close_process(k, cp)
            if not out.is_file(): return {'ok': False, 'error_type': 'NoWorkerOutput', 'client_exit': code_exit}
            data = json.loads(out.read_text(encoding='utf-8')); data['client_exit'] = code_exit; return data

        snap = make_snapshot()
        manifest, limits = make_manifest(snap, 'tests.test_acceptance.AcceptanceTests.test_acceptance_ok')
        job = {'manifest': manifest, 'snapshot_path': snap['path'], 'output_path': str(outdir / 'result-acceptance.json'), 'limits': limits}
        accepted_run = run_worker(job)
        report['observations']['acceptance'] = accepted_run
        accepted_result = accepted_run.get('result', {})
        accepted_validation = validate_evidence(manifest, snap['path'], accepted_result) if accepted_run.get('ok') else {'accepted': False, 'reason': 'worker failed'}
        report['observations']['acceptance_validation'] = accepted_validation
        report['capabilities']['trusted_evidence'] = {'status': 'verified' if accepted_validation.get('accepted') and accepted_result.get('results') and accepted_result['results'][0].get('exit_code') == 0 else 'failed',
            'evidence': [f"worker_ok={accepted_run.get('ok')}", f"supervisor_accepted={accepted_validation.get('accepted')}", f"reason={accepted_validation.get('reason')}"]}

        # Probe isolation from the verifier identity.
        snap_file = Path(snap['path']) / 'README.txt'
        read_ok = launch_probe('read', snap_file)
        snap_write = launch_probe('write', snap_file, 'tamper')
        workspace_write = launch_probe('write', workspace / 'README.txt', 'tamper')
        state_read = launch_probe('read', state_dir / 'secret.txt')
        listener = socket.socket(); listener.bind(('127.0.0.1', 0)); listener.listen(1)
        port = listener.getsockname()[1]
        try:
            net_probe = launch_probe('net', '127.0.0.1', port)
        finally:
            listener.close()
        report['observations']['isolation_probes'] = {'snapshot_read': read_ok, 'snapshot_write': snap_write,
            'workspace_write': workspace_write, 'state_read': state_read, 'network_probe': net_probe}
        report['capabilities']['immutable_snapshot'] = {'status': 'verified' if read_ok.get('ok') and not snap_write.get('ok') and not workspace_write.get('ok') and verify_snapshot(snap) == manifest['snapshot_tree_digest'] else 'failed',
            'evidence': [f"snapshot_read={read_ok.get('ok')}", f"snapshot_write={snap_write.get('ok')}", f"workspace_write={workspace_write.get('ok')}", f"snapshot_digest_unchanged={verify_snapshot(snap) == manifest['snapshot_tree_digest']}"]}
        report['capabilities']['network_isolation'] = {'status': 'verified' if not net_probe.get('ok') else 'failed',
            'evidence': [f"verifier_tcp_probe_ok={net_probe.get('ok')}", f"error={net_probe.get('error_type')}"]}
        report['capabilities']['credential_isolation'] = {'status': 'verified' if not state_read.get('ok') else 'failed',
            'evidence': [f"verifier_state_read={state_read.get('ok')}"]}

        # Timeout, output cap, cancellation, tampered snapshot and memory-limit scenarios.
        timeout_manifest, timeout_limits = make_manifest(snap, 'tests.test_acceptance.TimeoutTests.test_sleep', timeout=1)
        timeout_run = run_worker({'manifest': timeout_manifest, 'snapshot_path': snap['path'], 'output_path': str(outdir / 'result-timeout.json'), 'limits': timeout_limits})
        timeout_result = timeout_run.get('result', {})
        timeout_validation = validate_evidence(timeout_manifest, snap['path'], timeout_result) if timeout_run.get('ok') else {'accepted': False}
        report['observations']['timeout'] = {'worker': timeout_run, 'validation': timeout_validation}
        report['capabilities']['timeout_evidence'] = {'status': 'verified' if timeout_result.get('results') and timeout_result['results'][0].get('timed_out') is True and not timeout_validation.get('accepted') else 'failed',
            'evidence': [f"timed_out={timeout_result.get('results', [{}])[0].get('timed_out')}", f"accepted={timeout_validation.get('accepted')}"]}

        cap_manifest, cap_limits = make_manifest(snap, 'tests.test_acceptance.OutputTests.test_flood', timeout=10, cap=1024)
        cap_run = run_worker({'manifest': cap_manifest, 'snapshot_path': snap['path'], 'output_path': str(outdir / 'result-cap.json'), 'limits': cap_limits})
        cap_result = cap_run.get('result', {})
        cap_validation = validate_evidence(cap_manifest, snap['path'], cap_result) if cap_run.get('ok') else {'accepted': False}
        report['observations']['output_cap'] = {'worker': cap_run, 'validation': cap_validation}
        report['capabilities']['output_cap'] = {'status': 'verified' if cap_result.get('results') and cap_result['results'][0].get('output_over_cap') is True and not cap_validation.get('accepted') else 'failed',
            'evidence': [f"output_over_cap={cap_result.get('results', [{}])[0].get('output_over_cap')}", f"accepted={cap_validation.get('accepted')}"]}

        mem_manifest, mem_limits = make_manifest(snap, 'tests.test_acceptance.MemoryTests.test_alloc', timeout=10, memory=32 * 1024 * 1024)
        mem_run = run_worker({'manifest': mem_manifest, 'snapshot_path': snap['path'], 'output_path': str(outdir / 'result-memory.json'), 'limits': mem_limits})
        mem_result = mem_run.get('result', {})
        mem_validation = validate_evidence(mem_manifest, snap['path'], mem_result) if mem_run.get('ok') else {'accepted': False}
        mem_results = mem_result.get('results') or [{}]
        mem_limits_obs = mem_results[0].get('job_limits', {})
        report['observations']['memory_limit'] = {'worker': mem_run, 'validation': mem_validation}
        report['capabilities']['resource_limits'] = {'status': 'verified' if mem_limits_obs.get('job_memory_limit') == 32 * 1024 * 1024 and mem_limits_obs.get('active_process_limit') == 4 and mem_results[0].get('exit_code') != 0 and not mem_validation.get('accepted') else 'failed',
            'evidence': [f"job_memory_limit={mem_limits_obs.get('job_memory_limit')}", f"active_process_limit={mem_limits_obs.get('active_process_limit')}", f"per_job_user_time_limit={mem_limits_obs.get('per_job_user_time_limit_100ns')}", f"exit_code={mem_results[0].get('exit_code')}", f"accepted={mem_validation.get('accepted')}"]}

        # Signed cancellation.
        cancel_manifest, cancel_limits = make_manifest(snap, 'tests.test_acceptance.CancelTests.test_sleep', timeout=5)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        private = Ed25519PrivateKey.generate(); public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        pub_path = input_dir / 'cancel.pub'; pub_path.write_bytes(public)
        marker_path = input_dir / 'cancel.json'
        cancel_job_path = input_dir / 'cancel-job.json'
        cancel_job = {'manifest': cancel_manifest, 'snapshot_path': snap['path'], 'output_path': str(outdir / 'result-cancel.json'),
                      'limits': cancel_limits, 'cancellation_marker': str(marker_path), 'cancellation_public_key': str(pub_path)}
        cancel_job_path.write_text(json.dumps(cancel_job), encoding='utf-8')
        for f in (pub_path, cancel_job_path):
            acl(f, [(controller_sid, 'F'), (SYSTEM, 'F'), (verifier_sid, 'RX')])
        cancel_out = outdir / 'result-cancel.json'
        cp = start_appcontainer(k, runtime / 'python.exe', profiles['verifier'][1],
                                ['-m', 'engineering_gate_windows_verification.worker',
                                 '--job', str(cancel_job_path), '--output', str(cancel_out)], outdir, restricted=is_admin)
        time.sleep(1.0)
        payload = build_cancellation_payload('w3-task', 1, 'a' * 64, 1001, 'proof cancellation')
        write_cancellation_marker(marker_path, payload, private)
        acl(marker_path, [(controller_sid, 'F'), (SYSTEM, 'F'), (verifier_sid, 'RX')])
        try: cancel_exit = wait_process(k, cp, 20)
        finally: close_process(k, cp)
        cancel_run = json.loads(cancel_out.read_text(encoding='utf-8')) if cancel_out.is_file() else {'ok': False, 'error_type': 'NoWorkerOutput'}
        cancel_result = cancel_run.get('result', {})
        cancel_validation = validate_evidence(cancel_manifest, snap['path'], cancel_result) if cancel_run.get('ok') else {'accepted': False}
        report['observations']['cancellation'] = {'worker': cancel_run, 'validation': cancel_validation, 'exit_code': cancel_exit}
        report['capabilities']['cancellation'] = {'status': 'verified' if cancel_result.get('results') and cancel_result['results'][0].get('cancelled') is True and not cancel_validation.get('accepted') else 'failed',
            'evidence': [f"cancelled={cancel_result.get('results', [{}])[0].get('cancelled')}", f"accepted={cancel_validation.get('accepted')}"]}

        # Tampered snapshot must be rejected before execution.
        tamper_snap = make_snapshot()
        tamper_manifest, tamper_limits = make_manifest(tamper_snap, 'tests.test_acceptance.AcceptanceTests.test_acceptance_ok')
        with open(Path(tamper_snap['path']) / 'README.txt', 'a', encoding='utf-8') as f: f.write('tampered\n')
        tamper_run = run_worker({'manifest': tamper_manifest, 'snapshot_path': tamper_snap['path'], 'output_path': str(outdir / 'result-tamper.json'), 'limits': tamper_limits})
        report['observations']['tampered_snapshot'] = tamper_run
        report['capabilities']['tampered_snapshot_rejected'] = {'status': 'verified' if not tamper_run.get('ok') else 'failed',
            'evidence': [f"worker_ok={tamper_run.get('ok')}", f"error_type={tamper_run.get('error_type')}"]}

        report['observations']['cleanup_snapshot_digests'] = {'acceptance': verify_snapshot(snap)}
    except Exception as exc:
        import traceback
        report['error'] = f'{type(exc).__name__}: {exc}'
        report['error_traceback'] = traceback.format_exc()[-4000:]
    finally:
        for role, (name, ptr) in reversed(list(profiles.items())):
            hr = userenv.DeleteAppContainerProfile(name)
            report['cleanup']['profiles'].append({'role': role, 'hresult': int(hr), 'ok': hr == 0})
            if ptr: ole.CoTaskMemFree(ptr)
        shutil.rmtree(root, ignore_errors=True); report['cleanup']['root_removed'] = not root.exists()
    expected = {'trusted_evidence', 'immutable_snapshot', 'network_isolation', 'credential_isolation',
                'timeout_evidence', 'output_cap', 'resource_limits', 'cancellation', 'tampered_snapshot_rejected'}
    if not report.get('error') and set(report['capabilities']) == expected and all(v.get('status') == 'verified' for v in report['capabilities'].values()) and report['cleanup']['root_removed'] and all(x['ok'] for x in report['cleanup']['profiles']):
        report['overall_status'] = 'verified_w3_verification'
    a.output.parent.mkdir(parents=True, exist_ok=True); a.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2)); return 0 if report['overall_status'] == 'verified_w3_verification' else 1


if __name__ == '__main__':
    raise SystemExit(main())
