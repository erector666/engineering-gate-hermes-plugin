"""Fail-closed ACL provisioning helpers for native Windows."""
import os, subprocess
from pathlib import Path

def set_acl(path, allowed_sids, *, inheritance=False):
    if os.name != 'nt': raise OSError('ACL provisioning requires native Windows')
    p=Path(path); p.mkdir(parents=True,exist_ok=True)
    args=['icacls',str(p),'/inheritance:r' if not inheritance else '/inheritance:e']
    for sid,perm in allowed_sids:
        if not isinstance(sid,str) or not sid.startswith('S-1-'): raise ValueError('SID strings required')
        args += ['/grant:r',f'*{sid}:(OI)(CI){perm}']
    cp=subprocess.run(args,capture_output=True,text=True,timeout=30)
    if cp.returncode: raise PermissionError(f'icacls failed ({cp.returncode}): {cp.stderr.strip() or cp.stdout.strip()}')
    return cp.stdout.strip()

def provision_authority(state_dir, share_dir, authority_sid, worker_sid, system_sid='S-1-5-18'):
    set_acl(state_dir,[(authority_sid,'F'),(system_sid,'F')])
    set_acl(share_dir,[(authority_sid,'F'),(worker_sid,'RX'),(system_sid,'F')])

