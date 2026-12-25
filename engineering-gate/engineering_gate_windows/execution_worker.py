"""Native local write worker. It accepts only a signed, exact one-file permit."""
import argparse, hashlib, os, secrets, stat, time
from pathlib import Path, PureWindowsPath
from .contracts import valid_target
from .windows_ipc import PipeServer, authenticate_client, recv_json, send_json
from .replay_ledger import ReplayLedger
from .ipc_protocol import (VERSION, verify as protocol_verify, challenge_payload,
                           digest_content, exact)

def _canonical_root(path):
    p=Path(os.path.abspath(str(path)))
    if not p.is_dir() or not PureWindowsPath(str(p)).is_absolute(): raise ValueError('workspace must be canonical absolute Windows path')
    s=p.lstat()
    if stat.S_ISLNK(s.st_mode) or getattr(s,'st_file_attributes',0)&0x400: raise ValueError('reparse workspace rejected')
    return p

def _safe_path(root,target):
    if not valid_target(target): raise ValueError('target rejected')
    current=root
    for part in target.split('/')[:-1]:
        current=current/part
        try: s=current.lstat()
        except FileNotFoundError: current.mkdir(); s=current.lstat()
        if stat.S_ISLNK(s.st_mode) or getattr(s,'st_file_attributes',0)&0x400: raise ValueError('reparse path rejected')
        if not stat.S_ISDIR(s.st_mode): raise ValueError('non-directory component rejected')
    out=current/target.split('/')[-1]
    if out.exists() or out.is_symlink():
        s=out.lstat()
        if stat.S_ISLNK(s.st_mode) or getattr(s,'st_file_attributes',0)&0x400 or not stat.S_ISREG(s.st_mode): raise ValueError('unsafe target rejected')
        if getattr(s,'st_nlink',1)!=1: raise ValueError('hardlinked target rejected')
    return out

class Worker:
    def __init__(self,workspace,public_key,replay_ledger,allowed_authority_sid,expected_authority_appcontainer=False,worker_sid=None):
        self.root=_canonical_root(workspace); self.public=bytes.fromhex(Path(public_key).read_text(encoding='ascii').strip()); self.ledger=ReplayLedger(replay_ledger)
        self.sid=allowed_authority_sid; self.expected=expected_authority_appcontainer; self.worker_sid=worker_sid
    def apply(self,peer,req):
        if (peer.appcontainer_sid if peer.is_appcontainer else peer.user_sid)!=self.sid or peer.is_appcontainer!=self.expected: return {'ok':False,'error':'unauthorized caller'}
        return self.apply_from_authority(req)
    def apply_from_authority(self,req):
        try:
            from engineering_gate_core.execution_permit import SignedExecutionPermit,verify_execution_permit
        except ImportError:
            from ..engineering_gate_core.execution_permit import SignedExecutionPermit,verify_execution_permit
        try:
            from engineering_gate_core.workflow import mutation_argument_digest
        except ImportError:
            from ..engineering_gate_core.workflow import mutation_argument_digest
        if type(req) is not dict or set(req)!={'permit','signature','target','content'} or any(type(req[k]) is not str for k in req): return {'ok':False,'error':'invalid request'}
        try:
            signed=SignedExecutionPermit(bytes.fromhex(req['permit']),bytes.fromhex(req['signature']))
            value=verify_execution_permit(signed,self.public,expected={'operation_kind':'write','target':req['target'],'argument_digest':mutation_argument_digest(req['content']),
                'workspace_identity':{'canonical_path':str(self.root),'device':int(self.root.stat().st_dev),'inode':int(self.root.stat().st_ino)}})
            out=_safe_path(self.root,req['target']); self.ledger.begin(value['permit_id'])
        except Exception as e: return {'ok':False,'error':str(e)[:160]}
        try:
            data=req['content'].encode('utf-8'); temp=out.parent/('.eg-'+secrets.token_hex(12)+'.tmp')
            fd=os.open(temp,os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,'O_BINARY',0),0o600)
            try:
                with os.fdopen(fd,'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
                os.replace(temp,out)
                with out.open('rb') as f: actual=hashlib.sha256(f.read()).hexdigest()
                expected=hashlib.sha256(data).hexdigest()
                if actual!=expected: raise OSError('readback mismatch')
            finally:
                try: temp.unlink()
                except FileNotFoundError: pass
            self.ledger.finish(value['permit_id'],'CONSUMED','write verified')
            return {'ok':True,'digest':actual,'permit_id':value['permit_id'],'uncertain':False}
        except Exception:
            self.ledger.finish(value['permit_id'],'CONSUMED_UNCERTAIN','write outcome uncertain')
            return {'ok':False,'digest':'','permit_id':value['permit_id'],'uncertain':True}
    def serve(self,pipe,stop_event=None,max_connections=None):
        from .windows_ipc import PipeClient
        handled=0; errors=0
        def log_error(exc):
            nonlocal errors
            errors+=1
            if errors<=200:
                try:
                    with (self.ledger.path.parent/'worker-runtime.log').open('a',encoding='utf-8') as f:
                        f.write(f'{time.time():.3f} pipe={pipe!r} {type(exc).__name__}: {str(exc)[:300]}\n')
                except Exception:
                    pass
        while (stop_event is None or not stop_event.is_set()) and (max_connections is None or handled<max_connections):
            h=None
            try:
                h=PipeClient(pipe,timeout_ms=1000).connect()
                client_nonce=secrets.token_hex(32)
                send_json(h,{'type':'worker.hello','version':VERSION,'client_nonce':client_nonce})
                response=recv_json(h,timeout=5)
                if not exact(response,{'challenge','signature'}) or not exact(response.get('challenge'),{'type','version','pipe','client_nonce','authority_nonce','authority_sid','worker_sid'}):
                    raise ValueError('invalid authority challenge')
                challenge=response['challenge']
                expected=challenge_payload(pipe,client_nonce,challenge.get('authority_nonce'),self.sid,self.worker_sid)
                if challenge!=expected or challenge.get('type')!='authority.challenge' or challenge.get('version')!=VERSION or type(challenge.get('authority_nonce')) is not str or len(challenge['authority_nonce'])!=64:
                    raise ValueError('authority challenge binding rejected')
                protocol_verify(self.public,challenge,response['signature'])
                authority_nonce=challenge['authority_nonce']
                send_json(h,{'type':'worker.ready','version':VERSION,'client_nonce':client_nonce,'authority_nonce':authority_nonce})
                packet=recv_json(h,timeout=10)
                if not exact(packet,{'envelope','dispatch_signature'}) or not exact(packet.get('envelope'),{'type','version','client_nonce','authority_nonce','permit','signature','target','content'}):
                    raise ValueError('invalid dispatch envelope')
                envelope=packet['envelope']
                if (envelope.get('type')!='worker.apply' or envelope.get('version')!=VERSION or
                    envelope.get('client_nonce')!=client_nonce or envelope.get('authority_nonce')!=authority_nonce or
                    any(type(envelope.get(k)) is not str for k in ('permit','signature','target','content'))):
                    raise ValueError('dispatch binding rejected')
                protocol_verify(self.public,envelope,packet['dispatch_signature'])
                result=self.apply_from_authority({k:envelope[k] for k in ('permit','signature','target','content')})
                result={'type':'worker.result','version':VERSION,'client_nonce':client_nonce,'authority_nonce':authority_nonce,
                        'permit_id':result.get('permit_id',''),'digest':result.get('digest',''),'ok':bool(result.get('ok')),
                        'uncertain':bool(result.get('uncertain'))}
                send_json(h,result)
                handled+=1
            except Exception as exc:
                log_error(exc)
                time.sleep(0.05)
            finally:
                if h:
                    try: h.Close()
                    except Exception: pass

def main(argv=None):
    ap=argparse.ArgumentParser(); ap.add_argument('--worker-pipe',required=True); ap.add_argument('--workspace',required=True); ap.add_argument('--public-key',required=True); ap.add_argument('--replay-ledger',required=True); ap.add_argument('--allowed-authority-sid',required=True); ap.add_argument('--worker-sid'); ap.add_argument('--expected-authority-appcontainer',action='store_true'); a=ap.parse_args(argv)
    Worker(a.workspace,a.public_key,a.replay_ledger,a.allowed_authority_sid,a.expected_authority_appcontainer,a.worker_sid).serve(a.worker_pipe)
if __name__=='__main__': main()
