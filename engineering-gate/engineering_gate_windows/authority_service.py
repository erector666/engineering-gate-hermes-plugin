"""Foreground and optional SCM authority service for native Windows."""
import argparse, json, os, secrets, sys, uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from .contracts import validate_issue_payload, validate_apply_payload
from .windows_ipc import PipeServer, PipeClient, authenticate_client, send_json, recv_json
from .ipc_protocol import sign as protocol_sign, challenge_payload, dispatch_payload, validate_result, exact
from .replay_ledger import ReplayLedger, ReplayError

def _utc(): return datetime.now(timezone.utc).replace(microsecond=0)
def _stamp(t): return t.strftime('%Y-%m-%dT%H:%M:%SZ')
def _canonical_workspace(path):
    p=Path(path).resolve(strict=True); s=str(p)
    if not p.is_dir() or not __import__('ntpath').isabs(s): raise ValueError('workspace must be canonical absolute Windows path')
    st=p.stat(); return {'canonical_path':s,'device':int(st.st_dev),'inode':int(st.st_ino)}

class Authority:
    def __init__(self,config_path,state_dir,share_dir,authority_sid):
        self.config=json.loads(Path(config_path).read_text(encoding='utf-8')); self.state=Path(state_dir); self.share=Path(share_dir); self.sid=authority_sid
        self.workspace=_canonical_workspace(self.config['workspace']); self.ledger=ReplayLedger(self.state/'permits.sqlite3')
        keypath=self.state/'ed25519.private'
        if keypath.exists(): self.private=bytes.fromhex(keypath.read_text())
        else:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption,PublicFormat
            k=Ed25519PrivateKey.generate(); self.private=k.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()); keypath.write_text(self.private.hex(),encoding='ascii')
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
        pub=Ed25519PrivateKey.from_private_bytes(self.private).public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        self.share.mkdir(parents=True,exist_ok=True); (self.share/'authority.pub').write_text(pub.hex(),encoding='ascii')
        self.public=pub
    def role(self,peer):
        sid=peer.appcontainer_sid if peer.is_appcontainer else peer.user_sid
        if sid in self.config.get('approver_sids',[]): return 'approver'
        if sid in self.config.get('builder_sids',[]): return 'builder'
        if sid in self.config.get('worker_sids',[]): return 'worker'
        if sid in self.config.get('oversight_sids',[]): return 'oversight'
        return None
    def dispatch(self,peer,req):
        role=self.role(peer)
        if type(req) is not dict or type(req.get('op')) is not str: return {'ok':False,'error':'invalid request'}
        if req['op']=='health' and role: return {'ok':True,'protocol':1,'service':'engineering-gate-windows-authority'}
        if req['op']=='permit.issue' and role=='approver': return self.issue(req.get('payload'))
        if req['op']=='execution.apply' and role=='builder': return self.apply(req.get('payload'))
        return {'ok':False,'error':'unauthorized or invalid operation'}
    def issue(self,p):
        try:
            from engineering_gate_core.execution_permit import sign_execution_permit
        except ImportError:
            from ..engineering_gate_core.execution_permit import sign_execution_permit
        try:
            from engineering_gate_core.workflow import mutation_argument_digest
        except ImportError:
            from ..engineering_gate_core.workflow import mutation_argument_digest
        try:
            validate_issue_payload(p)
            if p['workspace_identity']!=self.workspace: raise ValueError('workspace identity mismatch')
            fields={'schema_version':1,'signature_algorithm':'Ed25519','permit_id':uuid.uuid4().hex,'authorization_id':uuid.uuid4().hex,
                'task_id':p['task_id'],'plan_revision':p['plan_revision'],'plan_digest':p['plan_digest'],'operation_kind':'write','target':p['target'],
                'argument_digest':mutation_argument_digest(p['content']),'workspace_identity':self.workspace,
                'approval_consumption_kind':p['approval_consumption_kind'],'approval_consumption_artifact_id':p['approval_consumption_artifact_id'],
                'policy_version':p['policy_version'],'issued_at':_stamp(_utc()),'expires_at':_stamp(_utc()+timedelta(seconds=p['ttl_seconds'])),'nonce':secrets.token_hex(16)}
            signed=sign_execution_permit(fields,self.private)
            with (self.state/'audit.jsonl').open('a',encoding='utf-8') as f: f.write(json.dumps({'event':'permit.issue','permit_id':fields['permit_id']})+'\n')
            return {'ok':True,'permit_id':fields['permit_id'],'permit':signed.canonical_payload.hex(),'signature':signed.signature.hex(),'expires_at':fields['expires_at']}
        except Exception as e: return {'ok':False,'error':str(e)[:160]}
    def apply(self,p):
        try:
            from engineering_gate_core.execution_permit import SignedExecutionPermit,verify_execution_permit
        except ImportError:
            from ..engineering_gate_core.execution_permit import SignedExecutionPermit,verify_execution_permit
        try:
            from engineering_gate_core.workflow import mutation_argument_digest
        except ImportError:
            from ..engineering_gate_core.workflow import mutation_argument_digest
        def log(message):
            try:
                with (self.state/'service.log').open('a',encoding='utf-8') as f: f.write(message+'\n')
            except Exception: pass
        try:
            log('apply: start')
            validate_apply_payload(p); signed=SignedExecutionPermit(bytes.fromhex(p['permit']),bytes.fromhex(p['signature']))
            v=verify_execution_permit(signed,self.public,expected={'operation_kind':'write','target':p['target'],'workspace_identity':self.workspace,'argument_digest':mutation_argument_digest(p['content'])})
            self.ledger.begin(v['permit_id'])
            log('apply: ledger reserved')
        except Exception as e: return {'ok':False,'error':str(e)[:160]}
        try:
            allowed=[self.sid,'S-1-5-18']+list(self.config.get('worker_sids',[]))+list(self.config.get('worker_user_sids',[]))
            log('apply: creating worker pipe ' + self.config['worker_pipe'] + ' allowed=' + ','.join(sorted(set(allowed))))
            srv=PipeServer(self.config['worker_pipe'],allowed,timeout_ms=5000); h=srv.accept()
            log('apply: worker connected')
            try:
                hello=recv_json(h,timeout=5)
                if not exact(hello,{'type','version','client_nonce'}) or hello.get('type')!='worker.hello' or hello.get('version')!=1 or type(hello.get('client_nonce')) is not str or len(hello['client_nonce'])!=64:
                    raise ValueError('invalid worker hello')
                log('apply: hello received')
                peer=authenticate_client(h)
                worker_sid=peer.appcontainer_sid if peer.is_appcontainer else peer.user_sid
                if not peer.is_appcontainer or worker_sid not in self.config.get('worker_sids',[]):
                    raise ValueError('unauthorized worker identity')
                log('apply: worker authenticated')
                authority_nonce=secrets.token_hex(32)
                challenge=challenge_payload(self.config['worker_pipe'],hello['client_nonce'],authority_nonce,self.sid,worker_sid)
                send_json(h,{'challenge':challenge,'signature':protocol_sign(self.private,challenge)})
                ready=recv_json(h,timeout=5)
                if not exact(ready,{'type','version','client_nonce','authority_nonce'}) or ready.get('type')!='worker.ready' or ready.get('version')!=1 or ready.get('client_nonce')!=hello['client_nonce'] or ready.get('authority_nonce')!=authority_nonce:
                    raise ValueError('invalid worker ready')
                log('apply: ready received')
                envelope=dispatch_payload(hello['client_nonce'],authority_nonce,p['permit'],p['signature'],p['target'],p['content'])
                send_json(h,{'envelope':envelope,'dispatch_signature':protocol_sign(self.private,envelope)})
                reply=recv_json(h,timeout=10)
                validate_result(reply,hello['client_nonce'],authority_nonce,v['permit_id'],p['content'])
                log('apply: result validated')
            finally:
                h.Close()
            status='CONSUMED_UNCERTAIN' if reply.get('uncertain') else 'CONSUMED'
            self.ledger.finish(v['permit_id'],status,detail='worker response')
            return {'ok':bool(reply.get('ok')),'digest':reply.get('digest',''),'permit_id':v['permit_id'],'uncertain':status=='CONSUMED_UNCERTAIN'}
        except Exception as exc:
            log('apply: error ' + type(exc).__name__ + ': ' + str(exc)[:250])
            self.ledger.finish(v['permit_id'],'CONSUMED_UNCERTAIN',detail='worker outcome uncertain')
            return {'ok':False,'digest':'','permit_id':v['permit_id'],'uncertain':True}
    def serve(self,pipe_name,stop_event=None):
        def _stopped(event):
            if event is None: return False
            if hasattr(event,'is_set'): return event.is_set()
            try:
                import win32event
                return win32event.WaitForSingleObject(event,0)==win32event.WAIT_OBJECT_0
            except Exception:
                return False
        while not _stopped(stop_event):
            allowed=list(dict.fromkeys([self.sid,'S-1-5-18']+self.config.get('approver_sids',[])+self.config.get('builder_sids',[])+self.config.get('oversight_sids',[])))
            h=PipeServer(pipe_name,allowed).accept()
            try:
                req=recv_json(h); peer=authenticate_client(h); send_json(h,self.dispatch(peer,req))
            except Exception:
                import traceback; traceback.print_exc()
                try: send_json(h,{'ok':False,'error':'request rejected'})
                except Exception: pass
            finally: h.Close()

def install_service(*args,**kwargs):
    if os.name!='nt': raise OSError('service installation requires native Windows and elevation')
    import win32serviceutil
    return win32serviceutil.InstallService(*args,**kwargs)

def main(argv=None):
    ap=argparse.ArgumentParser(); ap.add_argument('--foreground',action='store_true'); ap.add_argument('--config',required=True); ap.add_argument('--state-dir',required=True); ap.add_argument('--share-dir',required=True); ap.add_argument('--authority-sid',required=True); ap.add_argument('--pipe',required=True); a=ap.parse_args(argv)
    from .provision import provision_authority
    cfg=json.loads(Path(a.config).read_text(encoding='utf-8'))
    worker_sids=cfg.get('worker_sids',[])
    if len(worker_sids)!=1: raise SystemExit('config must name exactly one worker SID for public-key ACL provisioning')
    provision_authority(a.state_dir,a.share_dir,a.authority_sid,worker_sids[0])
    Authority(a.config,a.state_dir,a.share_dir,a.authority_sid).serve(a.pipe)

try:
    import win32serviceutil, win32service, servicemanager
    def _service_log(state_dir, message):
        try:
            from pathlib import Path
            with (Path(state_dir)/'service.log').open('a',encoding='utf-8') as f: f.write(message+'\n')
        except Exception:
            pass
    class AuthorityService(win32serviceutil.ServiceFramework):
        _svc_name_='EngineeringGateAuthority'; _svc_display_name_='Engineering Gate Windows Authority'
        def __init__(self,args):
            # pywin32 passes the installed service name as args[0]; use it so
            # dynamically named proof services read their own custom options.
            self._svc_name_=args[0]
            super().__init__(args)
        def SvcDoRun(self):
            import traceback
            state=None
            try:
                import win32event
                self.stop_event=win32event.CreateEvent(None,0,0,None)
                read=lambda key: win32serviceutil.GetServiceCustomOption(self._svc_name_,key,None)
                config,state,share,sid,pipe=(read(k) for k in ('config','state_dir','share_dir','authority_sid','pipe'))
                if not all((config,state,share,sid,pipe)): raise RuntimeError('service custom options config/state_dir/share_dir/authority_sid/pipe are required')
                _service_log(state,'starting service')
                from .provision import provision_authority
                cfg=json.loads(Path(config).read_text(encoding='utf-8'))
                workers=cfg.get('worker_sids',[])
                if len(workers)!=1: raise RuntimeError('config must name exactly one worker SID')
                provision_authority(state,share,sid,workers[0])
                self.ReportServiceStatus(win32service.SERVICE_RUNNING)
                _service_log(state,'service running')
                Authority(config,state,share,sid).serve(pipe,self.stop_event)
                _service_log(state,'service loop exited')
            except BaseException:
                if state: _service_log(state,traceback.format_exc()[-4000:])
                raise
        def SvcStop(self):
            import win32event
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            if getattr(self,'stop_event',None): win32event.SetEvent(self.stop_event)
            try:
                pipe=win32serviceutil.GetServiceCustomOption(self._svc_name_,'pipe',None)
                if pipe:
                    from .windows_ipc import PipeClient
                    PipeClient(pipe,timeout_ms=500).request({'op':'health'})
            except Exception:
                pass
except ImportError: AuthorityService=None

if __name__=='__main__': main()
