"""Independently validates bounded worker evidence; never runs project commands."""
from dataclasses import dataclass
import json,socket,struct,time
from .manifest import build_manifest
from .snapshot import verify_snapshot

MAX_FRAME=2_000_000

@dataclass(frozen=True)
class VerificationReport:
    accepted:bool; task_id:str; manifest_digest:str; snapshot_tree_digest:str; criteria:dict; observations:tuple; reason:str

def _recv_exact(s,n,deadline):
    b=bytearray()
    while len(b)<n:
        left=deadline-time.monotonic()
        if left<=0: raise TimeoutError('worker IPC deadline exceeded')
        s.settimeout(left); part=s.recv(n-len(b))
        if not part: raise EOFError('worker frame truncated')
        b.extend(part)
    return bytes(b)

def dispatch(socket_path,manifest,snapshot_path,output_path,*,timeout=120,expected_worker_uid=None,cancellation_marker=None,cancellation_public_key=None):
    if expected_worker_uid is None: raise PermissionError('expected verifier UID is mandatory')
    if not hasattr(socket,'SO_PEERCRED'): raise PermissionError('worker peer authentication unavailable')
    job={'manifest':manifest.payload()|{'digest':manifest.digest},'snapshot_path':str(snapshot_path),'output_path':str(output_path)}
    if cancellation_marker is not None: job['cancellation_marker']=str(cancellation_marker)
    if cancellation_public_key is not None: job['cancellation_public_key']=str(cancellation_public_key)
    data=json.dumps(job,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
    if len(data)>MAX_FRAME: raise ValueError('worker request oversized')
    s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); deadline=time.monotonic()+timeout
    try:
        s.settimeout(max(.001,deadline-time.monotonic())); s.connect(str(socket_path))
        raw=s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i'))
        if len(raw)!=struct.calcsize('3i') or struct.unpack('3i',raw)[1]!=expected_worker_uid: raise PermissionError('unexpected verifier UID')
        s.settimeout(max(.001,deadline-time.monotonic())); s.sendall(struct.pack('!I',len(data))+data)
        n=struct.unpack('!I',_recv_exact(s,4,deadline))[0]
        if not 2<=n<=MAX_FRAME: raise ValueError('worker response size invalid')
        return json.loads(_recv_exact(s,n,deadline),object_pairs_hook=lambda pairs:_unique(pairs))
    finally: s.close()

def _unique(pairs):
    d={}
    for k,v in pairs:
        if k in d: raise ValueError('duplicate response field')
        d[k]=v
    return d

def validate_observations(manifest,snapshot,observed):
    reason='accepted'; results=observed.get('results',[]) if type(observed)is dict else []
    ok=type(observed)is dict and set(observed)=={'manifest_digest','snapshot_tree_digest','task_id','results'}
    if not ok: reason='invalid observation schema'
    if observed.get('manifest_digest')!=manifest.digest or observed.get('snapshot_tree_digest')!=manifest.snapshot_tree_digest or observed.get('task_id')!=manifest.task_id: ok=False; reason='job binding mismatch'
    try: verify_snapshot({'path':snapshot,'snapshot_id':manifest.snapshot_id,'tree_digest':manifest.snapshot_tree_digest})
    except Exception: ok=False; reason='snapshot changed'
    by={}
    for r in results if type(results)is list else []:
        if type(r)is not dict: ok=False; continue
        tid=r.get('test_id')
        if tid in by or tid not in {t.test_id for t in manifest.required_tests}: ok=False; reason='duplicate or unknown test'; continue
        by[tid]=r
    criteria={c[0]:True for c in manifest.acceptance_criteria}
    for t in manifest.required_tests:
        r=by.get(t.test_id); ev=r.get('adapter_evidence',{}) if r else {}
        ids=ev.get('observed_test_ids',[]) if type(ev)is dict else []
        expected=set(t.required_test_ids)
        passed=bool(t.adapter=='python-unittest' and r and not r.get('cancelled',False) and r.get('exit_code')==0 and r.get('timed_out') is False and not r.get('skipped') and not r.get('output_over_cap') and type(ev)is dict and ev.get('adapter')==t.adapter and ev.get('passed') is True and expected and expected<=set(ev.get('matched_selectors',[])) and ids and ev.get('failures')==0 and ev.get('skips')==0 and ev.get('errors')==0)
        if r:
            for key in ('stdout_digest','stderr_digest'):
                if type(r.get(key))is not str or len(r[key])!=64 or any(c not in '0123456789abcdef' for c in r[key]): passed=False
            if len(str(r.get('summary','')).encode())>512: passed=False
        for c in t.criterion_ids: criteria[c]=criteria[c] and passed
    if len(by)!=len(manifest.required_tests) or any(not x for x in criteria.values()): ok=False; reason=reason if reason!='accepted' else 'incomplete or failed required observation'
    return VerificationReport(bool(ok),manifest.task_id,manifest.digest,manifest.snapshot_tree_digest,criteria,tuple(results if type(results)is list else ()),reason)

class VerificationSupervisor:
    def __init__(self,socket_path,*,expected_worker_uid=None): self.socket_path=socket_path; self.expected_worker_uid=expected_worker_uid
    def verify(self,state,snapshot,output_path,*,cancellation_marker=None):
        manifest=build_manifest(state,snapshot); result=dispatch(self.socket_path,manifest,snapshot['path'],output_path,expected_worker_uid=self.expected_worker_uid,cancellation_marker=cancellation_marker)
        return validate_observations(manifest,snapshot['path'],result)
