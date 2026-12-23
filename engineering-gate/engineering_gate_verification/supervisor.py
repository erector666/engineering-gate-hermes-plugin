"""Evidence validator and bounded verifier-socket client; never runs project commands."""
from dataclasses import dataclass
import hashlib,json,socket,struct
from .manifest import build_manifest
from .snapshot import verify_snapshot

@dataclass(frozen=True)
class VerificationReport:
    accepted:bool
    task_id:str
    manifest_digest:str
    snapshot_tree_digest:str
    criteria:dict
    observations:tuple
    reason:str

def dispatch(socket_path,manifest,snapshot_path,output_path,*,timeout=60,expected_worker_uid=None):
    job={'manifest':manifest.payload()|{'digest':manifest.digest},'snapshot_path':str(snapshot_path),'output_path':str(output_path)}
    data=json.dumps(job,separators=(',',':')).encode()
    s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.settimeout(timeout); s.connect(str(socket_path))
    if expected_worker_uid is not None:
        if not hasattr(socket,'SO_PEERCRED'): raise RuntimeError('worker peer authentication unavailable')
        peer=struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]
        if peer!=expected_worker_uid: raise PermissionError('unexpected verifier UID')
    s.sendall(struct.pack('!I',len(data))+data)
    head=s.recv(4)
    if len(head)!=4: raise RuntimeError('missing worker result')
    n=struct.unpack('!I',head)[0]
    if n>2_000_000: raise RuntimeError('oversized worker result')
    chunks=[]
    while sum(map(len,chunks))<n:
        b=s.recv(n-sum(map(len,chunks)))
        if not b: raise RuntimeError('missing worker result')
        chunks.append(b)
    return json.loads(b''.join(chunks))

def validate_observations(manifest,snapshot,observed):
    reason='accepted'; ok=True; results=observed.get('results',[]) if type(observed)is dict else []
    if observed.get('manifest_digest')!=manifest.digest or observed.get('snapshot_tree_digest')!=manifest.snapshot_tree_digest or observed.get('task_id')!=manifest.task_id: ok=False; reason='job binding mismatch'
    try: verify_snapshot({'path':snapshot,'snapshot_id':manifest.snapshot_id,'tree_digest':manifest.snapshot_tree_digest})
    except Exception: ok=False; reason='snapshot changed'
    by={}
    for r in results:
        tid=r.get('test_id')
        if tid in by or tid not in {t.test_id for t in manifest.required_tests}: ok=False; reason='duplicate or unknown test'; continue
        by[tid]=r
    criteria={c[0]:True for c in manifest.acceptance_criteria}
    for t in manifest.required_tests:
        r=by.get(t.test_id)
        passed=bool(r and r.get('exit_code')==0 and r.get('timed_out') is False and not r.get('skipped') and not r.get('output_over_cap'))
        if r:
            for key in ('stdout_digest','stderr_digest'):
                if type(r.get(key))is not str or len(r[key])!=64 or any(c not in '0123456789abcdef' for c in r[key]): passed=False
            if len(str(r.get('summary','')).encode())>512: passed=False
        for c in t.criterion_ids: criteria[c]=criteria[c] and passed
    if len(by)!=len(manifest.required_tests) or any(not x for x in criteria.values()): ok=False; reason=reason if reason!='accepted' else 'incomplete or failed required observation'
    return VerificationReport(ok,manifest.task_id,manifest.digest,manifest.snapshot_tree_digest,criteria,tuple(results),reason)

class VerificationSupervisor:
    def __init__(self,socket_path,*,expected_worker_uid=None): self.socket_path=socket_path; self.expected_worker_uid=expected_worker_uid
    def verify(self,state,snapshot,output_path):
        manifest=build_manifest(state,snapshot); result=dispatch(self.socket_path,manifest,snapshot['path'],output_path,expected_worker_uid=self.expected_worker_uid)
        return validate_observations(manifest,snapshot['path'],result)
