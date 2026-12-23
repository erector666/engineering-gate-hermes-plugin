"""Separate identity verification executor. Network isolation is fail closed."""
import hashlib,json,os,resource,socket,struct,subprocess,time
from pathlib import Path
from .snapshot import verify_snapshot
from .manifest import _hash
MAX_FRAME=2_000_000

def _peer_uid(conn):
    if not hasattr(socket,'SO_PEERCRED'): raise RuntimeError('SO_PEERCRED unavailable')
    return struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]

def execute_job(job,*,allowed_supervisor_uid):
    if type(job) is not dict or set(job)!={'manifest','snapshot_path','output_path'}: raise ValueError('invalid job schema')
    m=job['manifest']; snapshot=job['snapshot_path']; output=Path(job['output_path'])
    if type(m)is not dict or set(m)!={'task_id','plan_revision','plan_digest','snapshot_id','snapshot_tree_digest','acceptance_criteria','required_tests','digest'}: raise ValueError('invalid manifest schema')
    if type(snapshot)is not str or type(job['output_path'])is not str or type(m['required_tests'])is not list: raise ValueError('invalid job values')
    if _hash({k:v for k,v in m.items() if k!='digest'})!=m.get('digest'): raise ValueError('manifest digest mismatch')
    if verify_snapshot({'path':snapshot,'snapshot_id':m['snapshot_id'],'tree_digest':m['snapshot_tree_digest']})!=m['snapshot_tree_digest']: raise ValueError('snapshot mismatch')
    results=[]
    for t in m['required_tests']:
        if any(hashlib.sha256((Path(snapshot)/p).read_bytes()).hexdigest()!=d for p,d in t['test_file_digests']): raise ValueError('test file mismatch')
        argv=t['argv']; ns='/usr/bin/unshare'
        if not os.path.exists(ns): ns='/bin/unshare'
        if not os.path.exists(ns): raise RuntimeError('network namespace isolation unavailable')
        command=[ns,'-Urn','--',*argv]
        def limits():
            resource.setrlimit(resource.RLIMIT_CPU,(min(t['timeout_seconds'],300),min(t['timeout_seconds'],300)))
            resource.setrlimit(resource.RLIMIT_AS,(1024**3,1024**3)); resource.setrlimit(resource.RLIMIT_FSIZE,(t['output_cap_bytes'],t['output_cap_bytes'])); resource.setrlimit(resource.RLIMIT_NOFILE,(32,32))
        try:
            proc=subprocess.Popen(command,cwd=snapshot,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','HOME':'/nonexistent'},stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True,preexec_fn=limits)
            try: out,err=proc.communicate(timeout=t['timeout_seconds']); timed=False
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid,9); out,err=proc.communicate(); timed=True
            cap=t['output_cap_bytes']; overflow=len(out)+len(err)>cap; out=out[:cap//2]; err=err[:cap-len(out)]
            txt=(out+err).decode('utf8','replace'); skipped=any(x in txt.lower() for x in ('skipped','skip:'))
            results.append({'test_id':t['test_id'],'exit_code':proc.returncode,'timed_out':timed,'stdout_digest':hashlib.sha256(out).hexdigest(),'stderr_digest':hashlib.sha256(err).hexdigest(),'summary':txt[:512],'skipped':skipped,'output_over_cap':overflow})
        except Exception as e:
            results.append({'test_id':t['test_id'],'exit_code':None,'timed_out':False,'stdout_digest':hashlib.sha256(b'').hexdigest(),'stderr_digest':hashlib.sha256(b'').hexdigest(),'summary':type(e).__name__,'skipped':False,'output_over_cap':False})
    if verify_snapshot({'path':snapshot,'snapshot_id':m['snapshot_id'],'tree_digest':m['snapshot_tree_digest']})!=m['snapshot_tree_digest']: raise ValueError('snapshot changed during verification')
    return {'manifest_digest':m['digest'],'snapshot_tree_digest':m['snapshot_tree_digest'],'task_id':m['task_id'],'results':results}

def serve(socket_path,*,allowed_supervisor_uid):
    if type(allowed_supervisor_uid)is not int or allowed_supervisor_uid<0: raise ValueError('supervisor UID required')
    if not hasattr(socket,'SO_PEERCRED'): raise RuntimeError('SO_PEERCRED unavailable')
    path=Path(socket_path); path.parent.mkdir(mode=0o700,parents=True,exist_ok=True); os.chmod(path.parent,0o700)
    try: path.unlink()
    except FileNotFoundError: pass
    s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.bind(str(path)); os.chmod(path,0o600); s.listen(8)
    while True:
        conn,_=s.accept()
        with conn:
            if _peer_uid(conn)!=allowed_supervisor_uid: continue
            try:
                head=conn.recv(4); n=struct.unpack('!I',head)[0]
                if n>MAX_FRAME: raise ValueError('oversized frame')
                data=b''
                while len(data)<n: data+=conn.recv(n-len(data))
                job=json.loads(data); result=execute_job(job,allowed_supervisor_uid=allowed_supervisor_uid)
                body=json.dumps(result,separators=(',',':')).encode(); conn.sendall(struct.pack('!I',len(body))+body)
            except Exception as exc:
                body=json.dumps({'error':type(exc).__name__}).encode(); conn.sendall(struct.pack('!I',len(body))+body)
