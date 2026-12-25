"""Separate identity verification executor. Namespace, chroot and IPC fail closed."""
import hashlib, json, os, pwd, grp, resource, selectors, socket, stat, struct, subprocess, sys, tempfile, time
from datetime import datetime, timezone
from pathlib import Path
from .snapshot import verify_snapshot
from .manifest import _hash, validate_required_tests
from .adapters import validate as validate_adapter

MAX_FRAME=2_000_000
FRAME_TIMEOUT=5.0
JOB_TIMEOUT=120.0


def _peer_uid(conn):
    if not hasattr(socket,'SO_PEERCRED'): raise RuntimeError('SO_PEERCRED unavailable')
    raw=conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i'))
    if len(raw)!=struct.calcsize('3i'): raise RuntimeError('invalid peer credentials')
    return struct.unpack('3i',raw)[1]


def _recv_exact(conn,n,deadline):
    out=bytearray()
    while len(out)<n:
        left=deadline-time.monotonic()
        if left<=0: raise TimeoutError('absolute frame deadline exceeded')
        conn.settimeout(left); b=conn.recv(n-len(out))
        if not b: raise EOFError('truncated frame')
        out.extend(b)
    return bytes(out)


def _recv_frame(conn,deadline):
    n=struct.unpack('!I',_recv_exact(conn,4,deadline))[0]
    if not 2<=n<=MAX_FRAME: raise ValueError('invalid frame length')
    value=json.loads(_recv_exact(conn,n,deadline),object_pairs_hook=lambda pairs:_unique(pairs))
    if type(value)is not dict: raise ValueError('frame must be object')
    return value


def _unique(pairs):
    d={}
    for k,v in pairs:
        if k in d: raise ValueError('duplicate field')
        d[k]=v
    return d


def _send_frame(conn,value,deadline):
    body=json.dumps(value,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
    if not 2<=len(body)<=MAX_FRAME: raise ValueError('response too large')
    conn.settimeout(max(.001,deadline-time.monotonic())); conn.sendall(struct.pack('!I',len(body))+body)


def _stream(proc,cap,deadline,cancellation_marker=None,cancellation_public_key=None,expected_binding=None):
    sel=selectors.DefaultSelector(); retained={'stdout':bytearray(),'stderr':bytearray()}; hashes={k:hashlib.sha256() for k in retained}; total=0
    for f,name in ((proc.stdout,'stdout'),(proc.stderr,'stderr')): os.set_blocking(f.fileno(),False); sel.register(f,selectors.EVENT_READ,name)
    over=False; timed=False; cancelled=False
    try:
        while sel.get_map() or proc.poll() is None:
            if cancellation_marker and Path(cancellation_marker).exists():
                if not cancellation_public_key or not expected_binding: raise PermissionError('signed cancellation key and binding required')
                try:
                    from engineering_gate_core.cancellation import verify_cancellation_marker
                except ImportError:
                    from ..engineering_gate_core.cancellation import verify_cancellation_marker
                verify_cancellation_marker(cancellation_marker,cancellation_public_key,
                    task_id=expected_binding['task_id'],plan_revision=expected_binding['plan_revision'],plan_digest=expected_binding['plan_digest'])
                cancelled=True; break
            left=deadline-time.monotonic()
            if left<=0: timed=True; break
            for key,_ in sel.select(min(left,.1)):
                try: chunk=os.read(key.fileobj.fileno(),65536)
                except BlockingIOError: continue
                if not chunk: sel.unregister(key.fileobj); continue
                hashes[key.data].update(chunk); total+=len(chunk)
                room=max(0,cap-sum(map(len,retained.values())))
                if room: retained[key.data].extend(chunk[:room])
                if total>cap: over=True; break
            if over: break
    finally:
        if timed or over or cancelled or proc.poll() is None:
            try: os.killpg(proc.pid,9)
            except ProcessLookupError: pass
            try: proc.kill()
            except ProcessLookupError: pass
        try: proc.wait(timeout=2)
        except subprocess.TimeoutExpired: proc.kill(); proc.wait()
        for f in (proc.stdout,proc.stderr):
            try: f.close()
            except Exception: pass
        sel.close()
    return proc.returncode,timed,over,cancelled,retained,{k:v.hexdigest() for k,v in hashes.items()}


def execute_job(job,*,allowed_supervisor_uid,job_timeout_seconds=JOB_TIMEOUT):
    if type(job)is not dict or set(job) not in ({'manifest','snapshot_path','output_path'},{'manifest','snapshot_path','output_path','cancellation_marker'},{'manifest','snapshot_path','output_path','cancellation_marker','cancellation_public_key'}): raise ValueError('invalid job schema')
    m=job['manifest']; snapshot=job['snapshot_path']
    fields={'task_id','plan_revision','plan_digest','snapshot_id','snapshot_tree_digest','acceptance_criteria','required_tests','bundle_files','bundle_digest','digest'}
    if type(m)is not dict or set(m)!=fields: raise ValueError('invalid manifest schema')
    if type(snapshot)is not str or type(job['output_path'])is not str or type(m['required_tests'])is not list: raise ValueError('invalid job values')
    validate_required_tests(m['required_tests'])
    if _hash({k:v for k,v in m.items() if k!='digest'})!=m.get('digest'): raise ValueError('manifest digest mismatch')
    if _hash(m.get('bundle_files'))!=m.get('bundle_digest'): raise ValueError('acceptance bundle digest mismatch')
    tree={'path':snapshot,'snapshot_id':m['snapshot_id'],'tree_digest':m['snapshot_tree_digest']}
    if verify_snapshot(tree)!=m['snapshot_tree_digest']: raise ValueError('snapshot mismatch')
    marker=job.get('cancellation_marker')
    if marker is not None and type(marker) is not str: raise ValueError('invalid cancellation marker')
    pubkey_path=job.get('cancellation_public_key')
    cancellation_key=None
    if pubkey_path is not None:
        if type(pubkey_path) is not str or not pubkey_path.startswith('/'): raise ValueError('invalid cancellation public key')
        from pathlib import Path as _Path
        pubkey_path_obj=_Path(pubkey_path)
        if not pubkey_path_obj.is_file() or pubkey_path_obj.is_symlink() or len(pubkey_path_obj.read_bytes())!=32: raise ValueError('invalid cancellation public key file')
        cancellation_key=pubkey_path_obj.read_bytes()
    job_deadline=time.monotonic()+job_timeout_seconds; results=[]
    for t in m['required_tests']:
        started=datetime.now(timezone.utc).isoformat(); result={'test_id':t.get('test_id')}
        try:
            if marker and Path(marker).exists():
                if not cancellation_key: raise PermissionError('signed cancellation public key required')
                try:
                    from engineering_gate_core.cancellation import verify_cancellation_marker
                except ImportError:
                    from ..engineering_gate_core.cancellation import verify_cancellation_marker
                verify_cancellation_marker(marker,cancellation_key,task_id=m['task_id'],plan_revision=m['plan_revision'],plan_digest=m['plan_digest'])
                raise InterruptedError('verification cancelled before test start')
            required={'test_id','criterion_ids','argv','timeout_seconds','output_cap_bytes','test_file_digests','adapter','required_test_ids'}
            if type(t)is not dict or set(t)!=required or type(t['argv'])is not list or not t['argv'] or any(type(x)is not str or not x for x in t['argv']): raise ValueError('malformed required test')
            if time.monotonic()>=job_deadline: raise TimeoutError('job deadline exceeded')
            if any(hashlib.sha256((Path(snapshot)/p).read_bytes()).hexdigest()!=d for p,d in m['bundle_files']): raise ValueError('acceptance bundle mismatch')
            unshare=next((p for p in ('/usr/bin/unshare','/bin/unshare') if os.path.exists(p)),None)
            if not unshare: raise RuntimeError('namespace support unavailable')
            root=tempfile.mkdtemp(prefix='eg-sandbox-')
            def limits():
                resource.setrlimit(resource.RLIMIT_CPU,(min(t['timeout_seconds'],300),min(t['timeout_seconds'],300)))
                resource.setrlimit(resource.RLIMIT_AS,(1024**3,1024**3)); resource.setrlimit(resource.RLIMIT_FSIZE,(t['output_cap_bytes'],t['output_cap_bytes']))
                resource.setrlimit(resource.RLIMIT_CORE,(0,0))
                resource.setrlimit(resource.RLIMIT_NOFILE,(32,32)); resource.setrlimit(resource.RLIMIT_NPROC,(64,64))
            spec=json.dumps({'root':root,'snapshot':str(Path(snapshot).resolve()),'argv':t['argv']},separators=(',',':'))
            command=[unshare,'-Urnmp','--kill-child=SIGKILL','--',sys.executable,'-m','engineering_gate_verification.sandbox_exec',spec]
            proc=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','HOME':'/nonexistent','PYTHONPATH':os.pathsep.join(sys.path)},start_new_session=True,preexec_fn=limits)
            deadline=min(job_deadline,time.monotonic()+t['timeout_seconds']); code,timed,over,cancelled,retained,digests=_stream(proc,t['output_cap_bytes'],deadline,marker,cancellation_key,{'task_id':m['task_id'],'plan_revision':m['plan_revision'],'plan_digest':m['plan_digest']})
            transcript=(retained['stdout']+retained['stderr']).decode('utf8','replace')
            # TextTestRunner writes its verbose result stream to stderr. Keep stdout
            # project prose out of the acceptance parser entirely.
            evidence=validate_adapter(t['adapter'],t['test_id'],t['argv'],retained['stderr'].decode('utf8','replace'))
            result.update(exit_code=code,timed_out=timed,output_over_cap=over,cancelled=cancelled,stdout_digest=digests['stdout'],stderr_digest=digests['stderr'],summary=transcript[:2048],skipped=bool(evidence['skips']),adapter_evidence=evidence,started_at=started,completed_at=datetime.now(timezone.utc).isoformat())
            if os.path.isdir(root):
                subprocess.run(['/bin/umount','-l',root],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); import shutil; shutil.rmtree(root,ignore_errors=True)
        except Exception as e:
            result.update(exit_code=None,timed_out=isinstance(e,TimeoutError),output_over_cap=False,cancelled=isinstance(e,InterruptedError),stdout_digest=hashlib.sha256(b'').hexdigest(),stderr_digest=hashlib.sha256(b'').hexdigest(),summary=type(e).__name__,skipped=False,adapter_evidence={'passed':False,'adapter':t.get('adapter') if type(t)is dict else None,'observed_test_ids':[],'failures':0,'skips':0,'errors':1},started_at=started,completed_at=datetime.now(timezone.utc).isoformat())
        results.append(result)
    if time.monotonic()>job_deadline: raise TimeoutError('total verification job deadline exceeded')
    if any(hashlib.sha256((Path(snapshot)/p).read_bytes()).hexdigest()!=d for p,d in m['bundle_files']): raise ValueError('acceptance bundle changed during verification')
    if verify_snapshot(tree)!=m['snapshot_tree_digest']: raise ValueError('snapshot changed during verification')
    return {'manifest_digest':m['digest'],'snapshot_tree_digest':m['snapshot_tree_digest'],'task_id':m['task_id'],'results':results}


def serve(socket_path,*,allowed_supervisor_uid):
    if type(allowed_supervisor_uid)is not int or allowed_supervisor_uid<0: raise ValueError('supervisor UID required')
    if not hasattr(socket,'SO_PEERCRED'): raise RuntimeError('SO_PEERCRED unavailable')
    path=Path(socket_path); path.parent.mkdir(mode=0o710,parents=True,exist_ok=True)
    try: gate=grp.getgrnam('engineering-gate').gr_gid
    except KeyError: raise RuntimeError('engineering-gate group unavailable')
    verifier=pwd.getpwuid(os.geteuid()); os.chown(path.parent,verifier.pw_uid,gate); os.chmod(path.parent,0o710)
    try: path.unlink()
    except FileNotFoundError: pass
    s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.bind(str(path)); os.chown(path,verifier.pw_uid,gate); os.chmod(path,0o660); s.listen(8)
    while True:
        conn,_=s.accept()
        with conn:
            if _peer_uid(conn)!=allowed_supervisor_uid: continue
            try:
                job=_recv_frame(conn,time.monotonic()+FRAME_TIMEOUT); result=execute_job(job,allowed_supervisor_uid=allowed_supervisor_uid)
                _send_frame(conn,result,time.monotonic()+FRAME_TIMEOUT)
            except Exception as exc:
                try: _send_frame(conn,{'error':type(exc).__name__},time.monotonic()+FRAME_TIMEOUT)
                except Exception: pass
