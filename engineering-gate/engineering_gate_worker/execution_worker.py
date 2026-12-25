"""Descriptor-relative atomic WRITE worker and bounded Unix socket service."""
from __future__ import annotations
import hashlib, json, os, socket, stat, struct, sqlite3, time
from pathlib import Path
try:
    from engineering_gate_core.execution_permit import SignedExecutionPermit, verify_execution_permit, ExecutionPermitError, canonical_operation_digest
except ImportError:
    from ..engineering_gate_core.execution_permit import SignedExecutionPermit, verify_execution_permit, ExecutionPermitError, canonical_operation_digest

MAX_FRAME = 1_100_000

def _recv_exact(conn, size, deadline):
    chunks=[]
    while size:
        left=deadline-time.monotonic()
        if left <= 0: raise TimeoutError("worker frame deadline exceeded")
        conn.settimeout(left); chunk=conn.recv(size)
        if not chunk: raise ValueError("short frame")
        chunks.append(chunk); size-=len(chunk)
    return b"".join(chunks)

class WorkerReplayLedger:
    def __init__(self, path):
        self.path=Path(path); self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        try:
            fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_RDWR|getattr(os,"O_NOFOLLOW",0),0o600); os.close(fd)
        except FileExistsError:
            st=self.path.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600: raise PermissionError("worker replay ledger must be worker-owned mode 0600")
        with self.db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS permits(permit_id TEXT PRIMARY KEY,status TEXT NOT NULL)")
            db.execute("UPDATE permits SET status='CONSUMED_UNCERTAIN' WHERE status='IN_PROGRESS'")
    def db(self):
        db=sqlite3.connect(self.path,timeout=10,isolation_level=None); db.execute("PRAGMA busy_timeout=10000"); return db
    def begin(self,pid):
        with self.db() as db:
            try: db.execute("INSERT INTO permits VALUES(?,'IN_PROGRESS')",(pid,))
            except sqlite3.IntegrityError as exc: raise ExecutionPermitError("permit replay denied") from exc
    def finish(self,pid,status):
        with self.db() as db: db.execute("UPDATE permits SET status=? WHERE permit_id=? AND status='IN_PROGRESS'",(status,pid))

def apply_write(*, permit, signature, public_key, workspace, target, content, expected=None, replay_ledger=None, cancellation_marker=None):
    signed=SignedExecutionPermit(bytes.fromhex(permit),bytes.fromhex(signature))
    identity=verify_execution_permit(signed,public_key,expected=expected)
    if type(content) is not str or canonical_operation_digest("write",target,content)!=identity["argument_digest"] or target!=identity["target"]: raise ExecutionPermitError("worker operation binding mismatch")
    if replay_ledger is not None: replay_ledger.begin(identity["permit_id"])
    committed=False
    try:
        root=Path(workspace)
        if not root.is_absolute(): raise ExecutionPermitError("workspace path must be absolute")
        # Walk from / using no-follow directory descriptors; keep root pinned.
        parts=root.parts[1:]; fd=os.open("/",os.O_RDONLY|os.O_DIRECTORY)
        try:
            for part in parts:
                nxt=os.open(part,os.O_RDONLY|os.O_DIRECTORY|getattr(os,"O_NOFOLLOW",0),dir_fd=fd); os.close(fd); fd=nxt
            root_st=os.fstat(fd)
            if str(root)!=identity["workspace_identity"]["canonical_path"] or (root_st.st_dev,root_st.st_ino)!=(identity["workspace_identity"]["device"],identity["workspace_identity"]["inode"]): raise ExecutionPermitError("workspace identity mismatch")
            parent=fd; parts=target.split("/")
            for part in parts[:-1]:
                nxt=os.open(part,os.O_RDONLY|os.O_DIRECTORY|getattr(os,"O_NOFOLLOW",0),dir_fd=parent)
                if parent!=fd: os.close(parent)
                parent=nxt
            name=parts[-1]
            try:
                old=os.stat(name,dir_fd=parent,follow_symlinks=False)
                if not stat.S_ISREG(old.st_mode) or old.st_nlink!=1: raise ExecutionPermitError("target is not a single-link regular file")
                mode=stat.S_IMODE(old.st_mode)
            except FileNotFoundError: mode=0o600
            data=content.encode("utf-8"); temp=f".eg-{os.getpid()}-{os.urandom(8).hex()}"
            out=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),0o600,dir_fd=parent)
            try:
                os.fchmod(out,mode); view=memoryview(data)
                while view: view=view[os.write(out,view):]
                os.fsync(out)
            except BaseException:
                os.close(out); os.unlink(temp,dir_fd=parent); raise
            os.close(out)
            try:
                if cancellation_marker and Path(cancellation_marker).exists():
                    try:
                        from engineering_gate_core.cancellation import verify_cancellation_marker, CancellationError
                    except ImportError:
                        from ..engineering_gate_core.cancellation import verify_cancellation_marker, CancellationError
                    try:
                        verify_cancellation_marker(cancellation_marker, public_key,
                            task_id=identity["task_id"], plan_revision=identity["plan_revision"],
                            plan_digest=identity["plan_digest"])
                    except CancellationError as exc:
                        raise ExecutionPermitError("invalid cancellation marker") from exc
                    raise PermissionError('task cancelled before worker commit')
                os.replace(temp,name,src_dir_fd=parent,dst_dir_fd=parent); committed=True
                os.fsync(parent)
            finally:
                try: os.unlink(temp,dir_fd=parent)
                except FileNotFoundError: pass
            check=os.open(name,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0),dir_fd=parent)
            try: result=os.read(check,len(data)+1)
            finally: os.close(check)
            digest=hashlib.sha256(result).hexdigest()
            if result!=data: raise OSError("readback mismatch")
            if replay_ledger is not None: replay_ledger.finish(identity["permit_id"],"CONSUMED")
            return {"ok":True,"digest":digest,"uncertain":False}
        finally:
            if parent!=fd:
                try: os.close(parent)
                except OSError: pass
            os.close(fd)
    except BaseException:
        if replay_ledger is not None: replay_ledger.finish(identity["permit_id"],"CONSUMED_UNCERTAIN" if committed else "CONSUMED")
        if committed: return {"ok":False,"digest":"","uncertain":True}
        raise

def serve(socket_path, public_key_path, workspace, *, allowed_daemon_uid=None, replay_ledger_path=None):
    if type(allowed_daemon_uid) is not int or allowed_daemon_uid<0: raise ValueError("configured integer allowed_daemon_uid is required")
    if not hasattr(socket,"SO_PEERCRED"): raise RuntimeError("SO_PEERCRED is unavailable")
    replay=WorkerReplayLedger(replay_ledger_path or (str(socket_path)+".replay.sqlite3"))
    key_path=Path(public_key_path); key_fd=os.open(key_path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
    try:
        info=os.fstat(key_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size!=32 or stat.S_IMODE(info.st_mode)&0o022: raise PermissionError("daemon public key file is unsafe")
        key=os.read(key_fd,33)
    finally: os.close(key_fd)
    if len(key)!=32: raise ValueError("daemon public key must contain 32 bytes")
    path=Path(socket_path); path.parent.mkdir(parents=True,exist_ok=True); server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    if path.exists() or path.is_symlink(): path.unlink()
    server.bind(str(path)); os.chmod(path,0o660); server.listen(8)
    while True:
        conn,_=server.accept()
        with conn:
            try:
                _,uid,_=struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i")))
                if uid!=allowed_daemon_uid: raise PermissionError("daemon peer UID mismatch")
                deadline=time.monotonic()+3.0; length=struct.unpack("!I",_recv_exact(conn,4,deadline))[0]
                if length<2 or length>MAX_FRAME: raise ValueError("frame size invalid")
                raw=_recv_exact(conn,length,deadline)
                def pairs(items):
                    value={}
                    for k,v in items:
                        if k in value: raise ValueError("duplicate worker request field")
                        value[k]=v
                    return value
                req=json.loads(raw.decode("utf-8",errors="strict"),object_pairs_hook=pairs)
                if type(req) is not dict or set(req) not in ({"permit","signature","target","content"},{"permit","signature","target","content","cancellation_marker"}): raise ValueError("request schema invalid")
                marker=req.get('cancellation_marker')
                if marker is not None and (type(marker)is not str or not marker.startswith(str(path.parent)+"/")): raise ValueError('cancellation marker path invalid')
                result=apply_write(permit=req["permit"],signature=req["signature"],public_key=key,workspace=workspace,target=req["target"],content=req["content"],replay_ledger=replay,cancellation_marker=marker)
            except Exception as exc: result={"ok":False,"digest":"","uncertain":False}
            out=json.dumps(result,separators=(",",":" )).encode()
            try:
                conn.sendall(struct.pack("!I",len(out))+out)
            except OSError:
                # Daemon closed a timed-out connection after commit; leave the
                # outcome uncertain and keep serving future requests.
                pass

def main(argv=None):
    import argparse
    parser=argparse.ArgumentParser(prog="engineering-gate-execution-worker")
    parser.add_argument("--socket",required=True); parser.add_argument("--public-key",required=True); parser.add_argument("--workspace",required=True)
    parser.add_argument("--daemon-uid",type=int,required=True); parser.add_argument("--replay-ledger")
    args=parser.parse_args(argv); serve(args.socket,args.public_key,args.workspace,allowed_daemon_uid=args.daemon_uid,replay_ledger_path=args.replay_ledger)

if __name__ == "__main__": main()
