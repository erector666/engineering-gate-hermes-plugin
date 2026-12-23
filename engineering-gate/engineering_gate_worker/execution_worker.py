"""Descriptor-relative atomic WRITE worker and bounded Unix socket service."""
from __future__ import annotations
import hashlib, json, os, socket, stat, struct, tempfile, time
from pathlib import Path
from engineering_gate_core.execution_permit import SignedExecutionPermit, verify_execution_permit, ExecutionPermitError, canonical_operation_digest

MAX_FRAME = 1_100_000

def _recv_exact(conn, size, deadline):
    chunks=[]
    while size:
        left=deadline-time.monotonic()
        if left <= 0: raise TimeoutError("worker frame deadline exceeded")
        conn.settimeout(left)
        chunk=conn.recv(size)
        if not chunk: raise ValueError("short frame")
        chunks.append(chunk); size-=len(chunk)
    return b"".join(chunks)

def apply_write(*, permit, signature, public_key, workspace, target, content, expected=None):
    raw=bytes.fromhex(permit); sig=bytes.fromhex(signature)
    signed=SignedExecutionPermit(raw,sig)
    identity=verify_execution_permit(signed, public_key, expected=expected)
    if type(content) is not str or canonical_operation_digest("write", target, content) != identity["argument_digest"] or target != identity["target"]:
        raise ExecutionPermitError("worker operation binding mismatch")
    root=Path(workspace)
    if root.is_symlink(): raise ExecutionPermitError("workspace root symlink is not allowed")
    if str(root.resolve(strict=True)) != identity["workspace_identity"]["canonical_path"]:
        raise ExecutionPermitError("workspace canonical path mismatch")
    root_st=os.stat(root, follow_symlinks=False)
    if (root_st.st_dev,root_st.st_ino)!=(identity["workspace_identity"]["device"],identity["workspace_identity"]["inode"]):
        raise ExecutionPermitError("workspace identity mismatch")
    parts=target.split("/"); flags=os.O_RDONLY|os.O_DIRECTORY|getattr(os,"O_NOFOLLOW",0)
    fd=os.open(root,flags)
    try:
        for part in parts[:-1]:
            nxt=os.open(part,flags,dir_fd=fd); os.close(fd); fd=nxt
        name=parts[-1]
        try:
            old=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if stat.S_ISLNK(old.st_mode) or not stat.S_ISREG(old.st_mode) or old.st_nlink != 1: raise ExecutionPermitError("target is not a single-link regular file")
            target_mode = stat.S_IMODE(old.st_mode)
        except FileNotFoundError:
            target_mode = 0o644
        data=content.encode("utf-8")
        temp=f".eg-{os.getpid()}-{os.urandom(8).hex()}"
        out=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),0o600,dir_fd=fd)
        try:
            os.fchmod(out, target_mode)
            view=memoryview(data)
            while view: view=view[os.write(out,view):]
            os.fsync(out)
        except BaseException:
            os.close(out); os.unlink(temp,dir_fd=fd); raise
        os.close(out)
        try:
            # Recheck immediately before replacement to reject symlink/hardlink races.
            try:
                cur=os.stat(name,dir_fd=fd,follow_symlinks=False)
                if stat.S_ISLNK(cur.st_mode) or not stat.S_ISREG(cur.st_mode) or cur.st_nlink != 1: raise ExecutionPermitError("target changed during write")
            except FileNotFoundError: pass
            os.replace(temp,name,src_dir_fd=fd,dst_dir_fd=fd); os.fsync(fd)
        finally:
            try: os.unlink(temp,dir_fd=fd)
            except FileNotFoundError: pass
        check=os.open(name,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0),dir_fd=fd)
        try: result=os.read(check,len(data)+1)
        finally: os.close(check)
        digest=hashlib.sha256(result).hexdigest()
        if result != data: raise ExecutionPermitError("readback mismatch")
        return {"ok":True,"digest":digest}
    finally: os.close(fd)

def serve(socket_path, public_key_path, workspace, *, allowed_daemon_uid=None):
    key_path=Path(public_key_path); key_fd=os.open(key_path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
    try:
        info=os.fstat(key_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size!=32 or stat.S_IMODE(info.st_mode)&0o022: raise PermissionError("daemon public key file is unsafe")
        key=os.read(key_fd,33)
    finally: os.close(key_fd)
    if len(key)!=32: raise ValueError("daemon public key must contain 32 bytes")
    path=Path(socket_path); path.parent.mkdir(parents=True,exist_ok=True)
    server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    if path.exists() or path.is_symlink(): path.unlink()
    server.bind(str(path)); os.chmod(path,0o660); server.listen(8)
    while True:
        conn,_=server.accept()
        with conn:
            try:
                if hasattr(socket,"SO_PEERCRED"):
                    _,uid,_=struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    if allowed_daemon_uid is not None and uid != allowed_daemon_uid: raise PermissionError("daemon peer UID mismatch")
                deadline=time.monotonic()+3.0
                length=struct.unpack("!I",_recv_exact(conn,4,deadline))[0]
                if length<2 or length>MAX_FRAME: raise ValueError("frame size invalid")
                raw=_recv_exact(conn,length,deadline)
                def pairs(items):
                    value={}
                    for k,v in items:
                        if k in value: raise ValueError("duplicate worker request field")
                        value[k]=v
                    return value
                req=json.loads(raw.decode("utf-8",errors="strict"),object_pairs_hook=pairs)
                if type(req) is not dict or set(req)!={"permit","signature","target","content"}: raise ValueError("request schema invalid")
                result=apply_write(permit=req["permit"],signature=req["signature"],public_key=key,workspace=workspace,target=req["target"],content=req["content"])
            except Exception as exc: result={"ok":False,"digest":""}
            out=json.dumps(result,separators=(",",":" )).encode(); conn.sendall(struct.pack("!I",len(out))+out)

def main(argv=None):
    import argparse
    parser=argparse.ArgumentParser(prog="engineering-gate-execution-worker")
    parser.add_argument("--socket",required=True); parser.add_argument("--public-key",required=True)
    parser.add_argument("--workspace",required=True); parser.add_argument("--daemon-uid",type=int)
    args=parser.parse_args(argv); serve(args.socket,args.public_key,args.workspace,allowed_daemon_uid=args.daemon_uid)

if __name__ == "__main__": main()
