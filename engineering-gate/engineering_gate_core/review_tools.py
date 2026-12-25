"""Audited read-only inspection of one immutable snapshot directory."""
from pathlib import Path
import difflib, hashlib, os, stat

class SnapshotAccessError(PermissionError): pass

class SnapshotInspector:
    def __init__(self, snapshot_root, *, baseline_root=None, allowed_paths=None, max_file_bytes=1_048_576, audit_callback=None, expected_digest=None, deny_sensitive_paths=True):
        root=Path(snapshot_root)
        if not root.is_absolute() or root.is_symlink() or not root.is_dir(): raise ValueError("snapshot root must be an absolute directory")
        self.root=root.resolve(strict=True); self.baseline=Path(baseline_root).resolve(strict=True) if baseline_root is not None else None
        self.allowed=tuple(allowed_paths) if allowed_paths is not None else None
        if type(deny_sensitive_paths) is not bool: raise ValueError("invalid sensitive-path policy")
        self.deny_sensitive_paths=deny_sensitive_paths
        self.max_file_bytes=max_file_bytes; self.callback=audit_callback; self.audit_log=[]
        if type(max_file_bytes) is not int or max_file_bytes<1: raise ValueError("invalid cap")
        if expected_digest is not None:
            try:
                from engineering_gate_platform import current_platform
            except ImportError:
                from ..engineering_gate_platform import current_platform
            self.tree_digest=current_platform().verify_snapshot({"path":str(self.root),"tree_digest":expected_digest})
        else:
            self.tree_digest=None
    def _record(self,op,path,ok,reason,result):
        row={"operation":op,"path":path,"ok":ok,"reason":reason,"result_digest":result}; self.audit_log.append(row); self.audit_log=self.audit_log[-1000:]
        if self.callback: self.callback(dict(row))
    def _path(self,path):
        if type(path) is not str or "\x00" in path or "\\" in path or path.startswith("/"): raise SnapshotAccessError("invalid relative path")
        parts=path.split("/")
        if path==".": parts=[]
        if any(x in ("",".","..") for x in parts): raise SnapshotAccessError("invalid path component")
        rel="/".join(parts)
        if self.deny_sensitive_paths and self._sensitive(rel): raise SnapshotAccessError("sensitive path denied")
        if self.allowed is not None and not (any(rel==p or (rel=="" and bool(p)) or p.startswith(rel+"/") for p in self.allowed)): raise SnapshotAccessError("outside allowed paths")
        cur=self.root
        for part in parts:
            cur=cur/part
            if cur.is_symlink(): raise SnapshotAccessError("symlink denied")
        if not cur.exists(): raise SnapshotAccessError("path not found")
        st=cur.lstat()
        if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)): raise SnapshotAccessError("special file denied")
        return cur,rel
    @staticmethod
    def _sensitive(rel):
        for part in rel.split("/") if rel else ():
            lower=part.lower()
            if lower in {"secrets","credentials",".ssh",".aws",".gnupg",".netrc"}: return True
            if lower==".env" or lower.startswith(".env."): return True
            if lower.endswith((".pem",".key")) or lower in {"id_rsa","id_ed25519","id_ecdsa"}: return True
        return False
    def _call(self,op,path,fn):
        try:
            result=fn(); data=result if type(result) is bytes else repr(result).encode("utf-8"); self._record(op,path,True,"ok",hashlib.sha256(data).hexdigest()); return result
        except Exception as e:
            self._record(op,path,False,type(e).__name__,None)
            if isinstance(e,SnapshotAccessError): raise
            raise SnapshotAccessError("inspection failed") from e
    def list(self,path="."):
        def go():
            p,rel=self._path(path)
            vals=[]
            for x in p.iterdir():
                child=(rel+"/" if rel else "")+x.name
                try: self._path(child)
                except SnapshotAccessError: continue
                vals.append(x.name)
            return sorted(vals)
        return self._call("list",path,go)
    def read(self,path,offset=0,limit=65536):
        def go():
            if type(offset) is not int or offset<0 or type(limit) is not int or not 1<=limit<=65536: raise SnapshotAccessError("invalid range")
            p,_=self._path(path)
            if not p.is_file() or p.stat().st_size>self.max_file_bytes: raise SnapshotAccessError("file denied/too large")
            return p.read_bytes()[offset:offset+limit].decode("utf-8","strict")
        return self._call("read",path,go)
    def search(self,query,path=".",max_results=50):
        def go():
            if type(query) is not str or not query or type(max_results) is not int or not 1<=max_results<=50: raise SnapshotAccessError("invalid search")
            p,_=self._path(path); files=[p] if p.is_file() else sorted(x for x in p.rglob("*") if x.is_file())
            out=[]
            for f in files:
                rel=f.relative_to(self.root).as_posix()
                try: self._path(rel)
                except SnapshotAccessError: continue
                if f.stat().st_size>self.max_file_bytes: continue
                for n,line in enumerate(f.read_text(encoding="utf-8").splitlines(),1):
                    if query in line: out.append((rel,n,line[:500]));
                    if len(out)>=max_results: return out
            return out
        return self._call("search",path,go)
    def diff(self,path="."):
        def go():
            if self.baseline is None: raise SnapshotAccessError("baseline unavailable")
            p,rel=self._path(path); roots=[(p,rel)] if p.is_file() else []
            if p.is_dir():
                for x in sorted(p.rglob("*")):
                    if not x.is_file(): continue
                    r=x.relative_to(self.root).as_posix()
                    try: self._path(r)
                    except SnapshotAccessError: continue
                    roots.append((x,r))
            out=[]
            for f,r in roots:
                b=self.baseline/r
                a=f.read_text(encoding="utf-8").splitlines() if f.exists() and f.stat().st_size<=self.max_file_bytes else []
                old=b.read_text(encoding="utf-8").splitlines() if b.is_file() and b.stat().st_size<=self.max_file_bytes else []
                d=list(difflib.unified_diff(old,a,fromfile="baseline/"+r,tofile="snapshot/"+r,n=2))
                if d: out.append("\n".join(d)[:8192])
                if len(out)>=50: break
            return out
        return self._call("diff",path,go)
    def __getattr__(self,name):
        if name in {"write","delete","mkdir","rename","chmod","network","connect","open_workspace"}: raise SnapshotAccessError("operation denied")
        raise AttributeError(name)
