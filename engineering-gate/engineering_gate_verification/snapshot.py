"""Canonical immutable workspace snapshots."""
import hashlib, json, os, shutil, stat, uuid
from pathlib import Path

class SnapshotError(ValueError): pass

def _scan(root):
    root=Path(root).absolute()
    current=Path(root.anchor)
    for part in root.parts[1:]:
        current=current/part
        try: ancestor=current.lstat()
        except FileNotFoundError: raise SnapshotError('snapshot path ancestor is missing')
        if stat.S_ISLNK(ancestor.st_mode): raise SnapshotError('snapshot path ancestor is a symlink')
    st=root.lstat()
    if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode): raise SnapshotError('snapshot root must be a real directory')
    entries=[]
    for p in sorted(root.rglob('*'),key=lambda x:x.relative_to(root).as_posix()):
        s=p.lstat(); rel=p.relative_to(root).as_posix()
        if stat.S_ISLNK(s.st_mode) or not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)): raise SnapshotError('unsafe snapshot entry')
        if stat.S_ISREG(s.st_mode) and s.st_nlink!=1: raise SnapshotError('hardlinked snapshot file')
        mode=stat.S_IMODE(s.st_mode)
        if stat.S_ISREG(s.st_mode):
            h=hashlib.sha256()
            with p.open('rb') as f:
                for b in iter(lambda:f.read(131072),b''): h.update(b)
            digest=h.hexdigest(); kind='file'
        else: digest=None; kind='dir'
        entries.append({'path':rel,'kind':kind,'mode':mode,'digest':digest})
    payload=json.dumps(entries,sort_keys=True,separators=(',',':')).encode()
    return hashlib.sha256(payload).hexdigest(),entries

def tree_digest(path): return _scan(path)[0]

def material_workspace_digest(path):
    """Digest current material paths/content using immutable snapshot mode normalization."""
    root=Path(path).absolute(); entries=[]
    _scan(root)
    for p in sorted(root.rglob('*'),key=lambda x:x.relative_to(root).as_posix()):
        s=p.lstat(); rel=p.relative_to(root).as_posix()
        if stat.S_ISDIR(s.st_mode): entries.append({'path':rel,'kind':'dir','mode':0o550,'digest':None})
        else:
            h=hashlib.sha256()
            with p.open('rb') as f:
                for b in iter(lambda:f.read(131072),b''): h.update(b)
            entries.append({'path':rel,'kind':'file','mode':0o550 if s.st_mode&0o111 else 0o440,'digest':h.hexdigest()})
    return hashlib.sha256(json.dumps(entries,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def create_snapshot(source_workspace,destination_root):
    src=Path(source_workspace); dstroot=Path(destination_root)
    _scan(src)
    dstroot.mkdir(mode=0o750,parents=True,exist_ok=True)
    if dstroot.is_symlink() or not dstroot.is_dir(): raise SnapshotError('unsafe snapshot destination')
    os.chmod(dstroot,0o750)
    target=dstroot/('snapshot-'+uuid.uuid4().hex)
    target.mkdir(mode=0o700)
    try:
        for p in [src,*sorted(src.rglob('*'),key=lambda x:x.relative_to(src).as_posix())]:
            rel=p.relative_to(src); out=target/rel if str(rel)!='.' else target; s=p.lstat()
            if stat.S_ISDIR(s.st_mode):
                if out!=target: out.mkdir(mode=0o700)
            else:
                fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
                with os.fdopen(fd,'wb') as f, p.open('rb') as inp: shutil.copyfileobj(inp,f)
                os.chmod(out,0o550 if s.st_mode&0o111 else 0o440)
        for p in sorted(target.rglob('*'),key=lambda x:len(x.parts),reverse=True):
            if p.is_dir(): os.chmod(p,0o550)
        os.chmod(target,0o550)
    except BaseException:
        os.chmod(target,0o700); shutil.rmtree(target); raise
    digest=tree_digest(target)
    return {'snapshot_id':target.name,'path':str(target),'tree_digest':digest}

def verify_snapshot(snapshot):
    path=snapshot['path'] if isinstance(snapshot,dict) else snapshot
    expected=snapshot.get('tree_digest') if isinstance(snapshot,dict) else None
    digest,_=_scan(path)
    if expected is not None and digest!=expected: raise SnapshotError('snapshot tree digest mismatch')
    return digest
