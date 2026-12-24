"""Canonical immutable workspace snapshots."""
import hashlib, json, os, shutil, stat, uuid
from pathlib import Path

class SnapshotError(ValueError): pass

MAX_SNAPSHOT_ENTRIES=100_000
MAX_SNAPSHOT_BYTES=1_000_000_000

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
    entries=[]; files=[]; total=0
    def walk():
        for base,dirs,names in os.walk(root,topdown=True,followlinks=False):
            dirs.sort(); names.sort(); base=Path(base)
            for name in dirs: yield base/name
            for name in names: yield base/name
    for p in walk():
        s=p.lstat(); rel=p.relative_to(root).as_posix()
        if stat.S_ISLNK(s.st_mode) or not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)): raise SnapshotError('unsafe snapshot entry')
        if stat.S_ISREG(s.st_mode) and s.st_nlink!=1: raise SnapshotError('hardlinked snapshot file')
        if len(entries)+1>MAX_SNAPSHOT_ENTRIES: raise SnapshotError('snapshot entry count cap exceeded')
        if stat.S_ISREG(s.st_mode):
            total+=s.st_size
            if total>MAX_SNAPSHOT_BYTES: raise SnapshotError('snapshot byte cap exceeded')
            files.append((p,s.st_size,len(entries)))
        entries.append({'path':rel,'kind':'file' if stat.S_ISREG(s.st_mode) else 'dir','mode':stat.S_IMODE(s.st_mode),'digest':None})
    # Enforce both resource caps for the complete inventory before opening any file.
    for p,size,index in files:
        h=hashlib.sha256()
        with p.open('rb') as f:
            remaining=size
            while remaining:
                b=f.read(min(131072,remaining))
                if not b: raise SnapshotError('snapshot file changed while scanning')
                h.update(b); remaining-=len(b)
        entries[index]['digest']=h.hexdigest()
    entries.sort(key=lambda e:e['path'])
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
    _,inventory=_scan(src)
    dstroot.mkdir(mode=0o750,parents=True,exist_ok=True)
    if dstroot.is_symlink() or not dstroot.is_dir(): raise SnapshotError('unsafe snapshot destination')
    os.chmod(dstroot,0o750)
    target=dstroot/('snapshot-'+uuid.uuid4().hex)
    target.mkdir(mode=0o700)
    try:
        for item in inventory:
            rel=Path(item['path']); p=src/rel; out=target/rel; s=p.lstat()
            if stat.S_ISDIR(s.st_mode):
                if out!=target: out.mkdir(mode=0o700)
            else:
                fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
                with os.fdopen(fd,'wb') as f, p.open('rb') as inp:
                    remaining=s.st_size
                    while remaining:
                        chunk=inp.read(min(131072,remaining))
                        if not chunk: raise SnapshotError('snapshot file changed while copying')
                        f.write(chunk); remaining-=len(chunk)
                    if inp.read(1): raise SnapshotError('snapshot file grew while copying')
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
