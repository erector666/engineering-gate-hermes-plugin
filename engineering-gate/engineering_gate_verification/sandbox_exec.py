"""Namespace helper: construct a minimal chroot and exec one exact argv."""
import ctypes
import json
import os
import shutil
import stat
import subprocess
import sys
import ctypes
from pathlib import Path


def mount(src, dst, flags=None):
    libc = ctypes.CDLL(None, use_errno=True)
    MS_BIND, MS_REC, MS_REMOUNT, MS_RDONLY = 4096, 16384, 32, 1
    if libc.mount(os.fsencode(src), os.fsencode(dst), None, MS_BIND | (MS_REC if Path(src).is_dir() else 0), None) != 0:
        raise OSError(ctypes.get_errno(), "bind mount failed")
    if flags == "ro" and not (os.statvfs(dst).f_flag & os.ST_RDONLY):
        if libc.mount(None, os.fsencode(dst), None, MS_BIND | MS_REMOUNT | MS_RDONLY, None) != 0:
            raise OSError(ctypes.get_errno(), "read-only remount failed")


def main():
    spec = json.loads(sys.argv[1]); root = Path(spec["root"]); snapshot = Path(spec["snapshot"]); argv = spec["argv"]
    if not argv or not Path(argv[0]).is_absolute(): raise ValueError("absolute executable required")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    for base in (Path("/lib"), Path("/lib64"), Path("/bin")):
        if base.is_symlink(): os.symlink(os.readlink(base), root / base.relative_to("/"))
    # Private mount tree; only the executable, its loader/libraries, and Python stdlib
    # are made visible. No host configuration, home, state, runtime, or socket trees.
    subprocess.run(["/bin/mount", "--make-rprivate", "/"], check=True)
    executable_alias = Path(argv[0])
    paths = {executable_alias.resolve()}
    aliases = [executable_alias] if executable_alias.is_symlink() else []
    if "python" in Path(argv[0]).name:
        if Path("/etc/ld.so.cache").exists(): paths.add(Path("/etc/ld.so.cache"))
        import sysconfig
        stdlib = Path(sysconfig.get_path("stdlib")); paths.add(stdlib)
        for loader in ("/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux-aarch64.so.1"):
            if Path(loader).exists(): paths.add(Path(loader).resolve()); aliases.append(Path(loader))
        import re
        runtime_files = [Path(argv[0]).resolve(), *stdlib.rglob("*.so")]
        for runtime in runtime_files:
            try: ldd = subprocess.check_output(["/usr/bin/ldd", str(runtime)], text=True, stderr=subprocess.DEVNULL)
            except Exception: continue
            for token in re.findall(r"(/[A-Za-z0-9_./+-]+)", ldd):
                candidate = Path(token)
                if candidate.exists():
                    paths.add(candidate.resolve())
                    if candidate.is_symlink(): aliases.append(candidate)
    for src in sorted(paths, key=lambda x: len(x.parts)):
        if not src.exists(): raise RuntimeError("required runtime path missing")
        dst = root / src.relative_to("/")
        dst.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        if src.is_dir(): dst.mkdir(mode=0o755, exist_ok=True)
        else: dst.touch(exist_ok=True)
        mount(src, dst, "ro")
    for source_alias in aliases:
        if source_alias.parts[1] == "lib64":
            (root / "usr/lib64").mkdir(mode=0o755, parents=True, exist_ok=True)
        alias = root / source_alias.relative_to("/")
        if alias.exists() or alias.is_symlink(): continue
        try: alias.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        except FileExistsError: pass
        os.symlink(os.readlink(source_alias), alias)
    (root / "workspace").mkdir(mode=0o555, exist_ok=True)
    mount(snapshot, root / "workspace", "ro")
    (root / "tmp").mkdir(mode=0o1777, exist_ok=True)
    subprocess.run(["/bin/mount", "-t", "tmpfs", "-o", "size=64m,nosuid,nodev", "tmpfs", str(root / "tmp")], check=True)
    (root / "dev").mkdir(mode=0o755, exist_ok=True)
    (root / "dev/null").touch(); mount("/dev/null", root / "dev/null")
    (root / "dev/urandom").touch(); mount("/dev/urandom", root / "dev/urandom")
    os.chroot(root); os.chdir("/")
    # A procfs instance belongs to this PID namespace and exposes no host process tree.
    Path('/proc').mkdir(mode=0o555, exist_ok=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b'proc', b'/proc', b'proc', 1 | 2 | 4 | 8, None) != 0: raise OSError(ctypes.get_errno(), 'proc mount failed')
    os.chdir('/workspace')
    # Complete trusted mounts before irrevocably dropping privilege.
    PR_SET_NO_NEW_PRIVS = 38
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0: raise OSError(ctypes.get_errno(), 'no_new_privs failed')
    PR_CAPBSET_DROP = 24
    for capability in range(64):
        if libc.prctl(PR_CAPBSET_DROP, capability, 0, 0, 0) != 0:
            err = ctypes.get_errno()
            if err not in (22,): raise OSError(err, 'capability bounding-set drop failed')
    class Header(ctypes.Structure): _fields_ = [('version', ctypes.c_uint32), ('pid', ctypes.c_int)]
    class Data(ctypes.Structure): _fields_ = [('effective', ctypes.c_uint32), ('permitted', ctypes.c_uint32), ('inheritable', ctypes.c_uint32)]
    header = Header(0x20080522, 0); data = (Data * 2)()
    if libc.capset(ctypes.byref(header), ctypes.byref(data)) != 0: raise OSError(ctypes.get_errno(), 'capability clear failed')
    # Ensure an exact manifest argv: no shell and no argument rewriting.
    os.execv(argv[0], argv)


if __name__ == "__main__": main()
