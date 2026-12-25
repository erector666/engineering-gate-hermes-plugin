"""Native Win32 named-pipe framing and kernel-token authentication."""
import ctypes, json, os, struct, time
from ctypes import wintypes
from dataclasses import dataclass

class IPCError(ValueError): pass
@dataclass(frozen=True)
class PeerIdentity:
    user_sid: str
    appcontainer_sid: str | None
    is_appcontainer: bool
    pid: int
    integrity_level: str | None = None
    elevated: bool | None = None
    admin_group_enabled: bool | None = None

def _win():
    if os.name != 'nt': raise OSError('Windows named pipes require native Windows')
    try: import win32api, win32con, win32file, win32pipe, win32security
    except ImportError as e: raise RuntimeError('Windows named pipes require pywin32 on native Windows') from e
    return win32api, win32con, win32file, win32pipe, win32security

def sid_string_from_well_known(kind):
    *_, sec = _win()
    return str(sec.CreateWellKnownSid(kind))

def build_sddl(allowed_sids):
    if type(allowed_sids) not in (tuple,list,set) or not allowed_sids: raise ValueError('explicit SID allow list required')
    if any(type(s) is not str or not s.startswith('S-1-') for s in allowed_sids): raise ValueError('SID strings required')
    return 'D:P' + ''.join(f'(A;;GA;;;{s})' for s in sorted(set(allowed_sids))) + 'S:(ML;;NW;;;LW)'

def _recv_exact(handle, n, timeout):
    _, _, file, pipe, _ = _win(); end=time.monotonic()+timeout; chunks=[]; got=0
    while got<n:
        if time.monotonic()>end: raise TimeoutError('pipe read timed out')
        try: _, available, _=pipe.PeekNamedPipe(handle, min(n-got,65536))
        except Exception as e: raise IPCError('pipe closed during frame') from e
        if not available:
            time.sleep(min(0.01,max(0,end-time.monotonic()))); continue
        _, data=file.ReadFile(handle, min(n-got,available,65536)); chunks.append(data); got+=len(data)
        if not data: raise IPCError('short pipe frame')
    return b''.join(chunks)

def recv_json(handle, timeout=5):
    size=struct.unpack('>I',_recv_exact(handle,4,timeout))[0]
    if size<2 or size>1024*1024: raise IPCError('invalid frame size')
    raw=_recv_exact(handle,size,timeout)
    def pairs(items):
        d={}
        for k,v in items:
            if k in d: raise IPCError('duplicate JSON key')
            d[k]=v
        return d
    try:
        value=json.loads(raw.decode('utf-8','strict'),object_pairs_hook=pairs,parse_constant=lambda _: (_ for _ in ()).throw(IPCError('invalid number')))
    except (UnicodeError,json.JSONDecodeError) as e: raise IPCError('malformed JSON frame') from e
    if type(value) is not dict: raise IPCError('JSON object required')
    return value

def send_json(handle, value):
    _,_,file,_,_=_win(); raw=json.dumps(value,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')
    if len(raw)>1024*1024: raise IPCError('frame too large')
    file.WriteFile(handle,struct.pack('>I',len(raw))+raw)

def current_identity():
    api,con,file,pipe,sec=_win(); pt=None
    adv=ctypes.WinDLL('advapi32',use_last_error=True); kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    adv.GetTokenInformation.argtypes=[wintypes.HANDLE,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD)]; adv.GetTokenInformation.restype=wintypes.BOOL
    adv.ConvertSidToStringSidW.argtypes=[ctypes.c_void_p,ctypes.POINTER(wintypes.LPWSTR)]; adv.ConvertSidToStringSidW.restype=wintypes.BOOL
    kernel.LocalFree.argtypes=[wintypes.HLOCAL]; kernel.LocalFree.restype=wintypes.HLOCAL
    try:
        pt=sec.OpenProcessToken(api.GetCurrentProcess(),con.TOKEN_QUERY)
        hp=int(pt)
        user=sec.GetTokenInformation(pt,sec.TokenUser)[0]
        is_app=wintypes.DWORD(); needed=wintypes.DWORD()
        adv.GetTokenInformation(hp,29,ctypes.byref(is_app),ctypes.sizeof(is_app),ctypes.byref(needed))
        app_sid=None
        needed=wintypes.DWORD(); adv.GetTokenInformation(hp,31,None,0,ctypes.byref(needed))
        if needed.value:
            buf=ctypes.create_string_buffer(needed.value)
            if adv.GetTokenInformation(hp,31,buf,needed.value,ctypes.byref(needed)):
                sidptr=ctypes.c_void_p.from_buffer(buf).value
                if sidptr:
                    text=wintypes.LPWSTR()
                    if adv.ConvertSidToStringSidW(sidptr,ctypes.byref(text)):
                        try: app_sid=text.value
                        finally: kernel.LocalFree(text)
        try:
            elevation=bool(sec.GetTokenInformation(pt,sec.TokenElevation))
        except Exception: elevation=None
        try:
            groups=sec.GetTokenInformation(pt,sec.TokenGroups)
            admin_sid=sec.ConvertSidToStringSid(sec.CreateWellKnownSid(sec.WinBuiltinAdministratorsSid))
            admin_enabled=any(sec.ConvertSidToStringSid(g[0])==admin_sid and (g[1] & sec.SE_GROUP_ENABLED) for g in groups)
        except Exception: admin_enabled=None
        try:
            integrity=sec.ConvertSidToStringSid(sec.GetTokenInformation(pt,sec.TokenIntegrityLevel)[0])
        except Exception: integrity=None
        return PeerIdentity(sec.ConvertSidToStringSid(user),app_sid,bool(is_app.value),int(api.GetCurrentProcessId()),integrity,elevation,admin_enabled)
    finally:
        if pt is not None: pt.Close()

def authenticate_client(pipe_handle):
    api,con,file,pipe,sec=_win(); pt=None
    adv=ctypes.WinDLL('advapi32',use_last_error=True); kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    adv.GetTokenInformation.argtypes=[wintypes.HANDLE,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD)]; adv.GetTokenInformation.restype=wintypes.BOOL
    adv.ConvertSidToStringSidW.argtypes=[ctypes.c_void_p,ctypes.POINTER(wintypes.LPWSTR)]; adv.ConvertSidToStringSidW.restype=wintypes.BOOL
    kernel.LocalFree.argtypes=[wintypes.HLOCAL]; kernel.LocalFree.restype=wintypes.HLOCAL
    kernel.GetNamedPipeClientProcessId.argtypes=[wintypes.HANDLE,ctypes.POINTER(wintypes.ULONG)]; kernel.GetNamedPipeClientProcessId.restype=wintypes.BOOL
    try:
        sec.ImpersonateNamedPipeClient(pipe_handle)
        pt=sec.OpenThreadToken(api.GetCurrentThread(),con.TOKEN_QUERY,True)
        hp=int(pt)
        user=sec.GetTokenInformation(pt,sec.TokenUser)[0]
        is_app=wintypes.DWORD(); needed=wintypes.DWORD()
        if not adv.GetTokenInformation(hp,29,ctypes.byref(is_app),ctypes.sizeof(is_app),ctypes.byref(needed)): raise ctypes.WinError(ctypes.get_last_error())
        app_sid=None
        needed=wintypes.DWORD(); adv.GetTokenInformation(hp,31,None,0,ctypes.byref(needed))
        if needed.value:
            buf=ctypes.create_string_buffer(needed.value)
            if not adv.GetTokenInformation(hp,31,buf,needed.value,ctypes.byref(needed)): raise ctypes.WinError(ctypes.get_last_error())
            sidptr=ctypes.c_void_p.from_buffer(buf).value
            if sidptr:
                text=wintypes.LPWSTR()
                if not adv.ConvertSidToStringSidW(sidptr,ctypes.byref(text)): raise ctypes.WinError(ctypes.get_last_error())
                try: app_sid=text.value
                finally: kernel.LocalFree(text)
        pid=wintypes.ULONG()
        if not kernel.GetNamedPipeClientProcessId(int(pipe_handle),ctypes.byref(pid)): raise ctypes.WinError(ctypes.get_last_error())
        return PeerIdentity(sec.ConvertSidToStringSid(user),app_sid,bool(is_app.value),int(pid.value))
    finally:
        if pt is not None: pt.Close()
        try: sec.RevertToSelf()
        except Exception: pass

class PipeServer:
    ERROR_PIPE_CONNECTED=535
    ERROR_IO_PENDING=997
    def __init__(self,name,allowed_sids,timeout_ms=5000):
        self.name=name if name.startswith('\\\\.\\pipe\\') else '\\\\.\\pipe\\'+name; self.sddl=build_sddl(allowed_sids); self.timeout_ms=timeout_ms
    def accept(self):
        import pywintypes, win32event
        api,con,_,pipe,sec=_win(); sd=sec.ConvertStringSecurityDescriptorToSecurityDescriptor(self.sddl,1)
        sa=pywintypes.SECURITY_ATTRIBUTES(); sa.SECURITY_DESCRIPTOR=sd; sa.bInheritHandle=False
        h=None; ev=None
        try:
            h=pipe.CreateNamedPipe(self.name,pipe.PIPE_ACCESS_DUPLEX,pipe.PIPE_TYPE_BYTE|pipe.PIPE_READMODE_BYTE|pipe.PIPE_WAIT|pipe.PIPE_REJECT_REMOTE_CLIENTS,1,65536,65536,self.timeout_ms,sa)
        except Exception as e:
            raise RuntimeError(f'CreateNamedPipe failed name={self.name} sddl={self.sddl}: {e}') from e
        try:
            ev=win32event.CreateEvent(None,True,False,None)
            ov=pywintypes.OVERLAPPED(); ov.hEvent=ev
            try:
                result=pipe.ConnectNamedPipe(h,ov)
            except pywintypes.error as e:
                if e.winerror!=self.ERROR_PIPE_CONNECTED: raise
                result=0
            if result not in (0,None,self.ERROR_PIPE_CONNECTED,self.ERROR_IO_PENDING):
                raise OSError(result,'ConnectNamedPipe failed')
            if result==self.ERROR_IO_PENDING:
                if win32event.WaitForSingleObject(ev,self.timeout_ms)!=win32event.WAIT_OBJECT_0:
                    raise TimeoutError('named pipe connect timed out')
            return h
        except BaseException:
            h.Close(); raise
        finally:
            if ev is not None: ev.Close()

class PipeClient:
    def __init__(self,name,timeout_ms=5000): self.name=name if name.startswith('\\\\.\\pipe\\') else '\\\\.\\pipe\\'+name; self.timeout_ms=timeout_ms
    def connect(self):
        _,con,file,pipe,_=_win(); pipe.WaitNamedPipe(self.name,self.timeout_ms)
        return file.CreateFile(self.name,con.GENERIC_READ|con.GENERIC_WRITE,0,None,con.OPEN_EXISTING,0,None)
    def request(self,request):
        h=self.connect()
        try: send_json(h,request); return recv_json(h,self.timeout_ms/1000)
        finally: h.Close()
