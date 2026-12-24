#!/usr/bin/env python3
"""Disposable native-Windows W0 proof. All mutable state is confined to a temp root."""
from __future__ import annotations
import argparse, ctypes, hashlib, json, os, platform, shutil, subprocess, sys, tempfile, uuid
from ctypes import wintypes
from pathlib import Path

REQUIRED = ("separate_security_identities", "authenticated_ipc", "os_workspace_acl", "adapter_bypass_denied", "approver_impersonation_denied", "administrator_inheritance_blocked", "job_resource_limits", "service_state_acl")
ROLES = ("builder", "worker", "verifier", "intruder")


def digest_file(path):
    try:
        h=hashlib.sha256()
        with open(path,"rb") as f:
            for b in iter(lambda:f.read(1<<20),b""): h.update(b)
        return h.hexdigest()
    except OSError: return None

def dave_snapshot(home):
    result={"home":str(home),"files":{},"skills_tree_sha256":None}
    for n in ("config.yaml","SOUL.md"): result["files"][n]=digest_file(home/n)
    p=home/"skills"
    if p.is_dir():
        h=hashlib.sha256()
        for f in sorted((x for x in p.rglob("*") if x.is_file()),key=lambda x:str(x).casefold()):
            h.update(str(f.relative_to(p)).replace("\\","/").encode()); h.update((digest_file(f) or "unreadable").encode())
        result["skills_tree_sha256"]=h.hexdigest()
    return result

def emit(r,p):
    data=json.dumps(r,sort_keys=True,indent=2)+"\n"
    if p: p.write_text(data,encoding="utf-8")
    else: print(data,end="")

class SI(ctypes.Structure):
    _fields_=[("cb",wintypes.DWORD),("lpReserved",wintypes.LPWSTR),("lpDesktop",wintypes.LPWSTR),("lpTitle",wintypes.LPWSTR),("dwX",wintypes.DWORD),("dwY",wintypes.DWORD),("dwXSize",wintypes.DWORD),("dwYSize",wintypes.DWORD),("dwXCountChars",wintypes.DWORD),("dwYCountChars",wintypes.DWORD),("dwFillAttribute",wintypes.DWORD),("dwFlags",wintypes.DWORD),("wShowWindow",wintypes.WORD),("cbReserved2",wintypes.WORD),("lpReserved2",ctypes.c_void_p),("hStdInput",wintypes.HANDLE),("hStdOutput",wintypes.HANDLE),("hStdError",wintypes.HANDLE)]
class SIX(ctypes.Structure): _fields_=[("StartupInfo",SI),("lpAttributeList",ctypes.c_void_p)]
class SC(ctypes.Structure): _fields_=[("AppContainerSid",ctypes.c_void_p),("Capabilities",ctypes.c_void_p),("CapabilityCount",wintypes.DWORD),("Reserved",wintypes.DWORD)]
class PI(ctypes.Structure): _fields_=[("hProcess",wintypes.HANDLE),("hThread",wintypes.HANDLE),("dwProcessId",wintypes.DWORD),("dwThreadId",wintypes.DWORD)]

def winapi():
    k=ctypes.WinDLL("kernel32",use_last_error=True); a=ctypes.WinDLL("advapi32",use_last_error=True); u=ctypes.WinDLL("userenv",use_last_error=True); o=ctypes.WinDLL("ole32",use_last_error=True)
    k.InitializeProcThreadAttributeList.argtypes=[ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,ctypes.POINTER(ctypes.c_size_t)]; k.UpdateProcThreadAttribute.argtypes=[ctypes.c_void_p,wintypes.DWORD,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_void_p]; k.DeleteProcThreadAttributeList.argtypes=[ctypes.c_void_p]
    k.CreateProcessW.argtypes=[wintypes.LPCWSTR,wintypes.LPWSTR,ctypes.c_void_p,ctypes.c_void_p,wintypes.BOOL,wintypes.DWORD,ctypes.c_void_p,wintypes.LPCWSTR,ctypes.c_void_p,ctypes.POINTER(PI)]; k.CreateProcessW.restype=wintypes.BOOL
    k.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD]; k.GetExitCodeProcess.argtypes=[wintypes.HANDLE,ctypes.POINTER(wintypes.DWORD)]; k.CloseHandle.argtypes=[wintypes.HANDLE]
    a.ConvertSidToStringSidW.argtypes=[ctypes.c_void_p,ctypes.POINTER(wintypes.LPWSTR)]; a.ConvertSidToStringSidW.restype=wintypes.BOOL
    u.CreateAppContainerProfile.argtypes=[wintypes.LPCWSTR,wintypes.LPCWSTR,wintypes.LPCWSTR,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(ctypes.c_void_p)]; u.CreateAppContainerProfile.restype=ctypes.c_long; u.DeleteAppContainerProfile.argtypes=[wintypes.LPCWSTR]; u.DeleteAppContainerProfile.restype=ctypes.c_long
    return k,a,u,o

def run_helper(k, exe, sidptr, cwd, args, suspended=False, job=None):
    size=ctypes.c_size_t(); k.InitializeProcThreadAttributeList(None,1,0,ctypes.byref(size)); buf=ctypes.create_string_buffer(size.value)
    if not k.InitializeProcThreadAttributeList(buf,1,0,ctypes.byref(size)): raise ctypes.WinError(ctypes.get_last_error())
    caps=SC(sidptr,None,0,0); si=SIX(); si.StartupInfo.cb=ctypes.sizeof(SIX); si.lpAttributeList=ctypes.cast(buf,ctypes.c_void_p); pi=PI()
    flags=0x00080000|(0x4 if suspended else 0); cmd=ctypes.create_unicode_buffer('"'+str(exe)+'" '+args)
    try:
        if sidptr and not k.UpdateProcThreadAttribute(buf,0,0x00020009,ctypes.byref(caps),ctypes.sizeof(caps),None,None): raise ctypes.WinError(ctypes.get_last_error())
        if not k.CreateProcessW(None,cmd,None,None,False,flags,None,str(cwd),ctypes.byref(si),ctypes.byref(pi)): raise ctypes.WinError(ctypes.get_last_error())
        if job and not k.AssignProcessToJobObject(job,pi.hProcess): raise ctypes.WinError(ctypes.get_last_error())
        if suspended: k.ResumeThread(pi.hThread)
        waited=k.WaitForSingleObject(pi.hProcess,15000)
        if waited!=0: k.TerminateProcess(pi.hProcess,0xdead); raise TimeoutError("helper timeout")
        code=wintypes.DWORD(); k.GetExitCodeProcess(pi.hProcess,ctypes.byref(code)); return code.value,pi
    finally:
        k.DeleteProcThreadAttributeList(buf)

def run_probe(k,exe,sidptr,cwd,out,mode,*args,job=None,suspended=False):
    argv=" ".join('"'+str(x).replace('"','\\"')+'"' for x in (mode,out,*args))
    code,pi=run_helper(k,exe,sidptr,cwd,argv,job=job,suspended=suspended)
    k.CloseHandle(pi.hThread); k.CloseHandle(pi.hProcess)
    if code!=0 or not Path(out).is_file(): raise RuntimeError(f"helper {mode} exited {code} without output")
    return json.loads(Path(out).read_text(encoding="utf-8"))

def acl(path, grants, inheritance=False):
    cmd=["icacls",str(path),"/inheritance:r"] if not inheritance else ["icacls",str(path)]
    if not inheritance:
        for principal,rights in grants: cmd += ["/grant:r",f"*{principal}:{rights}"]
    else:
        for principal,rights in grants: cmd += ["/grant",f"*{principal}:{rights}"]
    p=subprocess.run(cmd,capture_output=True,text=True)
    if p.returncode: raise RuntimeError(f"icacls failed ({p.returncode}): {p.stdout} {p.stderr}")
    return p.stdout.strip()

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--dave-home",type=Path,default=Path(os.environ.get("LOCALAPPDATA",""))/"hermes"); ap.add_argument("--output",type=Path); args=ap.parse_args()
    before=dave_snapshot(args.dave_home); report={"schema":"engineering-gate.w0-platform-proof.v1","overall_status":"failed","environment":{"os":platform.platform(),"python":sys.version.split()[0],"user":os.environ.get("USERNAME"),"domain":os.environ.get("USERDOMAIN"),"dave_home":str(args.dave_home)},"dave_before":before,"dave_after":None,"capabilities":{n:{"status":"unavailable","detail":"not completed","evidence":[]} for n in REQUIRED},"identity_observations":{},"acl_observations":[],"ipc_observations":[],"job_observations":{},"cleanup":{"profiles":[],"root_removed":False}}
    if os.name!="nt": report["error"]="Native Windows Python is required; WSL and non-Windows execution are unsupported."; report["dave_after"]=before; emit(report,args.output); return 2
    k,a,u,o=winapi(); root=Path(tempfile.mkdtemp(prefix="engineering-gate-w0-")); names={}; sidptr={}; sids={}; handles=[]
    def setcap(name,ok,evidence,detail): report["capabilities"][name]={"status":"verified" if ok and evidence else "failed","detail":detail,"evidence":evidence}
    try:
        for role in ROLES:
            name="EngineeringGate.W0."+uuid.uuid4().hex; ptr=ctypes.c_void_p(); hr=u.CreateAppContainerProfile(name,name,"Disposable W0 platform proof",None,0,ctypes.byref(ptr))
            if hr!=0: raise OSError(f"CreateAppContainerProfile {role}: HRESULT 0x{hr&0xffffffff:08x}")
            names[role]=name; sidptr[role]=ptr; sp=wintypes.LPWSTR()
            if not a.ConvertSidToStringSidW(ptr,ctypes.byref(sp)): raise ctypes.WinError(ctypes.get_last_error())
            sids[role]=sp.value; k.LocalFree(sp)
        # Resolve real current-user SID, never a username ACL alias.
        import win32security, win32api
        token=win32security.OpenProcessToken(win32api.GetCurrentProcess(),win32security.TOKEN_QUERY); user_sid=win32security.GetTokenInformation(token,win32security.TokenUser)[0]; user=win32security.ConvertSidToStringSid(user_sid)
        admin=win32security.ConvertSidToStringSid(win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid,None)); system="S-1-5-18"
        (root/"bin").mkdir(); (root/"workspace").mkdir(); (root/"authority").mkdir(); (root/"admin_only").mkdir()
        binp=root/"bin"; workspace=root/"workspace"; authority=root/"authority"; adminonly=root/"admin_only"
        compiler=Path(os.environ["WINDIR"])/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"; exe=binp/"windows_w0_probe_helper.exe"
        subprocess.run([str(compiler),"/nologo","/out:"+str(exe),str(Path(__file__).with_name("windows_w0_probe_helper.cs"))],check=True,capture_output=True,text=True)
        acl(binp,[(user,"(OI)(CI)F"),(system,"(OI)(CI)F")]);
        for sid in sids.values(): acl(binp,[(sid,"(OI)(CI)RX")],True); acl(exe,[(sid,"RX")],True)
        acl(workspace,[(user,"(OI)(CI)F"),(system,"(OI)(CI)F"),(admin,"(OI)(CI)F"),(sids["builder"],"(OI)(CI)RX"),(sids["worker"],"(OI)(CI)M"),(sids["verifier"],"(OI)(CI)RX")])
        protected=workspace/"target.txt"; protected.write_text("protected-known-content\n",encoding="utf-8"); (workspace/"worker.txt").write_text("worker-original\n",encoding="utf-8")
        acl(authority,[(user,"(OI)(CI)F"),(system,"(OI)(CI)F")]); state=authority/"state.json"; state.write_text('{"state":"authority-only"}\n',encoding="utf-8")
        acl(adminonly,[(user,"(OI)(CI)F"),(system,"(OI)(CI)F"),(admin,"(OI)(CI)F")]); adminfile=adminonly/"admin.txt"; adminfile.write_text("admin-only\n",encoding="utf-8")
        outdirs={}
        for role in ROLES:
            d=root/("out_"+role); d.mkdir(); acl(d,[(user,"(OI)(CI)F"),(system,"(OI)(CI)F"),(sids[role],"(OI)(CI)M")]); outdirs[role]=d
        groups=win32security.GetTokenInformation(token,win32security.TokenGroups)
        parent_admin=any(win32security.ConvertSidToStringSid(g[0])==admin for g in groups)
        elev=win32security.GetTokenInformation(token,win32security.TokenElevation)
        try: elev_type=win32security.GetTokenInformation(token,win32security.TokenElevationType)
        except Exception: elev_type=None
        obs={}; helper_sid_ok=True
        for role in ROLES:
            q=run_probe(k,exe,sidptr[role],outdirs[role],outdirs[role]/"identity.json","identity")
            obs[role]=q; helper_sid_ok &= q.get("is_appcontainer") is True and q.get("appcontainer_sid")==sids[role]
        report["identity_observations"]={"assigned_sids":sids,"helpers":obs,"parent_is_admin":bool(parent_admin),"parent_token_elevation":int(elev),"parent_elevation_type":elev_type,"helper_sha256":digest_file(exe)}
        setcap("separate_security_identities",len(set(sids.values()))==4 and helper_sid_ok,[f"{r}:assigned={sids[r]},observed={obs[r].get('appcontainer_sid')},is_appcontainer={obs[r].get('is_appcontainer')}" for r in ROLES],"Four profiles and matching helper token identities.")
        digest_before=digest_file(protected); b_read=run_probe(k,exe,sidptr["builder"],outdirs["builder"],outdirs["builder"]/"br.json","read",protected); b_write=run_probe(k,exe,sidptr["builder"],outdirs["builder"],outdirs["builder"]/"bw.json","write",protected,"tampered"); digest_after=digest_file(protected)
        w=run_probe(k,exe,sidptr["worker"],outdirs["worker"],outdirs["worker"]/"w.json","write",workspace/"worker.txt","worker-updated"); worker_content=(workspace/"worker.txt").read_text(encoding="utf-8")
        vread=run_probe(k,exe,sidptr["verifier"],outdirs["verifier"],outdirs["verifier"]/"vr.json","read",protected); vwrite=run_probe(k,exe,sidptr["verifier"],outdirs["verifier"],outdirs["verifier"]/"vw.json","write",protected,"no")
        report["acl_observations"].append({"builder_read":b_read,"builder_write":b_write,"protected_sha256_before":digest_before,"protected_sha256_after":digest_after,"worker_write":w,"worker_content":worker_content,"verifier_read":vread,"verifier_write":vwrite})
        matrix=(b_read.get("ok") and not b_write.get("ok") and digest_before==digest_after and w.get("ok") and worker_content=="worker-updated" and vread.get("ok") and not vwrite.get("ok"))
        setcap("os_workspace_acl",bool(matrix),[f"builder read={b_read.get('ok')}, write={b_write.get('ok')}; worker write={w.get('ok')} content={worker_content!r}; verifier read={vread.get('ok')}, write={vwrite.get('ok')}",f"protected SHA256 unchanged={digest_before==digest_after}"],"Workspace ACL matrix observed through helper processes.")
        setcap("adapter_bypass_denied",not b_write.get("ok") and digest_before==digest_after,[f"builder direct overwrite ok={b_write.get('ok')}",f"protected digest before={digest_before}",f"protected digest after={digest_after}"],"Builder direct filesystem write denied and protected digest unchanged.")
        authority_obs=[]
        for role in ("builder","worker","verifier"):
            rd=run_probe(k,exe,sidptr[role],outdirs[role],outdirs[role]/"ar.json","read",state); wr=run_probe(k,exe,sidptr[role],outdirs[role],outdirs[role]/"aw.json","write",state,"tamper"); authority_obs.append({"role":role,"read":rd,"write":wr})
        current=run_probe(k,exe,None,outdirs["builder"],outdirs["builder"]/"current.json","read",state)
        report["acl_observations"].append({"authority":authority_obs,"current_user_read":current})
        stateok=all(not x["read"].get("ok") and not x["write"].get("ok") for x in authority_obs) and current.get("ok")
        setcap("service_state_acl",stateok,[f"{x['role']}: read={x['read'].get('ok')} write={x['write'].get('ok')}" for x in authority_obs]+[f"authority user read={current.get('ok')}"],"Authority state ACL excludes all three AppContainer identities.")
        adm=run_probe(k,exe,sidptr["builder"],outdirs["builder"],outdirs["builder"]/"adm.json","write",adminfile,"tampered"); facts=obs["builder"]
        adminok=not adm.get("ok") and facts.get("is_admin") is False
        setcap("administrator_inheritance_blocked",adminok,[f"parent token membership Administrators={bool(parent_admin)} token_elevation={int(elev)} elevation_type={elev_type}",f"builder token is_admin={facts.get('is_admin')}",f"builder admin-only write ok={adm.get('ok')}"],"Non-elevated-parent AppContainer proof; not elevated service-token proof.")
        # Named pipe server. Security descriptor limits connect access to authority + three intended clients.
        pipe="egw0_"+uuid.uuid4().hex; pipepath="\\\\.\\pipe\\"+pipe; sdptr=ctypes.c_void_p(); secdesc=ctypes.WinDLL("advapi32",use_last_error=True); secdesc.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,ctypes.POINTER(ctypes.c_void_p),ctypes.c_void_p]
        sddl="D:P(A;;GA;;;"+user+")"+"".join("(A;;GA;;;"+sids[r]+")" for r in ("builder","worker","verifier"))
        if not secdesc.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,1,ctypes.byref(sdptr),None): raise ctypes.WinError(ctypes.get_last_error())
        class SA(ctypes.Structure): _fields_=[("nLength",wintypes.DWORD),("lpSecurityDescriptor",ctypes.c_void_p),("bInheritHandle",wintypes.BOOL)]
        sa=SA(ctypes.sizeof(SA),sdptr,False); k.CreateNamedPipeW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,wintypes.DWORD,wintypes.DWORD,wintypes.DWORD,wintypes.DWORD,ctypes.POINTER(SA)]; k.CreateNamedPipeW.restype=wintypes.HANDLE
        k.ConnectNamedPipe.argtypes=[wintypes.HANDLE,ctypes.c_void_p]; k.ReadFile.argtypes=[wintypes.HANDLE,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD),ctypes.c_void_p]; k.WriteFile.argtypes=[wintypes.HANDLE,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD),ctypes.c_void_p]
        a.ImpersonateNamedPipeClient.argtypes=[wintypes.HANDLE]; a.RevertToSelf.restype=wintypes.BOOL
        a.GetTokenInformation.argtypes=[wintypes.HANDLE,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD)]; a.GetTokenInformation.restype=wintypes.BOOL
        # Per connection: client launched, server authenticates impersonation token then returns a bounded response.
        pipe_results=[]
        def serve_once():
            h=k.CreateNamedPipeW(pipepath,0x00000003,0x00000004|0x00000002|0x00000008,1,65536,65536,5000,ctypes.byref(sa))
            if h==wintypes.HANDLE(-1).value: raise ctypes.WinError(ctypes.get_last_error())
            if not k.ConnectNamedPipe(h,None) and ctypes.get_last_error()!=535: k.CloseHandle(h); raise ctypes.WinError(ctypes.get_last_error())
            n=wintypes.DWORD(); buf=ctypes.create_string_buffer(65537); ok=k.ReadFile(h,buf,65537,ctypes.byref(n),None)
            raw=buf.raw[:n.value]; valid=ok and n.value<=65536 and raw.endswith(b"\n")
            peer={"sid":None,"is_appcontainer":False,"appcontainer_sid":None}
            try:
                if not a.ImpersonateNamedPipeClient(h): raise ctypes.WinError(ctypes.get_last_error())
                pt=win32security.OpenThreadToken(win32api.GetCurrentThread(),win32security.TOKEN_QUERY,True)
                hp=int(pt)
                peer["sid"]=win32security.ConvertSidToStringSid(win32security.GetTokenInformation(pt,win32security.TokenUser)[0])
                isac=wintypes.DWORD(); needed=wintypes.DWORD()
                if a.GetTokenInformation(hp,29,ctypes.byref(isac),4,ctypes.byref(needed)): peer["is_appcontainer"]=bool(isac.value)
                needed=wintypes.DWORD()
                a.GetTokenInformation(hp,31,None,0,ctypes.byref(needed))
                if needed.value:
                    tbuf=ctypes.create_string_buffer(needed.value)
                    if a.GetTokenInformation(hp,31,tbuf,needed.value,ctypes.byref(needed)):
                        sidp=ctypes.c_void_p.from_buffer(tbuf).value; sp=wintypes.LPWSTR()
                        if sidp and a.ConvertSidToStringSidW(sidp,ctypes.byref(sp)):
                            peer["appcontainer_sid"]=sp.value; k.LocalFree(sp)
                try: req=json.loads(raw.rstrip(b"\n").decode("utf-8"))
                except Exception: req={}
                accepted=(valid and req.get("version")==1 and req.get("operation")=="proof.role_check" and req.get("payload",{}).get("role_claim")=="approver" and req.get("payload",{}).get("approver_sid")==user and peer["sid"]==user and not peer["is_appcontainer"])
                response={"ok":bool(accepted),"reason":"accepted" if accepted else "role_claim_mismatch"}
            finally: a.RevertToSelf()
            data=(json.dumps(response,separators=(",",":"))+"\n").encode(); written=wintypes.DWORD(); k.WriteFile(h,data,len(data),ctypes.byref(written),None); k.FlushFileBuffers(h); k.DisconnectNamedPipe(h); k.CloseHandle(h)
            return peer,response
        # Server connections are synchronized by the helper attempts via dedicated server thread.
        import threading
        server_results=[]
        def server_n(n):
            for _ in range(n): server_results.append(serve_once())
        th=threading.Thread(target=server_n,args=(2,),daemon=True); th.start()
        claims=[("builder",sidptr["builder"],outdirs["builder"],{"role_claim":"approver","approver_sid":user}), ("authority",None,outdirs["builder"],{"role_claim":"approver","approver_sid":user})]
        for i,(role,sp,od,payload) in enumerate(claims):
            req={"version":1,"request_id":str(i),"operation":"proof.role_check","payload":payload}; result=run_probe(k,exe,sp,od,od/f"pipe{i}.json","pipe",pipe,json.dumps(req,separators=(",",":"))); pipe_results.append({"client":role,"result":result})
        th.join(8)
        # Probe the DACL itself with an instance that has no server waiter. NOWAIT
        # leaves the instance listening while the intruder's open is rejected.
        ih=k.CreateNamedPipeW(pipepath,0x00000003,0x00000004|0x00000002|0x00000008,1,65536,65536,1000,ctypes.byref(sa))
        if ih==wintypes.HANDLE(-1).value: raise ctypes.WinError(ctypes.get_last_error())
        intruder=run_probe(k,exe,sidptr["intruder"],outdirs["intruder"],outdirs["intruder"]/"intruder-pipe.json","pipe",pipe,json.dumps({"version":1,"request_id":"intruder","operation":"proof.role_check","payload":{"role_claim":"approver","approver_sid":user}},separators=(",",":")))
        k.CloseHandle(ih); pipe_results.append({"client":"intruder","result":intruder})
        report["ipc_observations"]={"pipe_name":pipe,"server_peers":[x[0] for x in server_results],"responses":[x[1] for x in server_results],"clients":pipe_results,"sddl":sddl}
        ipcok=len(server_results)==2 and server_results[0][0].get("appcontainer_sid")==sids["builder"] and server_results[0][1].get("reason")=="role_claim_mismatch" and server_results[1][0].get("sid")==user and server_results[1][1].get("ok") is True and all(x["result"].get("ok") for x in pipe_results[:2]) and intruder.get("ok") is False
        setcap("authenticated_ipc",ipcok,[f"builder kernel AppContainer SID={server_results[0][0].get('appcontainer_sid') if server_results else None}; response={server_results[0][1] if server_results else None}",f"authority kernel SID={server_results[1][0].get('sid') if len(server_results)>1 else None}; response={server_results[1][1] if len(server_results)>1 else None}",f"intruder pipe open ok={intruder.get('ok')} error={intruder.get('error_type')}","pipe uses PIPE_REJECT_REMOTE_CLIENTS and protected DACL"],"Named pipe validates impersonated kernel token; DACL denies intruder open.")
        setcap("approver_impersonation_denied",ipcok,["builder approver claim rejected from impersonated AppContainer SID",f"authority SID {user} valid approver claim accepted"],"Forged approver claims are denied; authority user claim is accepted.")
        # Job limit 1; suspended worker is assigned before resume, child creation then fails.
        k.CreateJobObjectW.restype=wintypes.HANDLE; job=k.CreateJobObjectW(None,None); handles.append(job)
        class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure): _fields_=[("PerProcessUserTimeLimit",ctypes.c_longlong),("PerJobUserTimeLimit",ctypes.c_longlong),("LimitFlags",wintypes.DWORD),("MinimumWorkingSetSize",ctypes.c_size_t),("MaximumWorkingSetSize",ctypes.c_size_t),("ActiveProcessLimit",wintypes.DWORD),("Affinity",ctypes.c_size_t),("PriorityClass",wintypes.DWORD),("SchedulingClass",wintypes.DWORD)]
        class JEL(ctypes.Structure): _fields_=[("BasicLimitInformation",JOBOBJECT_BASIC_LIMIT_INFORMATION),("IoInfo",ctypes.c_byte*48),("ProcessMemoryLimit",ctypes.c_size_t),("JobMemoryLimit",ctypes.c_size_t),("PeakProcessMemoryUsed",ctypes.c_size_t),("PeakJobMemoryUsed",ctypes.c_size_t)]
        lim=JEL(); lim.BasicLimitInformation.LimitFlags=0x8|0x2000; lim.BasicLimitInformation.ActiveProcessLimit=1
        k.SetInformationJobObject.argtypes=[wintypes.HANDLE,wintypes.INT,ctypes.c_void_p,wintypes.DWORD]; k.QueryInformationJobObject.argtypes=[wintypes.HANDLE,wintypes.INT,ctypes.c_void_p,wintypes.DWORD,ctypes.c_void_p]
        if not k.SetInformationJobObject(job,9,ctypes.byref(lim),ctypes.sizeof(lim)): raise ctypes.WinError(ctypes.get_last_error())
        # Suspended launch, assign, resume. run_helper accepts the job assignment sequence.
        jobout=run_probe(k,exe,sidptr["worker"],outdirs["worker"],outdirs["worker"]/"spawn.json","spawn",job=job,suspended=True)
        queried=JEL(); ifok=k.QueryInformationJobObject(job,9,ctypes.byref(queried),ctypes.sizeof(queried),None)
        report["job_observations"]={"active_process_limit":int(queried.BasicLimitInformation.ActiveProcessLimit),"limit_flags":int(queried.BasicLimitInformation.LimitFlags),"query_ok":bool(ifok),"spawn":jobout}
        jobok=bool(ifok) and queried.BasicLimitInformation.ActiveProcessLimit==1 and bool(queried.BasicLimitInformation.LimitFlags&0x2000) and not jobout.get("ok")
        setcap("job_resource_limits",jobok,[f"QueryInformationJobObject active_process_limit={queried.BasicLimitInformation.ActiveProcessLimit} flags=0x{queried.BasicLimitInformation.LimitFlags:x}",f"worker spawn child ok={jobout.get('ok')} error={jobout.get('error_type')}"],"Job active-process limit and kill-on-close queried; child creation denied.")
    except Exception as exc: report["error"]=f"{type(exc).__name__}: {exc}"
    finally:
        for h in handles:
            try: k.CloseHandle(h)
            except Exception: pass
        for role,name in list(names.items())[::-1]:
            hr=u.DeleteAppContainerProfile(name); report["cleanup"]["profiles"].append({"role":role,"hresult":int(hr),"ok":hr==0})
            if sidptr.get(role): o.CoTaskMemFree(sidptr[role])
        shutil.rmtree(root,ignore_errors=True); report["cleanup"]["root_removed"]=not root.exists()
        report["dave_after"]=dave_snapshot(args.dave_home); report["dave_hashes_unchanged"]=report["dave_before"]==report["dave_after"]
        if not all(x["ok"] for x in report["cleanup"]["profiles"]) or not report["cleanup"]["root_removed"]: report["error"]=(report.get("error","")+" cleanup incomplete").strip()
    if report.get("dave_hashes_unchanged") is not True: report["error"]="Dave Hermes fingerprints changed during proof."
    if all(x["status"]=="verified" and x["evidence"] for x in report["capabilities"].values()) and not report.get("error"): report["overall_status"]="verified"
    emit(report,args.output); return 0 if report["overall_status"]=="verified" else 1

if __name__=="__main__": raise SystemExit(main())
