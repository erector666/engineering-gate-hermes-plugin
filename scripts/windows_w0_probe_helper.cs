using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Runtime.InteropServices;
using System.ComponentModel;
using System.Collections.Generic;

public static class W0Probe {
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr p,uint a,out IntPtr t);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool GetTokenInformation(IntPtr t,int c,IntPtr b,int n,out int needed);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    const int TokenElevationType=18, TokenElevation=20, TokenIsAppContainer=29, TokenAppContainerSid=31;
    static object Query(IntPtr token,int cls,int size) { int need=0; GetTokenInformation(token,cls,IntPtr.Zero,0,out need); if(need<=0) need=size; IntPtr b=Marshal.AllocHGlobal(need); try { int n; if(!GetTokenInformation(token,cls,b,need,out n)) return null; if(cls==TokenAppContainerSid) { IntPtr sid=Marshal.ReadIntPtr(b); return sid==IntPtr.Zero?null:new SecurityIdentifier(sid).Value; } return Marshal.ReadInt32(b); } catch { return null; } finally { Marshal.FreeHGlobal(b); } }
    static string Esc(string s) { return (s??"").Replace("\\","\\\\").Replace("\"","\\\"").Replace("\r","\\r").Replace("\n","\\n"); }
    static void Write(string path,string json) { File.WriteAllText(path,json+"\n",new UTF8Encoding(false)); }
    static string Error(Exception e) { Win32Exception w=e as Win32Exception; if(w==null && e.InnerException!=null) w=e.InnerException as Win32Exception; return "\"error_type\":\""+Esc(e.GetType().Name)+"\",\"win32_error\":"+(w==null?"null":w.NativeErrorCode.ToString()); }
    static int Main(string[] a) {
      if(a.Length<2) return 3; string mode=a[0], output=a[1];
      try {
        if(mode=="identity") {
          using(WindowsIdentity id=WindowsIdentity.GetCurrent()) { var p=new WindowsPrincipal(id); IntPtr t=IntPtr.Zero; bool app=false, admins=false; object et=null,el=null; string ac=null;
            try { if(OpenProcessToken(GetCurrentProcess(),8,out t)) { app=Convert.ToInt32(Query(t,TokenIsAppContainer,4)??0)!=0; ac=Query(t,TokenAppContainerSid,IntPtr.Size) as string; et=Query(t,TokenElevationType,4); el=Query(t,TokenElevation,4); try { foreach(IdentityReference g in id.Groups) if(g.Translate(typeof(SecurityIdentifier)).Value==new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null).Value) admins=true; } catch {} } } catch {} finally { if(t!=IntPtr.Zero) CloseHandle(t); }
            Write(output,"{\"sid\":\""+Esc(id.User==null?"":id.User.Value)+"\",\"is_appcontainer\":"+(app?"true":"false")+",\"appcontainer_sid\":"+(ac==null?"null":"\""+Esc(ac)+"\"")+",\"is_admin\":"+(p.IsInRole(WindowsBuiltInRole.Administrator)?"true":"false")+",\"elevation_type\":"+(et==null?"null":et.ToString())+",\"token_elevation\":"+(el==null?"null":el.ToString())+",\"administrators_group_present\":"+(admins?"true":"false")+"}"); return 0; }
        }
        if(mode=="read" && a.Length>=3) { try { byte[] b=File.ReadAllBytes(a[2]); using(SHA256 h=SHA256.Create()) { string hash=BitConverter.ToString(h.ComputeHash(b)).Replace("-","").ToLowerInvariant(); Write(output,"{\"ok\":true,\"length\":"+b.Length+",\"sha256\":\""+hash+"\"}"); } } catch(Exception e) { Write(output,"{\"ok\":false,"+Error(e)+"}"); } return 0; }
        if(mode=="write" && a.Length>=4) { try { File.WriteAllText(a[2],a[3],new UTF8Encoding(false)); Write(output,"{\"ok\":true,\"error_type\":null,\"win32_error\":null}"); } catch(Exception e) { Write(output,"{\"ok\":false,"+Error(e)+"}"); } return 0; }
        if(mode=="spawn") { try { using(Process p=Process.Start(new ProcessStartInfo("cmd.exe","/c exit 0"){UseShellExecute=false})) { if(p==null) throw new InvalidOperationException("Process.Start returned null"); p.WaitForExit(5000); } Write(output,"{\"ok\":true,\"error_type\":null}"); } catch(Exception e) { Write(output,"{\"ok\":false,\"error_type\":\""+Esc(e.GetType().Name)+"\"}"); } return 0; }
        if(mode=="pipe" && a.Length>=4) { try { byte[] request=Encoding.UTF8.GetBytes(a[3]+"\n"); if(request.Length>65536) throw new InvalidDataException("request too large"); using(NamedPipeClientStream p=new NamedPipeClientStream(".",a[2],PipeDirection.InOut,PipeOptions.None)) { p.Connect(3000); p.ReadMode=PipeTransmissionMode.Byte; p.Write(request,0,request.Length); p.Flush(); using(MemoryStream m=new MemoryStream()) { int c; while((c=p.ReadByte())!=-1) { if(c==10) break; if(m.Length>=65536) throw new InvalidDataException("response too large"); m.WriteByte((byte)c); } if(c==-1) throw new EndOfStreamException(); string resp=Encoding.UTF8.GetString(m.ToArray()); Write(output,"{\"ok\":true,\"response\":"+resp+"}"); } } } catch(Exception e) { Write(output,"{\"ok\":false,"+Error(e)+"}"); } return 0; }
        Write(output,"{\"ok\":false,\"error_type\":\"InvalidArguments\",\"win32_error\":null}"); return 0;
      } catch(Exception e) { try { Write(output,"{\"ok\":false,"+Error(e)+"}"); } catch {} return 4; }
    }
}
