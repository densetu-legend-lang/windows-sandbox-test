"""Independent synthetic Windows Job and explicit standard-handle inheritance test.
No project files, network, policy edits, or additional privileges."""
import ctypes as C
import ctypes.wintypes as W
import hashlib,json,os,pathlib,platform,subprocess,sys,tempfile,time
P=C.c_void_p
D=C.c_uint32
S=C.c_size_t
B=W.BOOL
Q=C.c_int64

class SA(C.Structure):
    _fields_=[("length",D),("descriptor",P),("inherit",B)]
class Basic(C.Structure):
    _fields_=[("per_process",Q),("per_job",Q),("flags",D),("minws",S),("maxws",S),("active",D),("affinity",S),("priority",D),("scheduling",D)]
class Extended(C.Structure):
    _fields_=[("basic",Basic),("io",C.c_uint64*6),("memory",S*4)]
class Accounting(C.Structure):
    _fields_=[("times",Q*4),("faults",D),("total",D),("active",D),("terminated",D)]
class Startup(C.Structure):
    _fields_=[("cb",D),("reserved",P),("desktop",P),("title",P),("x",D),("y",D),("xs",D),("ys",D),("xc",D),("yc",D),("fill",D),("flags",D),("show",C.c_uint16),("reserved2len",C.c_uint16),("reserved2",P),("stdin",P),("stdout",P),("stderr",P)]
class StartupEx(C.Structure):
    _fields_=[("startup",Startup),("attrs",P)]
class PI(C.Structure):
    _fields_=[("process",P),("thread",P),("pid",D),("tid",D)]

def need(ok,label):
    if not ok:raise RuntimeError(label)
def probe(flag):
    need(C.sizeof(P)==8 and [C.sizeof(t) for t in (SA,Basic,Extended,Accounting,Startup,StartupEx,PI)]==[24,64,144,48,104,112,24],"ABI")
    k=C.WinDLL("kernel32",use_last_error=True)
    def api(n,args,ret=B):
        f=getattr(k,n);f.argtypes=args;f.restype=ret;return f
    def check(ok,n):
        if not ok:raise RuntimeError(n+"_WIN32_"+str(C.get_last_error()))
        return ok
    close=api("CloseHandle",[P]);wait=api("WaitForSingleObject",[P,D],D)
    query=api("QueryInformationJobObject",[P,C.c_int,P,D,P])
    terminate=api("TerminateJobObject",[P,D])
    init=api("InitializeProcThreadAttributeList",[P,D,D,C.POINTER(S)])
    update=api("UpdateProcThreadAttribute",[P,D,S,P,S,P,P])
    delete=api("DeleteProcThreadAttributeList",[P],None)
    openproc=api("OpenProcess",[D,B,D],P)
    member=api("IsProcessInJob",[P,P,C.POINTER(B)])
    image=api("QueryFullProcessImageNameW",[P,D,C.c_wchar_p,C.POINTER(D)])
    class Pids(C.Structure):
        _fields_=[("assigned",D),("count",D),("pid",S*16)]
    handles=[];job=None;pi=PI();initialized=False;stopped=False
    sa=SA(C.sizeof(SA),None,True)
    def own(h,label):
        need(h not in (None,0,P(-1).value),label);handles.append(h);return h
    def drop(h):
        check(close(h),"close");handles.remove(h)
    def accounting():
        a=Accounting();check(query(job,1,C.byref(a),C.sizeof(a),None),"accounting")
        return {"total":a.total,"active":a.active}
    def identities():
        buf=Pids()
        check(query(job,3,C.byref(buf),C.sizeof(buf),None),"job_pid_list")
        need(buf.count<=16 and buf.assigned==buf.count,"pid_list_incomplete")
        rows=[]
        for pid in buf.pid[:buf.count]:
            h=openproc(0x101000,False,pid)
            if not h:
                rows.append({"direct":pid==pi.pid,"observed":False,"error":C.get_last_error()});continue
            try:
                m=B();n=D(32768);p=C.create_unicode_buffer(n.value)
                check(member(h,job,C.byref(m)),"member")
                if not m.value or not image(h,0,p,C.byref(n)):
                    rows.append({"direct":pid==pi.pid,"observed":False});continue
                path=pathlib.Path(p.value)
                rows.append({"direct":pid==pi.pid,"observed":True,"image":path.name.lower(),"system32":str(path.parent).casefold()==(os.environ["SystemRoot"]+"\\System32").casefold()})
            finally:check(close(h),"observer_close")
        return rows
    with tempfile.TemporaryDirectory(prefix="synthetic-console-job-") as td:
        try:
            job=own(api("CreateJobObjectW",[P,C.c_wchar_p],P)(None,None),"job")
            lim=Extended();lim.basic.flags=0x2000
            check(api("SetInformationJobObject",[P,C.c_int,P,D])(job,9,C.byref(lim),C.sizeof(lim)),"limits")
            seen=Extended();check(query(job,9,C.byref(seen),C.sizeof(seen),None),"limit_readback")
            need(seen.basic.flags==0x2000,"limit_flags")
            read=P();write=P();check(api("CreatePipe",[C.POINTER(P),C.POINTER(P),C.POINTER(SA),D])(C.byref(read),C.byref(write),C.byref(sa),4096),"pipe")
            own(read.value,"read");own(write.value,"write")
            check(api("SetHandleInformation",[P,D,D])(read,1,0),"reader_private")
            nul=own(api("CreateFileW",[C.c_wchar_p,D,D,P,D,D,P],P)("NUL",0x80000000,3,C.byref(sa),3,0,None),"nul")
            size=S();init(None,2,0,C.byref(size));need(0<size.value<65536,"attr_size")
            attrs=C.create_string_buffer(size.value);check(init(attrs,2,0,C.byref(size)),"attr_init");initialized=True
            jobs=(P*1)(job);allowed=(P*2)(nul,write.value)
            check(update(attrs,0,0x0002000d,C.byref(jobs),C.sizeof(jobs),None,None),"job_list")
            check(update(attrs,0,0x00020002,C.byref(allowed),C.sizeof(allowed),None,None),"handle_list")
            si=StartupEx();si.startup.cb=C.sizeof(si);si.startup.flags=0x100
            si.startup.stdin=nul;si.startup.stdout=write.value;si.startup.stderr=write.value;si.attrs=C.cast(attrs,P)
            code="import os,time;assert os.read(0,1)==b'';os.write(1,b'OUT\\n');os.write(2,b'ERR\\n');time.sleep(3)"
            cmd=C.create_unicode_buffer(subprocess.list2cmdline([sys.executable,"-I","-B","-S","-c",code]))
            system=os.environ["SystemRoot"]
            env=C.create_unicode_buffer("\0".join(a+"="+b for a,b in sorted({"SystemRoot":system,"WINDIR":system,"PATH":system+"\\System32","TEMP":td,"TMP":td}.items(),key=lambda x:x[0].upper()))+"\0\0")
            check(api("CreateProcessW",[C.c_wchar_p,C.c_wchar_p,P,P,B,D,P,C.c_wchar_p,C.POINTER(StartupEx),C.POINTER(PI)])(sys.executable,cmd,None,None,True,0x80000|0x400|4|flag,env,td,C.byref(si),C.byref(pi)),"create")
            own(pi.process,"process");own(pi.thread,"thread")
            m=B();check(member(pi.process,job,C.byref(m)),"direct_member")
            need(m.value and wait(pi.process,0)==258,"direct_suspended")
            before=accounting();before_ids=identities()
            drop(write.value);drop(nul)
            need(api("ResumeThread",[P],D)(pi.thread)==1,"resume_once")
            time.sleep(.8)
            running=accounting();running_ids=identities()
            need(wait(pi.process,10000)==0,"direct_exit")
            exitcode=D();check(api("GetExitCodeProcess",[P,C.POINTER(D)])(pi.process,C.byref(exitcode)),"exitcode")
            need(exitcode.value==0,"exit_nonzero")
            after=accounting()
            check(terminate(job,1),"stop")
            deadline=time.monotonic()+5
            while accounting()["active"]:
                need(time.monotonic()<deadline,"drain");time.sleep(.02)
            stopped=True
            buf=C.create_string_buffer(64);n=D()
            readfile=api("ReadFile",[P,P,D,C.POINTER(D),P])
            data=b""
            while len(data)<64:
                ok=readfile(read,buf,64-len(data),C.byref(n),None)
                if not ok:
                    need(C.get_last_error()==109,"pipe_read_error");break
                if not n.value:break
                data+=buf.raw[:n.value]
            need(data==b"OUT\nERR\n","exact_output")
            result={"before":before,"before_ids":before_ids,"running":running,"running_ids":running_ids,"after":after,"drained":accounting(),"exact_output":True,"not_appcontainer":True}
        finally:
            if initialized:delete(attrs)
            if job and not stopped:
                terminate(job,1)
                if pi.process:wait(pi.process,5000)
            for h in reversed(handles):check(close(h),"final_close")
    result["scratch_removed"]=not pathlib.Path(td).exists()
    return result
if __name__=="__main__":
    need(os.name=="nt","windows_required")
    rows={}
    for name,flag in (("no_window",0x08000000),("detached",0x00000008)):
        try:rows[name]={"status":"OBSERVED","detail":probe(flag)}
        except Exception as exc:rows[name]={"status":"HOLD","error":str(exc)[:180]}
    print("PROBE_RESULT "+json.dumps({"schema":"synthetic.windows.console_job_identity.v1","scope":"CAPABILITY_ONLY_NOT_ISOLATION","os":platform.version(),"python":platform.python_version(),"sha256":hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),"checks":rows},sort_keys=True),flush=True)
    sys.exit(0 if all(r["status"]=="OBSERVED" for r in rows.values()) else 3)
