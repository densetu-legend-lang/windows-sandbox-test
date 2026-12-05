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
def probe():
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
    handles=[];job=None;pi=PI();attrs=None;initialized=False;stopped=False
    sa=SA(C.sizeof(SA),None,True)
    def own(h,label):
        need(h not in (None,0,P(-1).value),label)
        handles.append(h);return h
    def drop(h):
        check(close(h),"close");handles.remove(h)
    def accounting():
        a=Accounting();check(query(job,1,C.byref(a),C.sizeof(a),None),"accounting")
        return a.total,a.active
    with tempfile.TemporaryDirectory(prefix="synthetic-job-handles-") as td:
        try:
            job=own(api("CreateJobObjectW",[P,C.c_wchar_p],P)(None,None),"job")
            limits=Extended();limits.basic.flags=0x2000
            check(api("SetInformationJobObject",[P,C.c_int,P,D])(job,9,C.byref(limits),C.sizeof(limits)),"limits")
            seen=Extended();check(query(job,9,C.byref(seen),C.sizeof(seen),None),"readback")
            need(seen.basic.flags==0x2000,"kill_on_close")
            read=P();write=P();check(api("CreatePipe",[C.POINTER(P),C.POINTER(P),C.POINTER(SA),D])(C.byref(read),C.byref(write),C.byref(sa),4096),"pipe")
            own(read.value,"read");own(write.value,"write")
            check(api("SetHandleInformation",[P,D,D])(read,1,0),"read_not_inherited")
            nul=own(api("CreateFileW",[C.c_wchar_p,D,D,P,D,D,P],P)("NUL",0x80000000,3,C.byref(sa),3,0,None),"nul")
            # This independent, harmless event is deliberately excluded from the handle list.
            sentinel=own(api("CreateEventW",[P,B,B,C.c_wchar_p],P)(C.byref(sa),True,False,None),"sentinel")
            size=S();init(None,2,0,C.byref(size));need(0<size.value<65536,"attr_size")
            attrs=C.create_string_buffer(size.value);check(init(attrs,2,0,C.byref(size)),"attr_init");initialized=True
            jobs=(P*1)(job);allowed=(P*2)(nul,write.value)
            check(update(attrs,0,0x0002000d,C.byref(jobs),C.sizeof(jobs),None,None),"job_list")
            check(update(attrs,0,0x00020002,C.byref(allowed),C.sizeof(allowed),None,None),"handle_list")
            si=StartupEx();si.startup.cb=C.sizeof(si);si.startup.flags=0x100
            si.startup.stdin=nul;si.startup.stdout=write.value;si.startup.stderr=write.value;si.attrs=C.cast(attrs,P)
            # Child produces only synthetic text; starts a bounded sleeping descendant.
            child_code=("import ctypes as c,os,subprocess,sys;"
                "k=c.WinDLL('kernel32',use_last_error=True);"
                "k.SetEvent.argtypes=[c.c_void_p];"
                "assert not k.SetEvent(c.c_void_p("+str(sentinel)+"));"
                "assert os.read(0,1)==b'';"
                "os.write(1,b'OUT\\n');os.write(2,b'ERR\\n');"
                "p=subprocess.Popen([sys.executable,'-I','-B','-S','-c','import pathlib,time;pathlib.Path(\\\"grandchild.ready\\\").write_text(\\\"ready\\\");time.sleep(25)'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=open('grandchild.stderr','wb'));"
                "import pathlib,time;"
                "deadline=time.monotonic()+8;"
                "exec('while not pathlib.Path(\\\"grandchild.ready\\\").exists() and p.poll() is None and time.monotonic()<deadline:\\n time.sleep(.03)');"
                "pathlib.Path('grandchild.json').write_text(str(p.pid)+','+str(p.poll()));"
                "assert pathlib.Path('grandchild.ready').exists() and p.poll() is None;")
            cmd=C.create_unicode_buffer(subprocess.list2cmdline([sys.executable,"-I","-B","-S","-c",child_code]))
            system=os.environ["SystemRoot"]
            env=C.create_unicode_buffer("\0".join(k+"="+v for k,v in sorted({"SystemRoot":system,"WINDIR":system,"PATH":system+"\\System32","TEMP":td,"TMP":td}.items(),key=lambda x:x[0].upper()))+"\0\0")
            check(api("CreateProcessW",[C.c_wchar_p,C.c_wchar_p,P,P,B,D,P,C.c_wchar_p,C.POINTER(StartupEx),C.POINTER(PI)])(sys.executable,cmd,None,None,True,0x00080000|0x400|4|0x08000000,env,td,C.byref(si),C.byref(pi)),"create")
            own(pi.process,"process");own(pi.thread,"thread")
            member=B();check(api("IsProcessInJob",[P,P,C.POINTER(B)])(pi.process,job,C.byref(member)),"membership")
            need(member.value and accounting()==(1,1) and wait(pi.process,0)==258,"suspended_job_member")
            drop(write.value);drop(nul)
            need(api("ResumeThread",[P],D)(pi.thread)==1,"resume_once")
            need(wait(pi.process,10000)==0,"child_exit")
            code=D();check(api("GetExitCodeProcess",[P,C.POINTER(D)])(pi.process,C.byref(code)),"exitcode");need(code.value==0,"child_code_"+str(code.value)+":"+str(pathlib.Path(td,"grandchild.json").read_text() if pathlib.Path(td,"grandchild.json").exists() else "no_pid")+":"+str(pathlib.Path(td,"grandchild.stderr").read_bytes()[:100] if pathlib.Path(td,"grandchild.stderr").exists() else "no_stderr"))
            total,active=accounting();need(total==2 and active==1,"descendant_job_accounting_total_"+str(total)+"_active_"+str(active))
            need(wait(sentinel,0)==258,"excluded_event_not_signaled")
            check(terminate(job,1),"stop_job")
            deadline=time.monotonic()+5
            while accounting()[1]:
                need(time.monotonic()<deadline,"job_drain");time.sleep(.02)
            stopped=True
            # Pipe producer is stopped and parent writer is closed: bounded read.
            buf=C.create_string_buffer(64);n=D()
            check(api("ReadFile",[P,P,D,C.POINTER(D),P])(read,buf,len(buf),C.byref(n),None),"pipe_read")
            data=buf.raw[:n.value];need(data==b"OUT\nERR\n","exact_output")
            ok=api("ReadFile",[P,P,D,C.POINTER(D),P])(read,buf,len(buf),C.byref(n),None)
            need((not ok and C.get_last_error()==109) or (ok and n.value==0),"pipe_eof")
            result={"job_member_before_resume":True,"explicit_handle_list":True,"excluded_event_not_signaled":True,"stdin_eof":True,"exact_stdout_stderr":True,"descendant_accounting":True,"total_before_stop":total,"active_before_stop":active,"job_drained":True,"pipe_eof":True,"not_appcontainer":True}
        finally:
            if initialized:delete(attrs)
            if job and not stopped:
                terminate(job,1)
                if pi.process:wait(pi.process,5000)
            for h in reversed(handles):check(close(h),"final_close")
    result["scratch_removed"]=not pathlib.Path(td).exists()
    return result
if __name__=="__main__":
    try:
        need(os.name=="nt","windows_required")
        row={"status":"PASS","detail":probe()}
    except Exception as e:row={"status":"HOLD","error_type":type(e).__name__,"error":str(e)[:200]}
    print("PROBE_RESULT "+json.dumps({"schema":"synthetic.windows.job_handle_list_readiness.v2","scope":"CAPABILITY_ONLY_NOT_ISOLATION","os":platform.version(),"python":platform.python_version(),"sha256":hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),"checks":{"job_and_explicit_handles":row}},sort_keys=True),flush=True)
    sys.exit(0 if row["status"]=="PASS" else 3)
