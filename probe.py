"""Read-only ownership proof for four fresh synthetic loopback endpoints. No policy edits."""
import ctypes as C, socket, json, subprocess, sys, queue, threading
RUN="R03_HOSTED_DETACHED_FIXED_RECEIVER_JOB_20261208_1"
U=C.c_uint32
P=C.c_void_p
A=C.c_ubyte*16
def need(ok,label):
    if not ok:raise RuntimeError(label)
class Tcp4(C.Structure):
    _fields_=[("state",U),("local",U),("port",U),("remote",U),("rport",U),("pid",U)]
class Tcp6(C.Structure):
    _fields_=[("local",A),("scope",U),("port",U),("remote",A),("rscope",U),("rport",U),("state",U),("pid",U)]
class Udp4(C.Structure):
    _fields_=[("local",U),("port",U),("pid",U)]
class Udp6(C.Structure):
    _fields_=[("local",A),("scope",U),("port",U),("pid",U)]
SHAPES={(4,"tcp"):(Tcp4,24),(6,"tcp"):(Tcp6,56),(4,"udp"):(Udp4,12),(6,"udp"):(Udp6,28)}
def owned_count(family,kind,pid,port):
    need(type(pid) is int and 0<pid<=0xffffffff and type(port) is int and 0<port<=65535,"query_identity")
    t,size=SHAPES[family,kind];need(C.sizeof(t)==size,"row_abi")
    dll=C.WinDLL("iphlpapi.dll",winmode=0x800)
    fn=getattr(dll,"GetExtendedTcpTable" if kind=="tcp" else "GetExtendedUdpTable")
    fn.argtypes=[P,C.POINTER(U),C.c_int32,U,C.c_int32,U];fn.restype=U
    af=2 if family==4 else 23
    tableclass=3 if kind=="tcp" else 1
    n=U();rc=fn(None,C.byref(n),0,af,tableclass,0)
    need(rc==122 and 4<=n.value<=16*1024*1024,"size_query_"+str(rc))
    capacity=n.value;buf=C.create_string_buffer(capacity)
    rc=fn(buf,C.byref(n),0,af,tableclass,0)
    need(rc==0 and 4<=n.value<=capacity,"read_table_"+str(rc))
    count=U.from_buffer_copy(buf.raw[:4]).value
    need(count<=(n.value-4)//size,"table_bounds")
    ip=socket.inet_pton(socket.AF_INET if family==4 else socket.AF_INET6,"127.0.0.1" if family==4 else "::1")
    matches=0
    for i in range(count):
        row=t.from_buffer_copy(buf,4+i*size)
        if row.pid!=pid or socket.ntohs(row.port&0xffff)!=port:continue
        addr=int(row.local).to_bytes(4,"little") if family==4 else bytes(row.local)
        if addr!=ip or (family==6 and row.scope!=0) or (kind=="tcp" and row.state!=2):continue
        matches+=1
    return matches

import base64,zlib,hashlib,tempfile,pathlib,time,concurrent.futures
SHA="374b38749e6880ac6658699a639d3f1ce08f40bcbcfd83351876adb29d198e56"
RAW=zlib.decompress(base64.b64decode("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",validate=True))
# Independently rebuilt C source differs at exactly one byte (SO_EXCLUSIVEADDRUSE).
need(hashlib.sha256(RAW).hexdigest()=="d03c297a16d089cd9838dd6c2c905c9d76c7ea9f76062c79901a8dbb5ae56aba" and RAW[1478]==0xfc,"predecessor_binary")
RAW=RAW[:1478]+bytes([0xfb])+RAW[1479:]
need(hashlib.sha256(RAW).hexdigest()==SHA,"recompiled_binary_identity")
def fresh(af,kind,ip):
    s=socket.socket(af,kind)
    if af==socket.AF_INET6:s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
    s.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
    s.bind((ip,0));s.settimeout(3);return s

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

def trial(exe):
    k=C.WinDLL("kernel32",use_last_error=True)
    def api(n,args,ret=B):
        f=getattr(k,n);f.argtypes=args;f.restype=ret;return f
    def check(ok,n):
        if not ok:raise RuntimeError(n+"_WIN32_"+str(C.get_last_error()))
    close=api("CloseHandle",[P]);wait=api("WaitForSingleObject",[P,D],D)
    query=api("QueryInformationJobObject",[P,C.c_int,P,D,P])
    terminate=api("TerminateJobObject",[P,D])
    init=api("InitializeProcThreadAttributeList",[P,D,D,C.POINTER(S)])
    update=api("UpdateProcThreadAttribute",[P,D,S,P,S,P,P])
    delete=api("DeleteProcThreadAttributeList",[P],None)
    member=api("IsProcessInJob",[P,P,C.POINTER(B)])
    j=api("CreateJobObjectW",[P,C.c_wchar_p],P)(None,None)
    need(j,"job")
    initialized=False;pi=PI();stopped=False
    def acct():
        a=Accounting();check(query(j,1,C.byref(a),C.sizeof(a),None),"accounting")
        return [a.total,a.active]
    try:
        need(C.sizeof(P)==8 and C.sizeof(Extended)==144 and C.sizeof(StartupEx)==112,"ABI")
        lim=Extended();lim.basic.flags=0x2000
        check(api("SetInformationJobObject",[P,C.c_int,P,D])(j,9,C.byref(lim),C.sizeof(lim)),"limits")
        seen=Extended();check(query(j,9,C.byref(seen),C.sizeof(seen),None),"readback")
        need(seen.basic.flags==0x2000,"flags")
        size=S();init(None,1,0,C.byref(size));need(0<size.value<65536,"attr_size")
        attrs=C.create_string_buffer(size.value);check(init(attrs,1,0,C.byref(size)),"init");initialized=True
        jobs=(P*1)(j);check(update(attrs,0,0x2000d,C.byref(jobs),C.sizeof(jobs),None,None),"job_list")
        si=StartupEx();si.startup.cb=C.sizeof(si);si.attrs=C.cast(attrs,P)
        with fresh(socket.AF_INET,socket.SOCK_STREAM,"127.0.0.1") as reserve,fresh(socket.AF_INET,socket.SOCK_STREAM,"127.0.0.1") as sender:
            port=reserve.getsockname()[1];src=sender.getsockname()[1]
            cmd=C.create_unicode_buffer(subprocess.list2cmdline([str(exe),"1",str(port),str(src)]))
            system=os.environ["SystemRoot"];td=str(exe.parent)
            env=C.create_unicode_buffer("\0".join(a+"="+b for a,b in sorted({"SystemRoot":system,"WINDIR":system,"PATH":system+"\\System32","TEMP":td,"TMP":td}.items(),key=lambda x:x[0].upper()))+"\0\0")
            flags=0x80000|0x400|4|8
            check(api("CreateProcessW",[C.c_wchar_p,C.c_wchar_p,P,P,B,D,P,C.c_wchar_p,C.POINTER(StartupEx),C.POINTER(PI)])(str(exe),cmd,None,None,False,flags,env,td,C.byref(si),C.byref(pi)),"create")
            m=B();check(member(pi.process,j,C.byref(m)),"member");need(m.value and wait(pi.process,0)==258,"suspended")
            before=acct();need(before==[1,1],"before_count")
            reserve.close();need(api("ResumeThread",[P],D)(pi.thread)==1,"resume")
            deadline=time.monotonic()+3
            while True:
                need(wait(pi.process,0)==258 and acct()==[1,1],"live_exact")
                n=owned_count(4,"tcp",pi.pid,port);need(n<=1,"ambiguous")
                if n==1:break
                need(time.monotonic()<deadline,"ready_timeout");time.sleep(.02)
            running=acct();need(running==[1,1],"running_count")
            sender.connect(("127.0.0.1",port))
            need(wait(pi.process,10000)==0,"child_exit")
            v=D();check(api("GetExitCodeProcess",[P,C.POINTER(D)])(pi.process,C.byref(v)),"exitcode");need(v.value==91,"positive_receive")
            after=acct();need(after==[1,0],"after_count")
            need(owned_count(4,"tcp",pi.pid,port)==0,"endpoint_remains")
            check(terminate(j,1),"stop");need(acct()==[1,0],"drain");stopped=True
        return {"before":before,"running":running,"after":after,"endpoint_ready":True,"endpoint_absent":True,"child_exit":v.value,"flags":flags}
    finally:
        if initialized:delete(attrs)
        if not stopped:
            terminate(j,1)
            if pi.process:wait(pi.process,5000)
        for handle in (pi.thread,pi.process,j):
            if handle:check(close(handle),"close")
out={"run":RUN,"classification":"HOSTED_DETACHED_FIXED_RECEIVER_JOB_NOT_ISOLATION","core_changed":False,"policy_changed":False,"appcontainer_started":False,"network_isolation_proven":False,"candidate_executed":False}
try:
    need(len(RAW)==4096 and hashlib.sha256(RAW).hexdigest()==SHA,"helper_hash")
    with tempfile.TemporaryDirectory(prefix="synthetic-detached-recv-") as td:
        exe=pathlib.Path(td)/"fixed.exe";exe.write_bytes(RAW)
        out["trial"]=trial(exe)
        need(hashlib.sha256(exe.read_bytes()).hexdigest()==SHA,"helper_changed")
    need(not pathlib.Path(td).exists(),"scratch_remains")
    out.update(status="PASS",helper_sha256=SHA,scratch_removed=True)
except Exception as e:out.update(status="HOLD",error_type=type(e).__name__,error=str(e)[:160])
print("PROBE_RESULT "+json.dumps(out,sort_keys=True),flush=True)
sys.exit(0 if out["status"]=="PASS" else 3)
