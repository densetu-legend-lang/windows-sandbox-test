"""Read-only ownership proof for four fresh synthetic loopback endpoints. No policy edits."""
import ctypes as C, socket, json, subprocess, sys, queue, threading
RUN="R03_HOSTED_FIXED_INBOUND_HELPER_BOUNDARY_20261208_REPAIR1"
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
def scenario(exe,mode,family,kind,scenario):
    af=socket.AF_INET if family==4 else socket.AF_INET6
    ip="127.0.0.1" if family==4 else "::1"
    sk=socket.SOCK_STREAM if kind=="tcp" else socket.SOCK_DGRAM
    with fresh(af,sk,ip) as reserve,fresh(af,sk,ip) as source:
        port=reserve.getsockname()[1];src=source.getsockname()[1]
        args=[str(exe),str(mode),str(port),str(src)]
        if scenario=="collision":
            p=subprocess.run(args,timeout=4,capture_output=True)
            need(p.returncode in (1010048,1010013),"collision_"+str(p.returncode))
            return p.returncode
        reserve.close()
        p=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=0x08000000)
        try:
            deadline=time.monotonic()+3
            while True:
                need(p.poll() is None,"early_exit_"+str(p.returncode))
                count=owned_count(family,kind,p.pid,port)
                need(count<=1,"endpoint_ambiguous")
                if count==1:break
                need(time.monotonic()<deadline,"readiness_timeout");time.sleep(.025)
            need(owned_count(family,kind,0xffffffff,port)==0,"wrong_pid")
            if scenario=="positive":
                if kind=="tcp":source.connect((ip,port))
                else:need(source.sendto(b"R",(ip,port))==1,"send")
            elif scenario=="wrong_source":
                with fresh(af,sk,ip) as wrong:
                    if kind=="tcp":wrong.connect((ip,port))
                    else:need(wrong.sendto(b"R",(ip,port))==1,"wrong_send")
            else:need(scenario=="timeout","scenario")
            code=p.wait(timeout=12)
            need(code=={"positive":91,"wrong_source":92,"timeout":90}[scenario],"outcome_"+scenario+"_"+str(code))
            need(owned_count(family,kind,p.pid,port)==0,"endpoint_remains")
            return code
        finally:
            if p.poll() is None:p.kill();p.wait(timeout=5)
def one(exe,mode,family,kind):
    return {"family":family,"protocol":kind,**{s:scenario(exe,mode,family,kind,s) for s in ("collision","positive","wrong_source","timeout")}}
out={"run":RUN,"classification":"HOSTED_FIXED_INBOUND_HELPER_NOT_ISOLATION","appcontainer_started":False,"network_isolation_proven":False,"actual_drop_observed":False,"policy_changed":False,"core_changed":False,"candidate_executed":False}
try:
    need(len(RAW)==4096 and hashlib.sha256(RAW).hexdigest()==SHA,"binary_identity")
    with tempfile.TemporaryDirectory(prefix="synthetic-recv-") as td:
        exe=pathlib.Path(td)/"fixed.exe";exe.write_bytes(RAW)
        for args in ([],["5","1","2"],["1","0","2"],["1","2","2"],["1","2","3","4"],["1","::1","2"]):
            need(subprocess.run([str(exe),*args],timeout=3).returncode==79,"bad_arg")
        # Independent mode tests, no shared endpoints; serial to avoid timing interference.
        out["results"]=[one(exe,mode,fam,kind) for mode,fam,kind in ((1,4,"tcp"),(2,6,"tcp"),(3,4,"udp"),(4,6,"udp"))]
        need(hashlib.sha256(exe.read_bytes()).hexdigest()==SHA,"binary_changed")
    need(not pathlib.Path(td).exists(),"scratch_remains")
    out.update(status="PASS",helper_sha256=SHA,invalid_args_rejected=6,scratch_removed=True)
except Exception as e:out.update(status="HOLD",error_type=type(e).__name__,error=str(e)[:180])
print("PROBE_RESULT "+json.dumps(out,sort_keys=True),flush=True)
sys.exit(0 if out["status"]=="PASS" else 3)
