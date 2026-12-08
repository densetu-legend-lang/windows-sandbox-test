"""Read-only ownership proof for four fresh synthetic loopback endpoints. No policy edits."""
import ctypes as C, socket, json, subprocess, sys, queue, threading
RUN="R03_HOSTED_INBOUND_ENDPOINT_OWNERSHIP_20261208_REPAIR1"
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
CHILD=r'''
import socket,sys,json
sockets=[]
try:
    ports=[]
    for family in (4,6):
        for kind in ("tcp","udp"):
            af=socket.AF_INET if family==4 else socket.AF_INET6
            ip="127.0.0.1" if family==4 else "::1"
            s=socket.socket(af,socket.SOCK_STREAM if kind=="tcp" else socket.SOCK_DGRAM);sockets.append(s)
            if family==6:s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
            s.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
            s.bind((ip,0));s.settimeout(5)
            if kind=="tcp":s.listen(1)
            ports.append([family,kind,s.getsockname()[1]])
    print(json.dumps(ports),flush=True)
    assert sys.stdin.readline().strip()=="GO"
    for s,(_,kind,_) in zip(sockets,ports):
        if kind=="tcp":
            peer,_=s.accept()
            with peer:
                peer.settimeout(3);assert peer.recv(2)==b"R"
        else:
            data,_=s.recvfrom(2);assert data==b"R"
    print("RECEIVED_FOUR",flush=True)
finally:
    for s in sockets:s.close()
'''
def trial():
    p=subprocess.Popen([sys.executable,"-I","-B","-S","-c",CHILD],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,encoding="utf-8",close_fds=True,creationflags=0x08000000)
    q=queue.Queue(maxsize=3)
    def drain():
        try:
            for _ in range(3):
                line=p.stdout.readline(2048);q.put(line,timeout=2)
                if not line:break
        except Exception:pass
    t=threading.Thread(target=drain,daemon=True);t.start()
    def line():
        s=q.get(timeout=10);need(0<len(s)<2048 and s.endswith("\n"),"child_protocol");return s
    try:
        ports=json.loads(line())
        need(type(ports) is list and len(ports)==4 and [(a,b) for a,b,_ in ports]==[(4,"tcp"),(4,"udp"),(6,"tcp"),(6,"udp")],"endpoint_set")
        need(p.poll() is None,"child_not_live")
        for family,kind,port in ports:
            need(owned_count(family,kind,p.pid,port)==1,"endpoint_not_exact")
            wrong=port+1 if port<65535 else port-1
            # Different address/port/PID cannot substitute for this fixture's endpoint.
            need(owned_count(family,kind,p.pid,wrong)==0,"wrong_port")
            need(owned_count(family,kind,0xffffffff,port)==0,"wrong_pid")
        p.stdin.write("GO\n");p.stdin.flush()
        for family,kind,port in ports:
            af=socket.AF_INET if family==4 else socket.AF_INET6
            ip="127.0.0.1" if family==4 else "::1"
            with socket.socket(af,socket.SOCK_STREAM if kind=="tcp" else socket.SOCK_DGRAM) as c:
                c.settimeout(3)
                if family==6:c.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
                if kind=="tcp":c.connect((ip,port));c.sendall(b"R")
                else:need(c.sendto(b"R",(ip,port))==1,"send")
        need(line().strip()=="RECEIVED_FOUR","receive_control")
        need(p.wait(timeout=10)==0,"child_exit")
        for family,kind,port in ports:need(owned_count(family,kind,p.pid,port)==0,"endpoint_remains")
        return {"exact_owned_endpoints":4,"wrong_pid_port_rejected":8,"positive_receives":4,"owned_endpoints_absent_after_exit":4,"child_exit":0}
    finally:
        if p.poll() is None:p.kill();p.wait(timeout=5)
        p.stdin.close();p.stdout.close();t.join(timeout=2);need(not t.is_alive(),"reader_stop")
out={"run":RUN,"classification":"HOSTED_OWNED_ENDPOINT_READINESS_NOT_ISOLATION","policy_changed":False,"appcontainer_started":False,"network_isolation_proven":False,"core_changed":False,"candidate_executed":False}
try:out.update(trial());out["status"]="PASS"
except Exception as e:out.update(status="HOLD",error_type=type(e).__name__,error=str(e)[:160])
print("PROBE_RESULT "+json.dumps(out,sort_keys=True),flush=True)
sys.exit(0 if out["status"]=="PASS" else 3)
