"""Fixed synthetic exit codes; read-only duplicated child process handles. No policy edits."""
import ctypes as C, subprocess, sys, json, threading, queue
RUN="R03_HOSTED_RETAINED_EXIT_OBSERVATION_20261208_1"
P=C.c_void_p;D=C.c_uint32
k=C.WinDLL("kernel32.dll",use_last_error=True)
def need(x,label):
    if not x:raise RuntimeError(label)
def bind(n,a,r=C.c_int32):
    f=getattr(k,n);f.argtypes=a;f.restype=r;return f
wait=bind("WaitForSingleObject",[P,D],D)
getexit=bind("GetExitCodeProcess",[P,C.POINTER(D)])
pidof=bind("GetProcessId",[P],D)
dup=bind("DuplicateHandle",[P,P,P,C.POINTER(P),D,C.c_int32,D])
current=bind("GetCurrentProcess",[],P)
close=bind("CloseHandle",[P])
def observe(h):
    state=wait(h,0)
    if state==258:return {"wait":state,"exit_code":None}
    need(state==0,"WAIT_UNEXPECTED")
    code=D();need(getexit(h,C.byref(code)),"EXIT_QUERY")
    return {"wait":state,"exit_code":code.value}
WORKER=r'''
import subprocess,sys,json,ctypes as C
code=int(sys.argv[1]);assert code in (259,1010013,1210013)
p=subprocess.Popen([sys.executable,"-I","-B","-S","-c","import sys,os; assert sys.stdin.readline().strip()=='GO'; os._exit(int(sys.argv[1]))",str(code)],stdin=subprocess.PIPE,text=True)
try:
    print(json.dumps({"pid":p.pid,"handle":int(p._handle)}),flush=True)
    assert sys.stdin.readline().strip()=="GO"
    p.stdin.write("GO\n");p.stdin.flush()
    assert p.wait(timeout=5)==code
    k=C.WinDLL("kernel32.dll")
    wait=k.WaitForSingleObject;wait.argtypes=[C.c_void_p,C.c_uint32];wait.restype=C.c_uint32
    get=k.GetExitCodeProcess;get.argtypes=[C.c_void_p,C.POINTER(C.c_uint32)];get.restype=C.c_int32
    h=C.c_void_p(int(p._handle));v=C.c_uint32()
    assert wait(h,0)==0 and get(h,C.byref(v)) and v.value==code
    print(json.dumps({"wait":0,"exit_code":v.value}),flush=True)
finally:
    if p.poll() is None:p.kill();p.wait(timeout=5)
    p.stdin.close()
'''
def trial(code):
    p=subprocess.Popen([sys.executable,"-I","-B","-S","-c",WORKER,str(code)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
    q=queue.Queue(maxsize=3)
    def reader():
        try:
            for _ in range(3):
                line=p.stdout.readline(1024);q.put(line,timeout=2)
                if not line:break
        except Exception:pass
    t=threading.Thread(target=reader,daemon=True);t.start()
    h=P()
    try:
        row=json.loads(q.get(timeout=8))
        need(set(row)=={"pid","handle"} and type(row["pid"]) is int and row["pid"]>0 and type(row["handle"]) is int and row["handle"]>0,"OFFER")
        need(p.poll() is None,"WORKER_NOT_LIVE")
        need(dup(P(int(p._handle)),P(row["handle"]),current(),C.byref(h),0x101000,False,0),"DUP_QUERY_SYNC")
        need(pidof(h)==row["pid"],"CHILD_ID")
        before=observe(h);need(before=={"wait":258,"exit_code":None},"LIVE_FALSE_EXIT")
        p.stdin.write("GO\n");p.stdin.flush()
        worker=json.loads(q.get(timeout=8))
        need(p.wait(timeout=8)==0,"WORKER_EXIT")
        after=observe(h);need(after==worker=={"wait":0,"exit_code":code},"EXIT_MISMATCH")
        return {"expected":code,"before":before,"worker":worker,"after_worker_exit":after,"identity_matched":True}
    finally:
        if p.poll() is None:
            p.stdin.close()
            try:p.wait(timeout=8)
            except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
        if h.value:need(close(h),"CLOSE")
        if not p.stdin.closed:p.stdin.close()
        p.stdout.close();t.join(timeout=2);need(not t.is_alive(),"READER_STOP")
out={"run":RUN,"classification":"HOSTED_RETAINED_EXIT_QUERY_NOT_ISOLATION","core_changed":False,"policy_changed":False,"appcontainer_started":False,"network_isolation_proven":False,"candidate_executed":False}
try:
    out["cases"]=[trial(code) for code in (259,1010013,1210013)]
    out["status"]="PASS"
except Exception as e:out.update(status="HOLD",error_type=type(e).__name__,error=str(e)[:160])
print("PROBE_RESULT "+json.dumps(out,sort_keys=True),flush=True)
sys.exit(0 if out["status"]=="PASS" else 3)
