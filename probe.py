"""Synthetic hosted Windows independent parent observation of an owned child; no AIKA, provider, policy or network operations."""
import ctypes as C
from ctypes import wintypes as W
import hashlib, json, os, pathlib, sys, subprocess, threading, queue

RUN="R03_HOSTED_SUPERVISED_MODULE_CHECKPOINTS_20261208_1"
def need(ok,label):
    if not ok: raise RuntimeError(label)
def norm(p):
    return os.path.normcase(os.path.realpath(p))
def observe(child,extension):
    need(os.name=="nt","windows_required")
    k=C.WinDLL("kernel32.dll",use_last_error=True,winmode=0x800)
    class Entry(C.Structure):
        _fields_=[("dwSize",W.DWORD),("th32ModuleID",W.DWORD),("th32ProcessID",W.DWORD),
                  ("GlblcntUsage",W.DWORD),("ProccntUsage",W.DWORD),("modBaseAddr",C.POINTER(C.c_ubyte)),
                  ("modBaseSize",W.DWORD),("hModule",W.HMODULE),("szModule",W.WCHAR*256),("szExePath",W.WCHAR*260)]
    def bind(name,args,result):
        f=getattr(k,name);f.argtypes=args;f.restype=result;return f
    open_process=bind("OpenProcess",[W.DWORD,W.BOOL,W.DWORD],W.HANDLE)
    get_pid=bind("GetProcessId",[W.HANDLE],W.DWORD)
    enum=bind("K32EnumProcessModulesEx",[W.HANDLE,C.POINTER(W.HMODULE),W.DWORD,C.POINTER(W.DWORD),W.DWORD],W.BOOL)
    filename=bind("K32GetModuleFileNameExW",[W.HANDLE,W.HMODULE,W.LPWSTR,W.DWORD],W.DWORD)
    snap=bind("CreateToolhelp32Snapshot",[W.DWORD,W.DWORD],W.HANDLE)
    first=bind("Module32FirstW",[W.HANDLE,C.POINTER(Entry)],W.BOOL)
    next_=bind("Module32NextW",[W.HANDLE,C.POINTER(Entry)],W.BOOL)
    close=bind("CloseHandle",[W.HANDLE],W.BOOL)
    def psapi(proc):
        a=(W.HMODULE*1024)();n=W.DWORD()
        need(enum(proc,a,C.sizeof(a),C.byref(n),3),"psapi")
        need(0<n.value<=C.sizeof(a) and n.value%C.sizeof(W.HMODULE)==0,"psapi_bound")
        out={}
        for h in a[:n.value//C.sizeof(W.HMODULE)]:
            b=C.create_unicode_buffer(32768);v=filename(proc,h,b,len(b))
            need(0<v<len(b)-1,"path_bound")
            need(h not in out,"duplicate_handle")
            out[h]=norm(b.value)
        return out
    def toolhelp():
        h=snap(0x18,child.pid);need(h not in (None,C.c_void_p(-1).value),"snapshot")
        out={}
        try:
            e=Entry();e.dwSize=C.sizeof(e)
            need(first(h,C.byref(e)),"first")
            while True:
                need(len(out)<1024 and e.th32ProcessID==child.pid,"snapshot_bound")
                need(e.hModule not in out and len(e.szExePath)<259,"snapshot_entry")
                out[e.hModule]=norm(e.szExePath)
                e.dwSize=C.sizeof(e)
                C.set_last_error(0)
                if not next_(h,C.byref(e)):
                    need(C.get_last_error()==18,"snapshot_end")
                    break
        finally:
            need(close(h),"snapshot_close")
        return out
    def checkpoint(proc):
        need(child.poll() is None and get_pid(proc)==child.pid,'child_identity')
        a=psapi(proc);b=toolhelp()
        need(a==b,"independent_views_disagree")
        return a
    proc=open_process(0x410,False,child.pid)
    need(bool(proc),"owned_child_read_handle")
    try:
        before=checkpoint(proc)
        path=extension()
        after=checkpoint(proc)
    finally:
        need(close(proc),"observation_handle_close")
    added=set(after.values())-set(before.values())
    need(norm(path) in added,"dynamic_extension_not_observed")
    need(set(before.values())<=set(after.values()),"baseline_disappeared")
    need(0<len(added)<=32,"delta_bound")
    rows=[]
    root=norm(sys.base_prefix)
    for p in sorted(added):
        q=pathlib.Path(p)
        need(os.path.commonpath([root,p])==root,"unexpected_dynamic_path")
        a=q.stat();need(q.is_file() and 0<a.st_size<=64*1024*1024,"file_bound")
        h=hashlib.sha256()
        with q.open("rb") as f:
            for block in iter(lambda:f.read(65536),b""):h.update(block)
        b=q.stat()
        need((a.st_size,a.st_mtime_ns,a.st_ino)==(b.st_size,b.st_mtime_ns,b.st_ino),"file_changed")
        rows.append({"relative":os.path.relpath(p,root),"bytes":b.st_size,"sha256":h.hexdigest()})
    return {"before_modules":len(before),"after_modules":len(after),"dynamic_files":rows,
            "dual_view_agrees_at_both_checkpoints":True,"dynamic_extension_observed":True,
            "mapped_bytes_verified":False,"transient_loads_covered":False,"independent_parent_observer":True,"read_handle_only":True}
def supervised():
    fixture=("import sys\n"
             "assert '_sqlite3' not in sys.modules\n"
             "print('READY',flush=True)\n"
             "assert sys.stdin.readline().strip()=='LOAD'\n"
             "import _sqlite3\n"
             "print(_sqlite3.__file__,flush=True)\n"
             "assert sys.stdin.readline().strip()=='STOP'\n")
    child=subprocess.Popen([sys.executable,"-I","-B","-S","-X","utf8","-c",fixture],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
        text=True,encoding="utf-8",errors="strict",close_fds=True,creationflags=0x08000000)
    q=queue.Queue(maxsize=3)
    def drain():
        try:
            for _ in range(3):
                row=child.stdout.readline(4096)
                q.put(row,timeout=2)
                if not row:break
        except BaseException:
            try:q.put("",timeout=1)
            except queue.Full:pass
    t=threading.Thread(target=drain,daemon=True);t.start()
    def line():
        s=q.get(timeout=10)
        need(0<len(s)<4096 and s.endswith("\n"),"child_protocol")
        return s.strip()
    def extension():
        child.stdin.write("LOAD\n");child.stdin.flush()
        return line()
    try:
        need(line()=="READY","child_ready")
        result=observe(child,extension)
        child.stdin.write("STOP\n");child.stdin.flush()
        need(child.wait(timeout=10)==0,"child_exit")
        result["child_exit_zero"]=True
        return result
    finally:
        if child.poll() is None:
            child.kill();child.wait(timeout=5)
        child.stdin.close()
        child.stdout.close()
        t.join(timeout=2)
        need(not t.is_alive(),"reader_stop")

if __name__=="__main__":
    out={"run":RUN,"classification":"HOSTED_SUPERVISED_MODULE_OBSERVATION_NOT_ISOLATION","appcontainer_started":False,
         "network_isolation_proven":False,"candidate_executed":False,"core_changed":False}
    try:out.update(supervised());out["status"]="PASS"
    except Exception as e:out.update(status="HOLD",error_type=type(e).__name__,error=str(e)[:160])
    print("PROBE_RESULT "+json.dumps(out,sort_keys=True),flush=True)
    sys.exit(0 if out["status"]=="PASS" else 3)
