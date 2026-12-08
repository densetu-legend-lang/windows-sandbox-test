"""Synthetic hosted Windows module observation only; no AIKA, provider, policy or network operations."""
import ctypes as C
from ctypes import wintypes as W
import hashlib, json, os, pathlib, sys

RUN="R03_HOSTED_LOADED_MODULE_DUAL_VIEW_20261208_1"
def need(ok,label):
    if not ok: raise RuntimeError(label)
def norm(p):
    return os.path.normcase(os.path.realpath(p))
def observe():
    need(os.name=="nt","windows_required")
    k=C.WinDLL("kernel32.dll",use_last_error=True,winmode=0x800)
    class Entry(C.Structure):
        _fields_=[("dwSize",W.DWORD),("th32ModuleID",W.DWORD),("th32ProcessID",W.DWORD),
                  ("GlblcntUsage",W.DWORD),("ProccntUsage",W.DWORD),("modBaseAddr",C.POINTER(C.c_ubyte)),
                  ("modBaseSize",W.DWORD),("hModule",W.HMODULE),("szModule",W.WCHAR*256),("szExePath",W.WCHAR*260)]
    def bind(name,args,result):
        f=getattr(k,name);f.argtypes=args;f.restype=result;return f
    current=bind("GetCurrentProcess",[],W.HANDLE)
    enum=bind("K32EnumProcessModulesEx",[W.HANDLE,C.POINTER(W.HMODULE),W.DWORD,C.POINTER(W.DWORD),W.DWORD],W.BOOL)
    filename=bind("GetModuleFileNameW",[W.HMODULE,W.LPWSTR,W.DWORD],W.DWORD)
    snap=bind("CreateToolhelp32Snapshot",[W.DWORD,W.DWORD],W.HANDLE)
    first=bind("Module32FirstW",[W.HANDLE,C.POINTER(Entry)],W.BOOL)
    next_=bind("Module32NextW",[W.HANDLE,C.POINTER(Entry)],W.BOOL)
    close=bind("CloseHandle",[W.HANDLE],W.BOOL)
    def psapi():
        a=(W.HMODULE*1024)();n=W.DWORD()
        need(enum(current(),a,C.sizeof(a),C.byref(n),3),"psapi")
        need(0<n.value<=C.sizeof(a) and n.value%C.sizeof(W.HMODULE)==0,"psapi_bound")
        out={}
        for h in a[:n.value//C.sizeof(W.HMODULE)]:
            b=C.create_unicode_buffer(32768);v=filename(h,b,len(b))
            need(0<v<len(b)-1,"path_bound")
            need(h not in out,"duplicate_handle")
            out[h]=norm(b.value)
        return out
    def toolhelp():
        h=snap(0x18,os.getpid());need(h not in (None,C.c_void_p(-1).value),"snapshot")
        out={}
        try:
            e=Entry();e.dwSize=C.sizeof(e)
            need(first(h,C.byref(e)),"first")
            while True:
                need(len(out)<1024 and e.th32ProcessID==os.getpid(),"snapshot_bound")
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
    def checkpoint():
        a=psapi();b=toolhelp()
        need(a==b,"independent_views_disagree")
        return a
    need("_sqlite3" not in sys.modules,"fixture_already_imported")
    before=checkpoint()
    import _sqlite3
    after=checkpoint()
    added=set(after.values())-set(before.values())
    need(norm(_sqlite3.__file__) in added,"dynamic_extension_not_observed")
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
            "mapped_bytes_verified":False,"transient_loads_covered":False}
if __name__=="__main__":
    out={"run":RUN,"classification":"HOSTED_MODULE_OBSERVATION_NOT_ISOLATION","appcontainer_started":False,
         "network_isolation_proven":False,"candidate_executed":False,"core_changed":False}
    try:out.update(observe());out["status"]="PASS"
    except Exception as e:out.update(status="HOLD",error_type=type(e).__name__,error=str(e)[:160])
    print("PROBE_RESULT "+json.dumps(out,sort_keys=True),flush=True)
    sys.exit(0 if out["status"]=="PASS" else 3)
