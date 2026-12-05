"""Synthetic directory identity and custody diagnostics only."""
import ctypes as C
from ctypes import wintypes as W
import hashlib, json, os, pathlib, platform, sys, tempfile, time

def check(ok, label):
    if not ok:
        raise RuntimeError(label)

def bind(dll, name, args, result):
    f=getattr(dll,name)
    f.argtypes,f.restype=args,result
    return f

class FileId(C.Structure):
    _fields_=[("volume",C.c_uint64),("identifier",C.c_ubyte*16)]

class Attributes(C.Structure):
    _fields_=[("flags",W.DWORD),("tag",W.DWORD)]

def custody():
    check(C.sizeof(FileId)==24 and C.sizeof(Attributes)==8,"abi")
    k=C.WinDLL("kernel32",use_last_error=True)
    create=bind(k,"CreateFileW",[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE],W.HANDLE)
    close=bind(k,"CloseHandle",[W.HANDLE],W.BOOL)
    info=bind(k,"GetFileInformationByHandleEx",[W.HANDLE,C.c_int,C.c_void_p,W.DWORD],W.BOOL)
    invalid=C.c_void_p(-1).value
    def open_dir(p):
        h=create(str(p),0x80000000,3,None,3,0x02200000,None)
        if h in (None,invalid):
            raise C.WinError(C.get_last_error())
        return h
    def identity(h):
        v=FileId()
        if not info(h,18,C.byref(v),C.sizeof(v)):
            raise C.WinError(C.get_last_error())
        return (v.volume,bytes(v.identifier))
    def attributes(h):
        v=Attributes()
        if not info(h,9,C.byref(v),C.sizeof(v)):
            raise C.WinError(C.get_last_error())
        check(bool(v.flags&16) and not v.flags&1024 and v.tag==0,"plain_directory")
    def get(p):
        h=open_dir(p)
        try:
            attributes(h)
            return identity(h)
        finally:
            check(close(h),"close")
    with tempfile.TemporaryDirectory(prefix="synthetic-dir-custody-") as tmp:
        root=pathlib.Path(tmp)
        a=root/"source"
        b=root/"moved"
        a.mkdir()
        a.rename(b)
        b.rename(a)
        h=open_dir(a)
        try:
            attributes(h)
            original=identity(h)
            check(get(a)==original,"same_identity_second_handle")
            try:
                a.rename(b)
            except OSError as exc:
                rename_error=exc.winerror
                check(rename_error in (5,32),"rename_error")
            else:
                raise RuntimeError("rename_allowed_while_pinned")
            check(get(a)==original and not b.exists(),"no_rename")
            # A held directory does not itself authorize or prohibit its contents.
            # Observe only a harmless new fixture in this disposable directory.
            fixture=a/"new.txt"
            with fixture.open("xb") as f:
                f.write(b"synthetic")
            insertion_observed=fixture.read_bytes()==b"synthetic"
            fixture.unlink()
            check(insertion_observed,"synthetic_insertion_control")
            check(identity(h)==original,"directory_identity_retained")
        finally:
            check(close(h),"release")
        a.rename(b)
        check(get(b)==original,"same_object_after_rename")
        a.mkdir()
        check(get(a)!=original,"replacement_identity_differs")
        a.rmdir()
        b.rmdir()
    return {"abi_sizes":[24,8],"pinned_rename_denied":True,"rename_error":rename_error,"plain_directory_attribute_checked":True,"second_handle_identity_equal":True,"same_identity_after_release_rename":True,"replacement_identity_distinct":True,"content_insertion_possible_while_held":True,"scratch_removed":not root.exists()}

if __name__=="__main__":
    check(os.name=="nt","windows_required")
    start=time.monotonic()
    try:
        row={"status":"PASS","detail":custody()}
    except Exception as exc:
        row={"status":"HOLD","error_type":type(exc).__name__,"error":str(exc)[:200]}
    row["elapsed_ms"]=round((time.monotonic()-start)*1000)
    result={"schema":"synthetic.windows.directory_custody.v1","scope":"CAPABILITY_ONLY_NOT_ISOLATION","os":platform.version(),"python":platform.python_version(),"sha256":hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),"checks":{"directory_identity_and_rename":row}}
    print("PROBE_RESULT "+json.dumps(result,sort_keys=True),flush=True)
    sys.exit(0 if row["status"]=="PASS" else 3)
