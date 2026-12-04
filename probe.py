"""Public, synthetic diagnostics only. No AIKA files, credentials or policy changes."""
import ctypes as C
from ctypes import wintypes as W
import hashlib, json, os, pathlib, platform, shutil, subprocess, sys, tempfile, time, uuid
assert os.name == "nt"
P = C.c_void_p
D = W.DWORD
def api(dll, name, args, ret):
    fn = getattr(dll, name)
    fn.argtypes, fn.restype = args, ret
    return fn
def require(ok):
    if not ok:
        raise C.WinError(C.get_last_error())
def status(n):
    if n:
        raise OSError(f"native status 0x{n & 0xffffffff:08x}")
def wfp_session():
    f = C.WinDLL("fwpuclnt", winmode=0x800)
    h = P()
    status(api(f,"FwpmEngineOpen0",[W.LPCWSTR,D,P,P,C.POINTER(P)],D)(None,10,None,None,C.byref(h)))
    require(h.value)
    status(api(f,"FwpmEngineClose0",[P],D)(h))
    return {"opened_closed": True, "policy_changed": False}
def package_sid():
    u = C.WinDLL("userenv", winmode=0x800)
    a = C.WinDLL("advapi32", winmode=0x800)
    p = P()
    status(api(u,"DeriveAppContainerSidFromAppContainerName",[W.LPCWSTR,C.POINTER(P)],C.c_long)("SyntheticProbe"+uuid.uuid4().hex,C.byref(p)))
    try:
        require(p.value and api(a,"IsValidSid",[P],W.BOOL)(p))
    finally:
        if p.value:
            api(a,"FreeSid",[P],P)(p)
    return {"derived_valid": True, "profile_created": False}
def scratch_storage():
    with tempfile.TemporaryDirectory(prefix="synthetic-storage-") as d:
        base = pathlib.Path(d)
        p = base/"record.bin"
        with p.open("xb") as f:
            f.write(b"synthetic-v1")
            f.flush()
            os.fsync(f.fileno())
        try:
            with p.open("xb"):
                pass
        except FileExistsError:
            pass
        else:
            raise AssertionError("exclusive create failed")
        link = base/"hardlink.bin"
        os.link(p, link)
        assert os.path.samefile(p, link) and p.stat().st_nlink == 2
        link.unlink()
        assert p.stat().st_nlink == 1
        q = base/"replacement.bin"
        q.write_bytes(b"synthetic-v2")
        os.replace(q,p)
        assert p.read_bytes() == b"synthetic-v2" and not q.exists()
    assert not pathlib.Path(d).exists()
    return {"exclusive_create": True, "hardlink_count": True, "replace_readback": True, "cleanup": True}
def tools():
    result = {}
    for name, arg in [("python","--version"),("py","--version"),("pwsh","--version"),("git","--version"),("node","--version"),("dotnet","--version")]:
        p = shutil.which(name)
        if not p:
            result[name] = {"available":False}
            continue
        r = subprocess.run([p,arg],capture_output=True,text=True,timeout=12)
        result[name] = {"available":True,"exit":r.returncode,"version":(r.stdout or r.stderr).strip()[:160]}
    return result
def run(label, fn):
    start = time.monotonic()
    try:
        row = {"status":"PASS","detail":fn()}
    except Exception as exc:
        row = {"status":"HOLD","error_type":type(exc).__name__,"error":str(exc)[:240]}
    row["elapsed_ms"] = round((time.monotonic()-start)*1000)
    return row
checks = {name:run(name,fn) for name,fn in [("wfp_open_close",wfp_session),("appcontainer_sid_derive",package_sid),("ntfs_storage_primitives",scratch_storage),("tool_inventory",tools)]}
result = {"schema":"synthetic.windows.probe.v1","scope":"CAPABILITY_ONLY_NOT_FORMAL","os":platform.version(),"python":platform.python_version(),"sha256":hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),"checks":checks}
print("PROBE_RESULT "+json.dumps(result,sort_keys=True))
sys.exit(0 if all(v["status"]=="PASS" for v in checks.values()) else 3)
