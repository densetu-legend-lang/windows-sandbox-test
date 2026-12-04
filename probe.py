"""Synthetic Windows capability probe. No product code or credentials."""
import ctypes as c
from ctypes import wintypes as w
import hashlib
import json
import os
import pathlib
import platform
import tempfile
import winreg

assert os.name == "nt"
k = c.WinDLL("kernel32", use_last_error=True)
a = c.WinDLL("advapi32", use_last_error=True)

def api(lib, name, args, ret):
    fn = getattr(lib, name)
    fn.argtypes = args
    fn.restype = ret
    return fn

def checked(ok):
    if not ok:
        raise c.WinError(c.get_last_error())

close = api(k, "CloseHandle", [w.HANDLE], w.BOOL)
current = api(k, "GetCurrentProcess", [], w.HANDLE)
open_token = api(a, "OpenProcessToken", [w.HANDLE, w.DWORD, c.POINTER(w.HANDLE)], w.BOOL)
token_info = api(a, "GetTokenInformation", [w.HANDLE, c.c_int, c.c_void_p, w.DWORD, c.POINTER(w.DWORD)], w.BOOL)
token = w.HANDLE()
checked(open_token(current(), 8, c.byref(token)))
try:
    elevation_type = w.DWORD()
    size = w.DWORD()
    checked(token_info(token, 18, c.byref(elevation_type), c.sizeof(elevation_type), c.byref(size)))
    elevated = w.DWORD()
    checked(token_info(token, 20, c.byref(elevated), c.sizeof(elevated), c.byref(size)))
finally:
    checked(close(token))

with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System") as reg:
    uac, _ = winreg.QueryValueEx(reg, "EnableLUA")

create_job = api(k, "CreateJobObjectW", [c.c_void_p, w.LPCWSTR], w.HANDLE)
job = create_job(None, None)
checked(job)
checked(close(job))
with tempfile.TemporaryDirectory(prefix="synthetic-probe-") as scratch:
    p = pathlib.Path(scratch) / "sample.bin"
    p.write_bytes(b"synthetic-test-only")
    assert p.read_bytes() == b"synthetic-test-only"
    root = c.create_unicode_buffer(32768)
    volume_path = api(k, "GetVolumePathNameW", [w.LPCWSTR, w.LPWSTR, w.DWORD], w.BOOL)
    checked(volume_path(str(p), root, len(root)))
    fs = c.create_unicode_buffer(128)
    vol_info = api(k, "GetVolumeInformationW", [w.LPCWSTR, w.LPWSTR, w.DWORD, c.POINTER(w.DWORD), c.POINTER(w.DWORD), c.POINTER(w.DWORD), w.LPWSTR, w.DWORD], w.BOOL)
    checked(vol_info(root.value, None, 0, None, None, None, fs, len(fs)))

result = {
    "classification": "SYNTHETIC_CAPABILITY_ONLY_NOT_ISOLATION_PROOF",
    "windows": platform.version(),
    "python": platform.python_version(),
    "enable_lua": uac,
    "token_elevation_type": {1: "Default", 2: "Full", 3: "Limited"}.get(elevation_type.value, "Unknown"),
    "token_elevated": bool(elevated.value),
    "filesystem": fs.value,
    "job_create_close": True,
    "appcontainer_api_present": hasattr(c.WinDLL("userenv"), "CreateAppContainerProfile"),
    "wfp_api_present": hasattr(c.WinDLL("fwpuclnt"), "FwpmEngineOpen0"),
    "scratch_removed": not pathlib.Path(scratch).exists(),
    "script_sha256": hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()
}
print(json.dumps(result, sort_keys=True))
assert result["scratch_removed"]
