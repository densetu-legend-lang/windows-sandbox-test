"""Independent synthetic Windows diagnostics. No project source, policy edits, or external requests."""
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
import os
import pathlib
import platform
import subprocess
import sys
import tempfile
import threading
import time

def check(ok, label):
    if not ok:
        raise RuntimeError(label)

def bind(dll, name, args, result):
    f = getattr(dll, name)
    f.argtypes, f.restype = args, result
    return f

def pin_test():
    kernel = C.WinDLL("kernel32", use_last_error=True)
    create = bind(kernel, "CreateFileW", [W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE], W.HANDLE)
    close = bind(kernel, "CloseHandle", [W.HANDLE], W.BOOL)
    invalid = C.c_void_p(-1).value
    with tempfile.TemporaryDirectory(prefix="synthetic-pin-") as tmp:
        base = pathlib.Path(tmp)
        p = base / "fixture.py"
        marker = "synthetic_fixture_ok"
        raw = ("print(" + repr(marker) + ")\n").encode("ascii")
        p.write_bytes(raw)
        expected = hashlib.sha256(raw).hexdigest()
        handle = create(str(p),0x80000000,1,None,3,0x00200000,None)
        check(handle not in (None,invalid),"pin_open")
        errors = {}
        try:
            check(hashlib.sha256(p.read_bytes()).hexdigest()==expected,"pinned_read")
            for label, access in (("write",0x40000000),("delete",0x10000)):
                h = create(str(p),access,7,None,3,0x00200000,None)
                err = C.get_last_error()
                if h not in (None,invalid):
                    close(h)
                    raise RuntimeError("unexpected_access_"+label)
                check(err==32,"unexpected_denial_"+label+":"+str(err))
                errors[label]=err
            for label, operation in (("rename",lambda:p.rename(base/"renamed.py")),("unlink",p.unlink)):
                try:
                    operation()
                except OSError as exc:
                    errors[label]=exc.winerror
                    check(exc.winerror in (5,32),"unexpected_"+label+"_error")
                else:
                    raise RuntimeError("unexpected_"+label)
            env = {"SystemRoot":os.environ["SystemRoot"],"TEMP":tmp,"TMP":tmp}
            r = subprocess.run([sys.executable,"-I","-B",str(p)],cwd=tmp,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
            check(r.returncode==0 and r.stdout.strip()==marker.encode("ascii") and not r.stderr,"pinned_child_read")
            check(hashlib.sha256(p.read_bytes()).hexdigest()==expected,"unchanged_after_child")
        finally:
            check(close(handle),"pin_close")
        q = p.rename(base/"released.py")
        q.write_bytes(b"released")
        check(q.read_bytes()==b"released","positive_after_release")
        q.unlink()
    return {"sharing_errors":errors,"pinned_child_execution":True,"unchanged":True,"released_control":True,"scratch_removed":not base.exists()}

def capture_test(extra):
    limit = 32768
    with tempfile.TemporaryDirectory(prefix="synthetic-capture-") as tmp:
        program = "import os,time;os.write(1,b'A'*16384);os.write(2,b'B'*"+str(16384+extra)+");"+("time.sleep(8)" if extra else "pass")
        env = {"SystemRoot":os.environ["SystemRoot"],"TEMP":tmp,"TMP":tmp}
        proc = subprocess.Popen([sys.executable,"-I","-B","-c",program],cwd=tmp,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        data = [bytearray(),bytearray()]
        lock = threading.Lock()
        overflow = threading.Event()
        errors = []
        def drain(pipe,index):
            try:
                while True:
                    chunk = pipe.read1(4096)
                    if not chunk:
                        return
                    with lock:
                        remaining = limit-sum(map(len,data))
                        data[index].extend(chunk[:remaining])
                        if len(chunk)>remaining:
                            overflow.set()
                            return
            except Exception as exc:
                errors.append(type(exc).__name__)
        threads=[threading.Thread(target=drain,args=(p,i),daemon=True) for i,p in enumerate((proc.stdout,proc.stderr))]
        for t in threads:
            t.start()
        deadline = time.monotonic()+12
        killed = False
        try:
            while proc.poll() is None:
                if overflow.is_set():
                    proc.kill()
                    killed=True
                    break
                check(time.monotonic()<deadline,"capture_deadline")
                time.sleep(.01)
            proc.wait(timeout=5)
            for t in threads:
                t.join(3)
            check(not any(t.is_alive() for t in threads) and not errors,"reader_completion")
            check(sum(map(len,data))==limit,"shared_budget")
            check(overflow.is_set()==bool(extra),"overflow_classification")
            check(killed==bool(extra),"overflow_stop")
            if not extra:
                check(proc.returncode==0 and len(data[0])==16384 and len(data[1])==16384,"exact_limit_control")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            for t in threads:
                t.join(3)
            proc.stdout.close()
            proc.stderr.close()
    return {"limit":limit,"retained_bytes":sum(map(len,data)),"overflow":overflow.is_set(),"producer_stopped":proc.poll() is not None,"killed":killed,"scratch_removed":not pathlib.Path(tmp).exists()}

def run(fn):
    start=time.monotonic()
    try:
        result={"status":"PASS","detail":fn()}
    except Exception as exc:
        result={"status":"HOLD","error_type":type(exc).__name__,"error":str(exc)[:200]}
    result["elapsed_ms"]=round((time.monotonic()-start)*1000)
    return result

if __name__=="__main__":
    check(os.name=="nt","windows_required")
    checks={"file_read_pin":run(pin_test),"capture_exact_limit":run(lambda:capture_test(0)),"capture_over_limit":run(lambda:capture_test(1))}
    result={"schema":"synthetic.windows.pin_capture.v1","scope":"CAPABILITY_ONLY_NOT_ISOLATION","os":platform.version(),"python":platform.python_version(),"sha256":hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),"checks":checks}
    print("PROBE_RESULT "+json.dumps(result,sort_keys=True),flush=True)
    sys.exit(0 if all(x["status"]=="PASS" for x in checks.values()) else 3)
