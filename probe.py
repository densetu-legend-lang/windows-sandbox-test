"""Synthetic Python path-control capability test, no application code or network."""
import hashlib,json,os,pathlib,platform,shutil,subprocess,sys,tempfile,time

def need(ok, label):
    if not ok:
        raise RuntimeError(label)

def probe():
    exe=pathlib.Path(sys.executable).resolve(strict=True)
    base=pathlib.Path(sys.base_prefix).resolve(strict=True)
    ver=f"python{sys.version_info.major}{sys.version_info.minor}"
    need(exe.parent==base and exe.name.lower()=="python.exe","runner_python_layout")
    count=0
    with tempfile.TemporaryDirectory(prefix="synthetic-pypath-") as td:
        root=pathlib.Path(td)
        runtime=root/"runtime"
        fixture=root/"fixture"
        foreign=root/"foreign"
        working=root/"working"
        for d in (runtime,fixture,foreign,working):d.mkdir()
        def copy(p,q):
            nonlocal count
            need(p.is_file() and not p.is_symlink() and not getattr(p.lstat(),"st_file_attributes",0)&1024,"input_type")
            q.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(p,q)
            need(hashlib.sha256(p.read_bytes()).digest()==hashlib.sha256(q.read_bytes()).digest(),"copy_identity")
            count+=1
        for n in ("python.exe",ver+".dll","python3.dll","vcruntime140.dll","vcruntime140_1.dll"):
            p=base/n
            if p.exists():copy(p,runtime/n)
            else:need(n in ("python3.dll","vcruntime140_1.dll"),"root_runtime_missing")
        for current,dirs,files in os.walk(base/"Lib",followlinks=False):
            dirs[:]=sorted(d for d in dirs if d.casefold() not in {"site-packages","__pycache__","test","tests","idlelib","tkinter","ensurepip","venv"})
            for n in sorted(files):
                if n.endswith(".py"):
                    p=pathlib.Path(current)/n
                    copy(p,runtime/p.relative_to(base))
        for p in sorted((base/"DLLs").iterdir()):
            if p.suffix.lower() in {".dll",".pyd"} and p.name.lower() not in {"_tkinter.pyd","_remote_debugging.pyd","_wmi.pyd","winsound.pyd"}:
                copy(p,runtime/"DLLs"/p.name)
        need(0<count<5000,"bounded_file_count")
        pth=runtime/(ver+"._pth")
        pth.write_text("Lib\nDLLs\n..\\fixture\n",encoding="ascii")
        (foreign/"not_allowed_fixture.py").write_text("raise RuntimeError('foreign imported')\n",encoding="ascii")
        (working/"not_allowed_fixture.py").write_text("raise RuntimeError('cwd imported')\n",encoding="ascii")
        (fixture/"sitecustomize.py").write_text("raise RuntimeError('site imported')\n",encoding="ascii")
        (fixture/"synthetic_fixture.py").write_text("VALUE = 731\n",encoding="ascii")
        script=fixture/"check.py"
        script.write_text(
            "import sys,json,pathlib,hashlib,zipfile,ctypes,importlib.util\n"
            "import synthetic_fixture\n"
            "assert synthetic_fixture.VALUE == 731\n"
            "root=pathlib.Path(sys.executable).parent.parent.resolve()\n"
            "expected=[root/'runtime'/'Lib',root/'runtime'/'DLLs',root/'fixture']\n"
            "assert [pathlib.Path(x).resolve() for x in sys.path]==expected, 'path_mismatch'\n"
            "assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode\n"
            "assert 'site' not in sys.modules and 'sitecustomize' not in sys.modules\n"
            "assert importlib.util.find_spec('not_allowed_fixture') is None\n"
            "assert pathlib.Path(hashlib.__file__).resolve().is_relative_to(root/'runtime'/'Lib')\n"
            "assert pathlib.Path(ctypes.__file__).resolve().is_relative_to(root/'runtime'/'Lib')\n"
            "print(json.dumps({'exact_paths':True,'site_disabled':True,'foreign_and_cwd_import_denied':True,'local_stdlib':True,'fixed_fixture':True},sort_keys=True))\n",encoding="ascii")
        env={"SystemRoot":os.environ["SystemRoot"],"WINDIR":os.environ["SystemRoot"],"PATH":str(pathlib.Path(os.environ["SystemRoot"])/"System32"),"TEMP":td,"TMP":td,"PYTHONPATH":str(foreign),"PYTHONHOME":str(foreign)}
        p=subprocess.run([str(runtime/"python.exe"),"-I","-B","-S",str(script)],cwd=working,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=20)
        need(p.returncode==0,"child_exit_"+str(p.returncode)+":"+p.stderr.decode("utf-8","replace")[:150])
        result=json.loads(p.stdout)
        need(all(result.values()) and len(result)==5,"child_checks")
        result.update({"copied_files":count,"pth_sha256":hashlib.sha256(pth.read_bytes()).hexdigest(),"not_appcontainer":True})
    result["scratch_removed"]=not root.exists()
    need(result["scratch_removed"],"scratch_cleanup")
    return result

if __name__=="__main__":
    need(os.name=="nt","windows_required")
    try:
        row={"status":"PASS","detail":probe()}
    except Exception as exc:
        row={"status":"HOLD","error_type":type(exc).__name__,"error":str(exc)[:240]}
    out={"schema":"synthetic.windows.python_path_control.v1","scope":"CAPABILITY_ONLY_NOT_ISOLATION","os":platform.version(),"python":platform.python_version(),"sha256":hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),"checks":{"python_explicit_pth":row}}
    print("PROBE_RESULT "+json.dumps(out,sort_keys=True),flush=True)
    sys.exit(0 if row["status"]=="PASS" else 3)
