"""Synthetic local-only Git runtime copy test. No project files, user config, authentication, or policy edits."""
import hashlib,json,os,pathlib,platform,shutil,subprocess,sys,tempfile,time

def need(ok,label):
    if not ok:
        raise RuntimeError(label)

def run():
    # Public disposable runner only. Discover the installed layout, never
    # apply this lookup to a production executable trust policy.
    found=shutil.which("git.exe")
    need(found is not None,"runner_git_not_on_path")
    p=pathlib.Path(found).resolve(strict=True)
    candidates=set()
    for parent in p.parents:
        q=parent/"mingw64"/"bin"/"git.exe"
        if q.is_file() and not q.is_symlink():
            candidates.add(q.resolve(strict=True))
    need(len(candidates)==1,"runner_native_git_layout_ambiguous")
    original=next(iter(candidates))
    root=original.parent
    dlls=sorted(p for p in root.glob("*.dll") if (p.name.startswith("lib") and p.name not in {"libHarfBuzzSharp.dll","libSkiaSharp.dll"}) or p.name=="zlib1.dll")
    need(0<len(dlls)<80,"native_dll_inventory")
    checks={}
    with tempfile.TemporaryDirectory(prefix="synthetic-local-git-") as td:
        base=pathlib.Path(td)
        runtime=base/"runtime"
        scratch=base/"repo"
        home=base/"home"
        empty=base/"empty"
        for p in (runtime,scratch,home,empty):
            p.mkdir()
        for p in [original,*dlls]:
            need(p.is_file() and not p.is_symlink(),"input_type")
            target=runtime/p.name
            shutil.copyfile(p,target)
            need(hashlib.sha256(p.read_bytes()).digest()==hashlib.sha256(target.read_bytes()).digest(),"copy_identity")
        git=runtime/"git.exe"
        config=home/"empty-config"
        config.write_bytes(b"")
        env={"SystemRoot":os.environ["SystemRoot"],"WINDIR":os.environ["SystemRoot"],"PATH":str(runtime)+";"+str(pathlib.Path(os.environ["SystemRoot"])/"System32"),"TEMP":td,"TMP":td,"HOME":str(home),"USERPROFILE":str(home),"GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":str(config),"GIT_CONFIG_SYSTEM":str(config),"GIT_TERMINAL_PROMPT":"0","GIT_ATTR_NOSYSTEM":"1","GIT_ALLOW_PROTOCOL":"","GIT_EXEC_PATH":str(empty),"GIT_TEMPLATE_DIR":str(empty),"GIT_NO_REPLACE_OBJECTS":"1"}
        def git_run(label,*args):
            cmd=[str(git),"-c","core.hooksPath="+str(empty),"-c","core.fsmonitor=false","-c","credential.helper=","-c","commit.gpgsign=false",*args]
            r=subprocess.run(cmd,cwd=scratch,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=12,check=False)
            checks[label]={"exit":r.returncode,"stdout_bytes":len(r.stdout),"stderr_bytes":len(r.stderr)}
            need(r.returncode==0,"git_"+label+"_exit_"+str(r.returncode))
            return r.stdout
        version=git_run("version","--version").decode("ascii","replace").strip()
        git_run("init","init","--template="+str(empty))
        git_run("email","config","--local","user.email","synthetic@example.invalid")
        git_run("name","config","--local","user.name","Synthetic")
        (scratch/"fixture.txt").write_bytes(b"synthetic\n")
        git_run("add","add","--","fixture.txt")
        git_run("commit","commit","-m","synthetic")
        need(git_run("status","status","--porcelain")==b"","clean_status")
        need(git_run("ls_files","ls-files","-z")==b"fixture.txt\0","exact_tracked_file")
        need(len(git_run("head","rev-parse","HEAD").strip())==40,"head_shape")
        need(sorted(p.name for p in runtime.glob("*.exe"))==["git.exe"],"no_helper_exe_copied")
        need(config.read_bytes()==b"" and not list(empty.iterdir()),"controls_unchanged")
        result={"version":version,"runtime_dll_count":len(dlls),"runtime_dll_names":[p.name for p in dlls],"checks":checks,"only_git_exe_copied":True,"empty_config_and_templates":True,"not_appcontainer":True}
    result["scratch_removed"]=not base.exists()
    need(result["scratch_removed"],"scratch_cleanup")
    return result

if __name__=="__main__":
    need(os.name=="nt","windows_required")
    try:
        row={"status":"PASS","detail":run()}
    except Exception as exc:
        row={"status":"HOLD","error_type":type(exc).__name__,"error":str(exc)[:200]}
    result={"schema":"synthetic.windows.local_git_copy.v1","scope":"CAPABILITY_ONLY_NOT_ISOLATION","os":platform.version(),"python":platform.python_version(),"sha256":hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),"checks":{"local_git_without_copied_helpers":row}}
    print("PROBE_RESULT "+json.dumps(result,sort_keys=True),flush=True)
    sys.exit(0 if row["status"]=="PASS" else 3)
