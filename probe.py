"""Synthetic local-only ordinary Windows Git command/cleanup probe. No private source."""
import os, sys, tempfile, pathlib, subprocess, hashlib, json, time, ctypes as C
RUN='R03_HOSTED_EXPLICIT_GIT_AUDIT_EVENT_20261209'
def need(ok,name):
    if not ok:raise RuntimeError(name)
def filesystem(p):
    k=C.WinDLL('kernel32.dll',use_last_error=True);D=C.c_uint32;P=C.c_void_p
    k.GetVolumePathNameW.argtypes=[C.c_wchar_p,C.c_wchar_p,D];k.GetVolumePathNameW.restype=C.c_int32
    k.GetVolumeInformationW.argtypes=[C.c_wchar_p,C.c_wchar_p,D,P,P,P,C.c_wchar_p,D];k.GetVolumeInformationW.restype=C.c_int32
    root=C.create_unicode_buffer(32768);name=C.create_unicode_buffer(64)
    need(k.GetVolumePathNameW(str(p),root,len(root)),'volume_path')
    need(k.GetVolumeInformationW(root.value,None,0,None,None,None,name,len(name)),'volume_fs')
    return {'drive':root.value,'filesystem':name.value}
def main():
    need(os.name=='nt' and all(os.environ.get(k)==v for k,v in {'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'Windows','GITHUB_RUN_ATTEMPT':'1','GITHUB_EVENT_NAME':'push'}.items()),'HOSTED_FIRST_PUSH_ONLY')
    import shutil
    located=shutil.which('git.exe')
    need(located is not None,'hosted_git_not_in_path')
    initial=pathlib.Path(located).resolve(strict=True)
    roots=[initial.parent, *initial.parents]
    candidates=[]
    for root in roots:
        for arch in ('mingw64','ucrt64','clang64'):
            p=root/arch/'bin'/'git.exe'
            if p.is_file() and not p.is_symlink():candidates.append(p.resolve(strict=True))
    candidates=list(dict.fromkeys(candidates))
    if not candidates:
        print('HOSTED_GIT_LOCATION '+str(initial),flush=True)
    need(len(candidates)==1,'native_git_not_uniquely_located')
    git=candidates[0]
    git_sha=hashlib.sha256(git.read_bytes()).hexdigest()
    system=pathlib.Path(os.environ['SystemRoot']);need(system.is_absolute(),'system_path')
    with tempfile.TemporaryDirectory(prefix='r03-hosted-audit-event-') as d:
        root=pathlib.Path(d);fs=filesystem(root);need(fs['filesystem']=='NTFS','NTFS_ONLY')
        cfg=root/'empty-config'
        with cfg.open('xb'):pass
        env={'SystemRoot':str(system),'WINDIR':str(system),'PATH':str(system/'System32'),'TEMP':str(root),'TMP':str(root),'HOME':str(root),'USERPROFILE':str(root),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':str(cfg),'GIT_CONFIG_SYSTEM':str(cfg),'GIT_ALLOW_PROTOCOL':'','GIT_TERMINAL_PROMPT':'0'}
        cmd=[str(git),'--version']
        pending=(str(git),subprocess.list2cmdline(cmd),str(root),env)
        audited=False;violations=[]
        def audit(event,args):
            nonlocal audited
            if event=='subprocess.Popen':
                if not audited and args==pending:
                    audited=True;return
                violations.append(event);raise RuntimeError('UNBOUND_PROCESS')
        sys.addaudithook(audit)
        result=subprocess.run(cmd,executable=str(git),cwd=str(root),env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=7,creationflags=subprocess.DETACHED_PROCESS)
        need(audited and result.returncode==0 and result.stdout.startswith(b'git version '),'exact_audit_and_exit')
        try:subprocess.run(cmd,executable=str(git),cwd=str(root),env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=7,creationflags=subprocess.DETACHED_PROCESS)
        except RuntimeError as e:need(str(e)=='UNBOUND_PROCESS','unexpected_denial')
        else:raise RuntimeError('second_launch_accepted')
        need(violations==['subprocess.Popen'],'audit_rejection_count')
        need(cfg.read_bytes()==b'' and list(root.iterdir())==[cfg],'fixture_changed')
        out={'run':RUN,'status':'PASS','classification':'HOSTED_ORDINARY_WINDOWS_AUDIT_TUPLE_ONLY_NOT_APPCONTAINER','python':sys.version.split()[0],'scratch_fs':fs,'git_sha256':git_sha,'exact_audit_tuple':True,'explicit_executable':True,'duplicate_rejected_before_launch':True,'successful_launches':1,'core_changed':False,'candidate_executed':False}
    need(not root.exists(),'scratch_residue');out['scratch_removed']=True;return out
try:out=main()
except Exception as e:out={'run':RUN,'status':'HOLD','failure':type(e).__name__+':'+str(e)[:150],'core_changed':False}
print('PROBE_RESULT '+json.dumps(out,sort_keys=True),flush=True);sys.exit(0 if out['status']=='PASS' else 3)
