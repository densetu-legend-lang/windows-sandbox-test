"""Synthetic local-only ordinary Windows Git command/cleanup probe. No private source."""
import os, sys, tempfile, pathlib, subprocess, hashlib, json, time, ctypes as C
RUN='R03_HOSTED_COLLECTOR_INSTALLED_NATIVE_GIT_20261209'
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
    deadline=time.monotonic()+90
    with tempfile.TemporaryDirectory(prefix='r03-hosted-local-forms-') as d:
        root=pathlib.Path(d);fs=filesystem(root);need(fs['filesystem']=='NTFS','NTFS_ONLY')
        repo=root/'repo';empty=root/'empty';home=root/'home'
        for p in (repo,empty,home):p.mkdir()
        (repo/'sub').mkdir()
        for n,b in [('one.txt',b'one\n'),('sub/two.txt',b'two\n'),('three.txt',b'three\n')]:
            (repo/n).write_bytes(b)
        env={'SystemRoot':str(system),'WINDIR':str(system),'PATH':str(system/'System32'),'TEMP':str(root),'TMP':str(root),'HOME':str(home),'USERPROFILE':str(home),'APPDATA':str(home),'LOCALAPPDATA':str(home),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':os.devnull,'GIT_CONFIG_SYSTEM':os.devnull,'GIT_TERMINAL_PROMPT':'0','GIT_ATTR_NOSYSTEM':'1','GIT_NO_REPLACE_OBJECTS':'1','GIT_ALLOW_PROTOCOL':'','GIT_EXEC_PATH':str(empty),'GIT_TEMPLATE_DIR':str(empty),'GIT_OPTIONAL_LOCKS':'0','GIT_LITERAL_PATHSPECS':'1'}
        common=[str(git),'-c','core.hooksPath='+str(empty),'-c','core.fsmonitor=false','-c','credential.helper=','-c','commit.gpgsign=false','-c','gc.auto=0','-c','maintenance.auto=false']
        count=0
        def go(args,read_only=False):
            nonlocal count
            need(time.monotonic()<deadline,'time_bound')
            count+=1
            r=subprocess.run(common+(['--no-optional-locks'] if read_only else [])+list(args),cwd=repo,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=7,creationflags=subprocess.DETACHED_PROCESS)
            need(r.returncode==0,'local_git_'+args[0]+'_exit_'+str(r.returncode))
            need(len(r.stdout)+len(r.stderr)<=65536,'output_bound')
            return r.stdout
        for args in [('init','--template='+str(empty)),('config','--local','user.email','fixture@example.invalid'),('config','--local','user.name','Synthetic'),('add','--','one.txt','sub/two.txt','three.txt'),('commit','-m','baseline')]:go(args)
        (repo/'untracked.txt').write_bytes(b'synthetic\n')
        forms=[('ls-files','-z'),('status','--short','--untracked-files=all'),('rev-parse','--is-inside-work-tree'),('rev-parse','HEAD'),('branch','--show-current'),('describe','--tags','--always','--dirty'),('tag','--points-at','HEAD'),('log','-8','--oneline','--decorate'),('diff','--stat'),('diff','--name-status')]
        pre=(repo/'.git'/'config').read_bytes()
        head=None
        for i in range(4):
            for f in forms:
                out=go(f,True)
                if f==('ls-files','-z'):need(set(out.rstrip(b'\0').split(b'\0'))=={b'one.txt',b'sub/two.txt',b'three.txt'},'tracked_set')
                if f==('rev-parse','HEAD'):
                    need(len(out.strip())==40,'head_shape')
                    if head is None:head=out
                    else:need(out==head,'head_changed')
        need(count==45 and (repo/'.git'/'config').read_bytes()==pre,'command_count_or_config_changed')
        objects=[p for p in (repo/'.git'/'objects').glob('*/*') if p.is_file() and len(p.parent.name)==2 and len(p.name)==38]
        readonly=[p for p in objects if p.stat().st_file_attributes & 1]
        # Synthetic rollback file and byte-range lock exercise only in this owned directory.
        import msvcrt
        lock=root/'test.lock'
        with lock.open('xb+') as f:
            f.write(b'\0');f.flush();os.fsync(f.fileno());f.seek(0)
            msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
            f.seek(0);msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)
        fd,name=tempfile.mkstemp(prefix='synthetic-',suffix='.tmp',dir=root)
        with os.fdopen(fd,'wb') as f:f.write(b'fixture');f.flush();os.fsync(f.fileno())
        final=root/'fixture.json';os.replace(name,final);need(final.read_bytes()==b'fixture','replace_readback')
        result={'run':RUN,'status':'PASS','classification':'ORDINARY_HOSTED_WINDOWS_LOCAL_GIT_AND_FILE_IO_NOT_APPCONTAINER','scratch_fs':fs,'git_sha256':git_sha,'git_commands':count,'loose_objects':len(objects),'readonly_loose_objects':len(readonly),'config_unchanged':True,'locking_and_atomic_replace':True,'core_changed':False,'candidate_executed':False,'provider_started':False}
    need(not root.exists(),'synthetic_cleanup_residue');result['scratch_removed']=True;return result
try:out=main()
except Exception as e:out={'run':RUN,'status':'HOLD','failure':type(e).__name__+':'+str(e)[:150],'core_changed':False}
print('PROBE_RESULT '+json.dumps(out,sort_keys=True),flush=True);sys.exit(0 if out['status']=='PASS' else 3)
