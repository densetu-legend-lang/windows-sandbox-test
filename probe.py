"""Synthetic local-only ordinary Windows bytecode-cache placement probe. No private source."""
import os, sys, tempfile, pathlib, subprocess, hashlib, json, time, ctypes as C
RUN='R03_HOSTED_CANONICAL_CACHE_PATH_20261209'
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
    with tempfile.TemporaryDirectory(prefix='r03-hosted-pyc-') as d:
        root=pathlib.Path(d).resolve(strict=True);fs=filesystem(root);need(fs['filesystem']=='NTFS','NTFS_ONLY')
        source=root/'source';cache=root/'cache';source.mkdir();cache.mkdir();(source/'tests').mkdir()
        data={'one.py':b'answer=42\n','tests/check.py':b"import py_compile\nfrom pathlib import Path\npy_compile.compile(str(Path(__file__).resolve().parents[1]/'one.py'),doraise=True)\nprint('EXPLICIT_COMPILE_OK')\n"}
        for rel,b in data.items():(source/rel).write_bytes(b)
        system=pathlib.Path(os.environ['SystemRoot']);env={'SystemRoot':str(system),'WINDIR':str(system),'PATH':str(system/'System32'),'TEMP':str(root),'TMP':str(root),'LOCALAPPDATA':str(root),'PYTHONPYCACHEPREFIX':str(root/'unused-env-prefix')}
        cmd=[sys.executable,'-I','-B','-S','-X','pycache_prefix='+str(cache)]
        def call(args):
            return subprocess.run(cmd+args,cwd=source,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=15)
        a=call(['-m','compileall','-q',str(source)])
        b=call([str(source/'tests/check.py')])
        need(a.returncode==b.returncode==0 and b.stdout.strip()==b'EXPLICIT_COMPILE_OK','COMPILE_RESULT')
        pycs=list(cache.rglob('*.pyc'))
        info=call(['-c','import sys, importlib.util, json; print(json.dumps([sys.pycache_prefix,sys.dont_write_bytecode,importlib.util.cache_from_source("one.py")]))'])
        print('CACHE_DIAGNOSTIC '+json.dumps({'relative_cache_files':[str(x.relative_to(root)) for x in root.rglob('*.pyc')],'compileall_stdout':a.stdout.decode(errors='replace')[:1000],'compileall_stderr':a.stderr.decode(errors='replace')[:1000],'runtime':info.stdout.decode(errors='replace')[:1000],'runtime_error':info.stderr.decode(errors='replace')[:1000]}),flush=True)
        need(len(pycs)==2,'CACHE_COUNT')
        need(sorted(x.name for x in pycs)==sorted(['one.'+sys.implementation.cache_tag+'.pyc','check.'+sys.implementation.cache_tag+'.pyc']),'EXACT_CACHE_FILENAMES')
        need(all((source/k).read_bytes()==v for k,v in data.items()) and set(str(x.relative_to(source)).replace('\\','/') for x in source.rglob('*') if x.is_file())==set(data),'SOURCE_TREE_UNCHANGED')
        need(not (root/'unused-env-prefix').exists(),'CLI_PREFIX_NOT_ENV')
        bad=source/'broken.py';bad.write_bytes(b'def :\n')
        c=call(['-m','compileall','-q',str(bad)]);need(c.returncode!=0,'BAD_SYNTAX_NOT_REJECTED')
        need(not list(source.rglob('*.pyc')) and len(list(cache.rglob('*.pyc')))==2,'UNEXPECTED_BYTECODE')
        out={'run':RUN,'classification':'HOSTED_ORDINARY_WINDOWS_CACHE_PLACEMENT_NOT_APPCONTAINER','status':'PASS','python':sys.version.split()[0],'source_bytes_unchanged':True,'source_cache_count':0,'cache_count':2,'compileall_exit':a.returncode,'explicit_compile_exit':b.returncode,'syntax_error_exit':c.returncode,'cli_prefix_over_env':True,'core_changed':False,'candidate_executed':False,'scratch_fs':fs}
    need(not root.exists(),'scratch_residue');out['scratch_removed']=True;return out
try:out=main()
except Exception as e:out={'run':RUN,'status':'HOLD','failure':type(e).__name__+':'+str(e)[:150],'core_changed':False}
print('PROBE_RESULT '+json.dumps(out,sort_keys=True),flush=True);sys.exit(0 if out['status']=='PASS' else 3)
