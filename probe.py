"""Synthetic ordinary Windows directory inheritance observation only; no ACL edits."""
import os,sys,tempfile,pathlib,subprocess,json,ctypes as C
RUN='R03_HOSTED_NATIVE_ACL_FS_DIRECTORY_20261208'
def need(ok,name):
    if not ok:raise RuntimeError(name)
def acl(p):
    a=C.WinDLL('advapi32.dll',use_last_error=True);k=C.WinDLL('kernel32.dll',use_last_error=True)
    P=C.c_void_p;D=C.c_uint32;B=C.c_int32
    a.GetNamedSecurityInfoW.argtypes=[C.c_wchar_p,D,D,P,P,C.POINTER(P),P,C.POINTER(P)];a.GetNamedSecurityInfoW.restype=D
    a.GetSecurityDescriptorControl.argtypes=[P,C.POINTER(C.c_uint16),C.POINTER(D)];a.GetSecurityDescriptorControl.restype=B
    a.GetAce.argtypes=[P,D,C.POINTER(P)];a.GetAce.restype=B
    k.LocalFree.argtypes=[P];k.LocalFree.restype=P
    d=P();sd=P()
    need(a.GetNamedSecurityInfoW(str(p),1,4,None,None,C.byref(d),None,C.byref(sd))==0,'read_dacl')
    try:
        ctl=C.c_uint16();rev=D()
        need(a.GetSecurityDescriptorControl(sd,C.byref(ctl),C.byref(rev)) and d.value,'read_control')
        header=C.string_at(d,8);count=int.from_bytes(header[4:6],'little');need(count<128,'ace_count')
        inherited=0
        for i in range(count):
            ace=P();need(a.GetAce(d,i,C.byref(ace)),'read_ace')
            inherited+=bool(C.string_at(ace,2)[1]&16)
        return {'protected':bool(ctl.value&0x1000),'inherited':inherited,'explicit':count-inherited}
    finally:k.LocalFree(sd)
def filesystem(p):
    k=C.WinDLL('kernel32.dll',use_last_error=True);D=C.c_uint32;P=C.c_void_p
    k.GetVolumePathNameW.argtypes=[C.c_wchar_p,C.c_wchar_p,D];k.GetVolumePathNameW.restype=C.c_int32
    k.GetVolumeInformationW.argtypes=[C.c_wchar_p,C.c_wchar_p,D,P,P,P,C.c_wchar_p,D];k.GetVolumeInformationW.restype=C.c_int32
    root=C.create_unicode_buffer(32768);name=C.create_unicode_buffer(64)
    need(k.GetVolumePathNameW(str(p),root,len(root)),'volume_path')
    need(k.GetVolumeInformationW(root.value,None,0,None,None,None,name,len(name)),'volume_fs')
    return {'drive':root.value,'filesystem':name.value}
def main():
    need(os.name=='nt' and sys.version_info>=(3,13),'WINDOWS_PYTHON_313_PLUS_REQUIRED')
    need(all(os.environ.get(k)==v for k,v in {'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'Windows','GITHUB_RUN_ATTEMPT':'1','GITHUB_EVENT_NAME':'push'}.items()),'HOSTED_FIRST_PUSH_ONLY')
    with tempfile.TemporaryDirectory(prefix='r03-synthetic-inherit-') as d:
        root=pathlib.Path(d);fs=filesystem(root);parent=acl(root)
        rows={}
        for name,mode in [('explicit_700',0o700),('default_inheritance',0o777)]:
            p=root/name;p.mkdir(mode=mode,exist_ok=False)
            try:
                rows[name]=acl(p)
                f=p/'synthetic.bin'
                with f.open('xb') as o:o.write(b'R03_SYNTHETIC')
                need(f.read_bytes()==b'R03_SYNTHETIC','readback')
                f.unlink();need(not list(p.iterdir()),'empty')
            finally:p.rmdir()
        with tempfile.TemporaryDirectory(dir=root,prefix='standard-') as p:
            rows['standard_tempfile']=acl(pathlib.Path(p))
        need(not list(root.iterdir()),'residue')
        need(parent['protected'] and parent['explicit']>0,'parent_acl')
        need(rows['explicit_700']['protected'] and rows['explicit_700']['inherited']==0,'mode700_behavior')
        need(rows['standard_tempfile']['protected'] and rows['standard_tempfile']['inherited']==0,'tempfile_behavior')
        need(not rows['default_inheritance']['protected'] and rows['default_inheritance']['inherited']>0,'default_inheritance_behavior')
    return {'run':RUN,'status':'PASS','python':sys.version.split()[0],'checks':rows,'parent':parent,'scratch_fs':fs,'workspace_fs':filesystem(pathlib.Path.cwd()),'classification':'HOSTED_ORDINARY_WINDOWS_INHERITANCE_NOT_APPCONTAINER','acl_mutated':False,'candidate_executed':False,'core_changed':False}
# Select an existing hosted tool-cache interpreter only. Never install or download.
if os.name=='nt' and sys.version_info<(3,13) and os.environ.get('R03_HOSTED_REEXEC')!='1':
    if not all(os.environ.get(k)==v for k,v in {'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'Windows','GITHUB_RUN_ATTEMPT':'1','GITHUB_EVENT_NAME':'push'}.items()):
        sys.exit(3)
    root=pathlib.Path(os.environ['RUNNER_TOOL_CACHE'])/'Python'
    candidates=[]
    if root.is_dir():
        for p in root.iterdir():
            parts=p.name.split('.')
            if len(parts)==3 and all(x.isdigit() for x in parts) and int(parts[0])==3 and int(parts[1]) in (13,14):
                exe=p/'x64'/'python.exe'
                if exe.is_file():candidates.append((tuple(map(int,parts)),exe))
    if candidates:
        exe=max(candidates)[1]
        env=dict(os.environ,R03_HOSTED_REEXEC='1')
        sys.exit(subprocess.run([str(exe),'-I','-B','-S',str(pathlib.Path(__file__).resolve())],env=env,timeout=100).returncode)
try:out=main()
except Exception as e:out={'run':RUN,'status':'HOLD','failure':type(e).__name__+':'+str(e)[:200],'core_changed':False}
print('PROBE_RESULT '+json.dumps(out,sort_keys=True),flush=True)
sys.exit(0 if out['status']=='PASS' else 3)
