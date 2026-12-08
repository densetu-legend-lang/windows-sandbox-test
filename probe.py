"""Synthetic ordinary Windows protected directory creation only; no existing ACL edits."""
import os,sys,tempfile,pathlib,subprocess,json,ctypes as C
RUN='R03_HOSTED_PROTECTED_DACL_LOW_LABEL_CREATE_20261208'
def need(ok,name):
    if not ok:raise RuntimeError(name)
class Native:
    def __init__(self):
        P=C.c_void_p;D=C.c_uint32;B=C.c_int32
        self.a=C.WinDLL('advapi32.dll',use_last_error=True)
        self.k=C.WinDLL('kernel32.dll',use_last_error=True)
        def bind(lib,n,args,ret=B):
            f=getattr(lib,n);f.argtypes=args;f.restype=ret;return f
        self.get=bind(self.a,'GetNamedSecurityInfoW',[C.c_wchar_p,D,D,P,P,C.POINTER(P),P,C.POINTER(P)],D)
        self.ctl=bind(self.a,'GetSecurityDescriptorControl',[P,C.POINTER(C.c_uint16),C.POINTER(D)])
        self.free=bind(self.k,'LocalFree',[P],P)
        class SA(C.Structure):
            _fields_=[('nLength',D),('lpSecurityDescriptor',P),('bInheritHandle',B)]
        self.SA=SA
        self.create=bind(self.k,'CreateDirectoryW',[C.c_wchar_p,C.POINTER(SA)])
        self.to_string=bind(self.a,'ConvertSecurityDescriptorToStringSecurityDescriptorW',[P,D,D,C.POINTER(P),P])
        self.from_string=bind(self.a,'ConvertStringSecurityDescriptorToSecurityDescriptorW',[C.c_wchar_p,D,C.POINTER(P),P])
    def root_with_low_label(self,root):
        sd,_=self.query(root,dacl_only=True)
        text=C.c_void_p();new=C.c_void_p()
        try:
            need(self.to_string(sd,1,4,C.byref(text),None),'dacl_to_sddl')
            sddl=C.wstring_at(text)
            need(sddl.startswith('D:P') and 'S:' not in sddl,'root_sddl')
            need(self.from_string(sddl+'S:(ML;OICI;NW;;;LW)',1,C.byref(new),None),'low_sddl')
            p=root/'low-root'
            sa=self.SA(C.sizeof(self.SA),new,0)
            need(self.create(str(p),C.byref(sa)),'low_root_create_'+str(C.get_last_error()))
            return p
        finally:
            if text.value:self.free(text)
            if new.value:self.free(new)
            self.free(sd)

    def query(self,p,dacl_only=False):
        d=C.c_void_p();s=C.c_void_p();sd=C.c_void_p()
        need(self.get(str(p),1,4 if dacl_only else 20,None,None,C.byref(d),None if dacl_only else C.byref(s),C.byref(sd))==0,'read_dacl_label')
        try:
            ctl=C.c_uint16();rev=C.c_uint32()
            need(self.ctl(sd,C.byref(ctl),C.byref(rev)) and d.value,'read_control')
            n=int.from_bytes(C.string_at(d,8)[2:4],'little')
            need(8<=n<=65535,'acl_length')
            label=None
            if not dacl_only:
                need(s.value,'missing_low_label')
                ln=int.from_bytes(C.string_at(s,8)[2:4],'little');need(8<=ln<=65535,'label_length')
                label=C.string_at(s,ln)
                st=C.c_void_p()
                try:
                    need(self.to_string(sd,1,16,C.byref(st),None),'label_sddl')
                    need(';;;LW)' in C.wstring_at(st),'label_not_low')
                finally:
                    if st.value:self.free(st)
            return sd,(bool(ctl.value&0x1000),C.string_at(d,n),label)
        except BaseException:
            self.free(sd);raise
    def signature(self,p):
        sd,sig=self.query(p)
        self.free(sd);return sig
    def child(self,parent,name):
        need(name in ('proof','nested','repeat','collision') and parent.is_dir() and not parent.is_symlink(),'synthetic_scope')
        p=parent/name
        sd,sig=self.query(parent)
        try:
            need(sig[0],'parent_protection_required')
            sa=self.SA(C.sizeof(self.SA),sd,0)
            C.set_last_error(0)
            ok=self.create(str(p),C.byref(sa))
            err=C.get_last_error()
            if not ok:
                need(err==183,'native_create_'+str(err))
                return None
            need(self.signature(p)==sig,'protected_dacl_exact')
            return p
        finally:self.free(sd)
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
    checks={};native=Native()
    with tempfile.TemporaryDirectory(prefix='r03-protected-create-') as d:
        outer=pathlib.Path(d);fs=filesystem(outer);need(fs['filesystem']=='NTFS','NTFS_ONLY');root=native.root_with_low_label(outer)
        parent=native.signature(root);need(parent[0],'parent_protected')
        def use(p):
            f=p/'synthetic.bin'
            with f.open('xb') as o:o.write(b'R03_SYNTHETIC')
            need(f.read_bytes()==b'R03_SYNTHETIC','readback')
            f.unlink();need(not list(p.iterdir()),'empty')
        proof=native.child(root,'proof');need(proof is not None,'proof_create')
        use(proof);checks['write_read_retire']=True
        nested=native.child(proof,'nested');need(nested is not None,'nested_create')
        use(nested);nested.rmdir();proof.rmdir();checks['nested_exact_protection']=True
        for _ in range(32):
            p=native.child(root,'repeat');need(p is not None,'repeat_create')
            use(p);p.rmdir()
        checks['32_successive_scopes']=True
        p=native.child(root,'collision');need(p is not None,'collision_initial')
        marker=p/'keep.bin';marker.write_bytes(b'keep')
        need(native.child(root,'collision') is None and marker.read_bytes()==b'keep','collision_no_overwrite')
        marker.unlink();p.rmdir();checks['collision_rejected']=True
        try:native.child(root,'../outside')
        except RuntimeError as e:need(str(e)=='synthetic_scope','unexpected_rejection')
        else:raise RuntimeError('outside_accepted')
        checks['outside_rejected']=True
        need(native.signature(root)==parent,'parent_changed');checks['parent_unchanged']=True
        need(not list(root.iterdir()),'residual');root.rmdir();need(not list(outer.iterdir()),'outer_residual');checks['no_residual']=True
    return {'run':RUN,'status':'PASS','python':sys.version.split()[0],'checks':checks,'scratch_fs':fs,'workspace_fs':filesystem(pathlib.Path.cwd()),'classification':'HOSTED_ORDINARY_WINDOWS_PROTECTED_DACL_LOW_LABEL_CREATE_NOT_APPCONTAINER','appcontainer_started':False,'low_label_verified':True,'existing_acl_changed':False,'candidate_executed':False,'core_changed':False}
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
