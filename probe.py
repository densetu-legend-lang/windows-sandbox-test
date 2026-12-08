"""Disposable hosted synthetic test of exact cleanup adapter. No provider, Git, or AppContainer launch."""
import hashlib, json, os, pathlib, sys, stat, re
P=pathlib.Path
RUN='R03_HOSTED_EXACT_CLEANUP_ADAPTER_20261208_1'
def need(ok,name):
    if not ok:raise RuntimeError(name)
def trace(stage):print('R03_DIAG_STAGE='+stage,file=sys.stderr,flush=True)

class WindowsCleanup:
    """Same native handle retirement primitives as the verified residual recovery.
    Runs only as the existing restricted child; no ACL or token changes.
    """
    def __init__(self):
        import ctypes as C
        need(os.name=='nt','cleanup_windows_required')
        self.C=C;P=C.c_void_p;D=C.c_uint32;B=C.c_int32
        self.P=P;self.D=D
        k=C.WinDLL('kernel32.dll',use_last_error=True,winmode=0x800)
        def bind(n,args,rest=B):
            f=getattr(k,n);f.argtypes=args;f.restype=rest;return f
        self.op=bind('CreateFileW',[C.c_wchar_p,D,D,P,D,D,P],P)
        self.closef=bind('CloseHandle',[P])
        self.info=bind('GetFileInformationByHandle',[P,P])
        self.final=bind('GetFinalPathNameByHandleW',[P,C.c_wchar_p,D,D],D)
        self.readf=bind('ReadFile',[P,P,D,C.POINTER(D),P])
        self.setinfo=bind('SetFileInformationByHandle',[P,C.c_int,P,D])
        class Info(C.Structure):
            _fields_=[(x,D) for x in ('attr','ctlo','cthi','atlo','athi','wtlo','wthi','serial','sizehi','sizelo','links','indexhi','indexlo')]
        class Basic(C.Structure):
            _fields_=[('creation',C.c_int64),('access',C.c_int64),('write',C.c_int64),('change',C.c_int64),('attrs',D)]
        need(C.sizeof(P)==8 and C.sizeof(Info)==52 and C.sizeof(Basic)==40 and Basic.attrs.offset==32,'cleanup_native_abi')
        self.Info=Info;self.Basic=Basic
    def open(self,path,directory,*,delete=False,readonly=False):
        C=self.C;access=0x80|(0 if directory else 1)|(0x10000 if delete else 0)|(0x100 if delete and readonly else 0)
        # Read pins prevent renames and replacement; mutation handles deny sharing writes/deletes.
        h=self.op(str(path),access,1 if delete or not directory else 3,None,3,0x02200000,None)
        need(h not in (None,0,self.P(-1).value),'cleanup_open_'+str(C.get_last_error()))
        return self.P(h)
    def close(self,h):
        need(bool(self.closef(h)),'cleanup_handle_close')
    def facts(self,h):
        C=self.C;x=self.Info()
        need(bool(self.info(h,C.byref(x))),'cleanup_native_info')
        return (int(x.serial),int(x.indexhi),int(x.indexlo),int(x.attr),int(x.links),(int(x.sizehi)<<32)|int(x.sizelo),(int(x.wthi)<<32)|int(x.wtlo))
    def assert_path(self,h,path):
        b=self.C.create_unicode_buffer(32768);n=self.final(h,b,len(b),0)
        need(0<n<len(b) and b.value.casefold()==('\\\\?\\'+str(path)).casefold(),'cleanup_final_path')
    def shape(self,path):
        s=path.lstat();a=getattr(s,'st_file_attributes',0)
        need(not a&1024 and not path.is_symlink(),'cleanup_reparse')
        need(stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode),'cleanup_object_type')
        return stat.S_ISDIR(s.st_mode),a
    def children(self,path):
        return sorted(path.iterdir(),key=lambda x:x.name.casefold())
    def absent(self,path):
        try:path.lstat()
        except FileNotFoundError:return True
        return False
    def file_digest(self,h,size):
        C=self.C;buf=C.create_string_buffer(size+1);n=self.D()
        need(bool(self.readf(h,buf,len(buf),C.byref(n),None)) and n.value==size,'cleanup_read_exact')
        return hashlib.sha256(buf.raw[:n.value]).hexdigest()
    def clear_readonly(self,h,attrs):
        C=self.C;need(attrs==33,'cleanup_readonly_shape');b=self.Basic();b.attrs=attrs&~1
        need(bool(self.setinfo(h,0,C.byref(b),C.sizeof(b))),'cleanup_clear_readonly_'+str(C.get_last_error()))
    def delete(self,h):
        C=self.C;flag=C.c_ubyte(1)
        need(bool(self.setinfo(h,4,C.byref(flag),C.sizeof(flag))),'cleanup_delete_'+str(C.get_last_error()))


def retire_owned_tree(base,api,base_pin,created):
    """Consume the creation pin, preflight every descendant, retire exact handles.
    No recursive delete, no fallback, no cleanup on failed Git. Bounded synthetic data only.
    """
    pins={base:base_pin};rows={};seen=set();total=0;readonly=0
    def valid(f,directory):
        need(len(f)==7 and f[0]==created[0] and f[4]==1 and f[3] in ((16,18) if directory else (32,33)),'cleanup_identity_attributes_links')
    def stable(f,old,directory):
        return f[:5]==old[:5] and (directory or f==old)
    def scan(path,depth):
        nonlocal total,readonly
        need(depth<=10 and len(rows)<128,'cleanup_inventory_bound')
        directory,attrs=api.shape(path)
        if path!=base:pins[path]=api.open(path,directory)
        h=pins[path];f=api.facts(h);valid(f,directory);api.assert_path(h,path)
        need(attrs==f[3] and f[:3] not in seen,'cleanup_inventory_changed');seen.add(f[:3])
        if path==base:need(directory and stable(f,created,True),'cleanup_creation_identity')
        digest=None
        if not directory:
            total+=f[5];need(f[5]<=1048576 and total<=4194304,'cleanup_byte_bound')
            if attrs&1:
                rel=path.relative_to(base).as_posix()
                need(re.fullmatch(r'repo/\.git/objects/[0-9a-f]{2}/[0-9a-f]{38}',rel) is not None,'cleanup_readonly_scope');readonly+=1
            digest=api.file_digest(h,f[5])
        rows[path]=(f,directory,digest)
        if directory:
            children=api.children(path)
            need(len({p.name.casefold() for p in children})==len(children),'cleanup_duplicate_name')
            for child in children:
                need(child.parent==path and child.name not in ('','.','..') and ':' not in child.name and '\\' not in child.name,'cleanup_child_scope');scan(child,depth+1)
        need(api.facts(h)==f,'cleanup_scan_changed')
    try:
        scan(base,0)
        # The fixed successful Git add/commit creates precisely three loose objects.
        need(readonly==3,'cleanup_expected_readonly_count')
        for path,(f,directory,digest) in rows.items():
            api.assert_path(pins[path],path);need(api.facts(pins[path])==f,'cleanup_precommit_changed')
            if directory:need(set(api.children(path))=={q for q in rows if q!=base and q.parent==path},'cleanup_precommit_tree')
        trace('temporary_cleanup_inventory_'+str(len(rows))+'_readonly_'+str(readonly))
        order=sorted(rows,key=lambda p:(-len(p.parts),str(p).casefold()))
        for path in order:
            old,directory,digest=rows[path];h=pins[path]
            api.assert_path(h,path);need(stable(api.facts(h),old,directory),'cleanup_pin_changed')
            if directory:need(not api.children(path),'cleanup_nonempty_directory')
            api.close(h);del pins[path]
            q=api.open(path,directory,delete=True,readonly=bool(old[3]&1))
            try:
                api.assert_path(q,path);need(stable(api.facts(q),old,directory),'cleanup_reopened_identity_changed')
                if directory:need(not api.children(path),'cleanup_delete_nonempty')
                else:need(api.file_digest(q,old[5])==digest and api.facts(q)==old,'cleanup_content_changed')
                if old[3]&1:
                    api.clear_readonly(q,old[3]);new=api.facts(q)
                    need(new==old[:3]+(old[3]&~1,)+old[4:],'cleanup_readonly_readback')
                api.delete(q)
            finally:api.close(q)
            need(api.absent(path),'cleanup_absence')
        need(not pins and api.absent(base),'cleanup_final_absence')
        trace('temporary_cleanup_deleted_'+str(len(rows))+'_readonly_'+str(readonly))
    finally:
        for h in reversed(tuple(pins.values())):api.close(h)


def main():
    need(os.name=='nt' and not sys.argv[1:] and all(os.environ.get(k)==v for k,v in {'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'Windows','GITHUB_RUN_ATTEMPT':'1','GITHUB_EVENT_NAME':'push'}.items()) and str(os.environ.get('GITHUB_RUN_ID','')).isdigit(),'HOSTED_FIRST_PUSH_ONLY')
    parent=P(os.environ['RUNNER_TEMP']).resolve(strict=True);root=parent/RUN
    need(not os.path.lexists(root),'FRESH_RUN_ONLY');root.mkdir(exist_ok=False)
    base=root/'synthetic-fixed';base.mkdir(exist_ok=False);api=WindowsCleanup();h=api.open(base,True)
    try:
        created=api.facts(h);api.assert_path(h,base);need(created[3]==16 and created[4]==1,'CREATED_BASE')
        canary=root/'outside-canary.txt';canary.write_bytes(b'unchanged synthetic canary')
        for name in ('repo/.git/objects/aa','repo/.git/objects/bb','repo/.git/objects/cc','home','empty'):(base/name).mkdir(parents=True,exist_ok=True)
        import ctypes as C
        k=C.WinDLL('kernel32.dll',use_last_error=True,winmode=0x800);seta=k.SetFileAttributesW;seta.argtypes=[C.c_wchar_p,C.c_uint32];seta.restype=C.c_int32
        need(seta(str(base/'repo/.git'),18)!=0,'HIDDEN_DIR')
        for i,prefix in enumerate(('aa','bb','cc')):
            p=base/'repo/.git/objects'/prefix/(str(i)*38);p.write_bytes(b'fake-object-'+bytes([i]));p.chmod(0o444);need(p.lstat().st_file_attributes==33,'READONLY_BASELINE')
        (base/'home/empty-config').write_bytes(b'');(base/'repo/fixture.txt').write_bytes(b'synthetic\n')
        expected=len(list(base.rglob('*')))+1
        pin=h;h=None;retire_owned_tree(base,api,pin,created)
        need(api.absent(base) and set(root.iterdir())=={canary} and canary.read_bytes()==b'unchanged synthetic canary','POSTCHECK')
        canary.unlink();root.rmdir();need(api.absent(root),'FRESH_ROOT_RETIRED')
        print('PROBE_RESULT '+json.dumps(dict(run=RUN,status='PASS',classification='HOSTED_EXACT_CLEANUP_API_NOT_APPCONTAINER',objects=expected,readonly=3,canary_unchanged=True,root_absent=True,git_started=False,appcontainer_started=False,core_changed=False),sort_keys=True),flush=True)
    finally:
        if h is not None:api.close(h)
if __name__=='__main__':
    try:main()
    except Exception as e:
        print('PROBE_RESULT '+json.dumps(dict(run=RUN,status='HOLD',failure=str(e) if isinstance(e,RuntimeError) else type(e).__name__,classification='HOSTED_EXACT_CLEANUP_API_NOT_APPCONTAINER'),sort_keys=True),flush=True);sys.exit(3)
