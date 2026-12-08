"""Disposable hosted Windows only. Synthetic new C: directory pair; no child, WFP, Git, VHD, or existing ACL mutation."""
import ctypes as C,os,pathlib,json,sys,re
P=C.c_void_p;D=C.c_uint32;B=C.c_int32;W=C.c_wchar_p
RUN='R03_HOSTED_NTFS_TOPLEVEL_CUSTODY_20261208_1'
def need(x,tag):
    if not x:raise RuntimeError(tag+':'+str(C.get_last_error()))
def main():
    need(os.name=='nt' and C.sizeof(P)==8 and not sys.argv[1:] and all(os.environ.get(k)==v for k,v in {'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'Windows','GITHUB_RUN_ATTEMPT':'1','GITHUB_EVENT_NAME':'push'}.items()) and str(os.environ.get('GITHUB_RUN_ID','')).isdigit(),'HOSTED_FIRST_PUSH_ONLY')
    need(C.WinDLL('shell32.dll',winmode=0x800).IsUserAnAdmin()!=0,'HOSTED_ADMIN')
    k=C.WinDLL('kernel32.dll',use_last_error=True,winmode=0x800);a=C.WinDLL('advapi32.dll',use_last_error=True,winmode=0x800);u=C.WinDLL('userenv.dll',use_last_error=True,winmode=0x800)
    def b(lib,name,args,rest=B):
        f=getattr(lib,name);f.argtypes=args;f.restype=rest;return f
    close=b(k,'CloseHandle',[P]);free=b(k,'LocalFree',[P],P)
    op=b(k,'CreateFileW',[W,D,D,P,D,D,P],P)
    cv=b(a,'ConvertStringSecurityDescriptorToSecurityDescriptorW',[W,D,C.POINTER(P),P])
    gd=b(a,'GetSecurityDescriptorDacl',[P,C.POINTER(B),C.POINTER(P),C.POINTER(B)])
    gs=b(a,'GetSecurityDescriptorSacl',[P,C.POINTER(B),C.POINTER(P),C.POINTER(B)])
    get=b(a,'GetSecurityInfo',[P,D,D,P,P,C.POINTER(P),C.POINTER(P),C.POINTER(P)],D)
    ctl=b(a,'GetSecurityDescriptorControl',[P,C.POINTER(C.c_uint16),C.POINTER(D)])
    setter=b(a,'SetSecurityInfo',[P,D,D,P,P,P,P],D)
    class SA(C.Structure):_fields_=[('length',D),('descriptor',P),('inherit',B)]
    class Info(C.Structure):_fields_=[(x,D) for x in ('attr','ctlo','cthi','atlo','athi','wtlo','wthi','serial','sizehi','sizelo','links','indexhi','indexlo')]
    create=b(k,'CreateDirectoryW',[W,C.POINTER(SA)])
    fin=b(k,'GetFinalPathNameByHandleW',[P,W,D,D],D)
    inf=b(k,'GetFileInformationByHandle',[P,C.POINTER(Info)])
    disp=b(k,'SetFileInformationByHandle',[P,C.c_int,P,D])
    def identity(h):
        i=Info();need(inf(h,C.byref(i)) and i.attr&16 and not i.attr&1024,'DIR_ID')
        return (int(i.serial),int(i.indexhi),int(i.indexlo))
    def final(h):
        v=C.create_unicode_buffer(32768);n=fin(h,v,len(v),1);need(0<n<len(v),'FINAL_PATH');return v.value
    def mount():
        v=C.create_unicode_buffer(128);need(b(k,'GetVolumeNameForVolumeMountPointW',[W,W,D])('C:\\',v,len(v)),'MOUNT')
        need(re.fullmatch(r'\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\',v.value) is not None,'GUID');return v.value
    def plain_open(path,access=0x20080):
        h=P(op(str(path),access,3,None,3,0x02200000,None));need(h.value not in (None,0,P(-1).value),'HANDLE_OPEN');return h
    def raw(p):
        need(p.value,'ACL_NULL');n=int.from_bytes(C.string_at(p,8)[2:4],'little');need(8<=n<=65535,'ACL_SIZE');return C.string_at(p,n)
    def extract(fn,sd):
        present=B();out=P();defaulted=B();need(fn(sd,C.byref(present),C.byref(out),C.byref(defaulted)) and present.value and out.value,'ACL_EXTRACT');return out
    def observed(h,label=False):
        sd=P();d=P();s=P();flags=C.c_uint16();rev=D()
        try:
            need(get(h,1,4|(16 if label else 0),None,None,C.byref(d),C.byref(s),C.byref(sd))==0,'ACL_GET')
            need(ctl(sd,C.byref(flags),C.byref(rev)),'ACL_CONTROL')
            return raw(d),raw(s) if label else None,bool(flags.value&0x1000)
        finally:
            if sd.value:free(sd)
    def converted(text):
        sd=P();need(cv(text,1,C.byref(sd),None),'SDDL');return sd
    def want(sd,label=False):return raw(extract(gd,sd)),raw(extract(gs,sd)) if label else None,True
    tok=P();sid=P()
    def sid_text(ptr):
        out=P();need(b(a,'ConvertSidToStringSidW',[P,C.POINTER(P)])(ptr,C.byref(out)),'SID_TEXT')
        try:return C.wstring_at(out)
        finally:free(out)
    try:
        need(b(a,'OpenProcessToken',[P,D,C.POINTER(P)])(b(k,'GetCurrentProcess',[],P)(),8,C.byref(tok)),'TOKEN')
        ti=b(a,'GetTokenInformation',[P,D,P,D,C.POINTER(D)]);size=D();ti(tok,1,None,0,C.byref(size));need(0<size.value<=65536,'TOKEN_SIZE')
        buf=C.create_string_buffer(size.value);need(ti(tok,1,buf,size,C.byref(size)),'TOKEN_USER');user=sid_text(P.from_buffer(buf))
        need(b(u,'DeriveAppContainerSidFromAppContainerName',[W,C.POINTER(P)],C.c_int32)('R03HostedNtfsCustody20261208',C.byref(sid))==0,'PACKAGE_SID');pkg=sid_text(sid)
    finally:
        if sid.value:b(a,'FreeSid',[P],P)(sid)
        if tok.value:close(tok)
    initial=f'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{user})'
    root_acl=initial+f'(A;;0xa0;;;{pkg})'
    scratch_acl=f'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})(A;OICI;0x1301bf;;;{pkg})S:(ML;OICI;NW;;;LW)'
    checks={};handles=[];failure=None;cleanup=None;stage='root'
    drive=pathlib.Path('C:\\');rp=drive/RUN;sp=rp/'scratch'
    def pin(path):
        h=plain_open(path);handles.append(h);return h
    def release(h):
        need(close(h),'CLOSE');handles.remove(h)
    def missing(path):
        try:path.lstat()
        except FileNotFoundError:return True
        return False
    try:
        need(b(k,'GetDriveTypeW',[W],D)('C:\\')==3,'FIXED_DRIVE')
        guid=mount();r=pin(drive);rid=identity(r);racl=observed(r);fs=C.create_unicode_buffer(64);sn=D();mc=D();fl=D()
        need(b(k,'GetVolumeInformationW',[W,W,D,C.POINTER(D),C.POINTER(D),C.POINTER(D),W,D])('C:\\',None,0,C.byref(sn),C.byref(mc),C.byref(fl),fs,len(fs)) and fs.value.upper()=='NTFS' and sn.value==rid[0],'VOLUME_NTFS')
        need(final(r).casefold()==guid.casefold() and missing(rp),'FRESH_ROOT');checks['ordinary_ntfs_root_bound']=True
        def root_same():
            need(mount().casefold()==guid.casefold() and identity(r)==rid and final(r).casefold()==guid.casefold() and observed(r)==racl,'EXISTING_ROOT_CHANGED')
        def make(path):
            root_same();need(path in (rp,sp) and missing(path),'CREATE_SCOPE')
            sd=converted(initial)
            try:
                sa=SA(C.sizeof(SA),sd,0);need(create(str(path),C.byref(sa)),'CREATE_EXPLICIT')
                h=pin(path);need(observed(h)==want(sd),'INITIAL_ACL')
                return h
            finally:free(sd)
        stage='create';hr=make(rp);ir=identity(hr);hs=make(sp);ix=identity(hs)
        need(len({rid,ir,ix})==3 and rid[0]==ir[0]==ix[0],'IDENTITIES')
        need(final(hr).casefold()==(guid+RUN).casefold() and final(hs).casefold()==(guid+RUN+'\\scratch').casefold(),'FINAL_PATHS')
        checks['protected_initial_creation']=True
        stage='acl'
        for path,h,txt,lab in ((rp,hr,root_acl,False),(sp,hs,scratch_acl,True)):
            root_same();sd=converted(txt);q=plain_open(path,0x60080|(0x80000 if lab else 0))
            try:
                need(identity(q)==identity(h) and final(q)==final(h),'ACL_ID')
                need(setter(q,1,0x80000004,None,None,extract(gd,sd),None)==0,'DACL_SET')
                if lab:need(setter(q,1,16,None,None,None,extract(gs,sd))==0,'LABEL_SET')
                need(observed(h,lab)==want(sd,lab),'ACL_BOUND_READBACK')
                independent=plain_open(path)
                try:need(identity(independent)==identity(h) and observed(independent,lab)==want(sd,lab),'INDEPENDENT_HANDLE')
                finally:need(close(independent),'INDEPENDENT_CLOSE')
            finally:
                free(sd);need(close(q),'ACL_HANDLE_CLOSE')
        checks['exact_new_acl_and_label']=True;checks['independent_handle_readback']=True
        stage='delete';need(set(rp.iterdir())=={sp} and not list(sp.iterdir()),'EMPTY_TREE')
        for path,h,ident in ((sp,hs,ix),(rp,hr,ir)):
            root_same();need(not list(path.iterdir()) and identity(h)==ident,'DELETE_SCOPE')
            wanted=final(h);release(h)
            q=plain_open(path,0x30080)
            try:
                need(identity(q)==ident and final(q)==wanted and not list(path.iterdir()),'DELETE_ID')
                flag=C.c_ubyte(1);need(disp(q,4,C.byref(flag),C.sizeof(flag)),'DELETE_HANDLE')
            finally:need(close(q),'DELETE_CLOSE')
            need(missing(path),'DELETE_ABSENCE')
        checks['exact_handle_retirement']=True;root_same();checks['existing_c_root_acl_unchanged']=True
        need(missing(rp) and missing(sp),'FINAL_ABSENCE');checks['fresh_tree_absent']=True
    except Exception as e:failure=stage+':'+(str(e) if isinstance(e,RuntimeError) else type(e).__name__)
    finally:
        for h in reversed(handles):
            if not close(h):cleanup='CLOSE_HOLD'
    required={'ordinary_ntfs_root_bound','protected_initial_creation','exact_new_acl_and_label','independent_handle_readback','exact_handle_retirement','existing_c_root_acl_unchanged','fresh_tree_absent'}
    ok=failure is None and cleanup is None and set(checks)==required and all(checks.values())
    print('PROBE_RESULT '+json.dumps({'run':RUN,'status':'PASS' if ok else 'HOLD','checks':checks,'classification':'HOSTED_NTFS_CUSTODY_NOT_EFFECTIVE_ACCESS','failure':failure,'cleanup_failure':cleanup,'appcontainer_started':False,'git_started':False,'vhd_created':False,'core_changed':False,'workspace_may_remain':not checks.get('fresh_tree_absent',False)},sort_keys=True),flush=True)
    return 0 if ok else 3
if __name__=='__main__':
    try:sys.exit(main())
    except Exception as e:
        print('PROBE_RESULT '+json.dumps({'run':RUN,'status':'HOLD','failure':str(e) if isinstance(e,RuntimeError) else type(e).__name__},sort_keys=True),flush=True);sys.exit(3)
