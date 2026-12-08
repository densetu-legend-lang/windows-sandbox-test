"""Hosted synthetic directory creation only; no VHD, core, provider or local PC."""
import ctypes as C, os, pathlib, tempfile, json, sys
RUN='R03_HOSTED_EXPLICIT_CREATE_ACL_20261208_1'
P=C.c_void_p; D=C.c_uint32; B=C.c_int32; W=C.c_wchar_p

def need(v,s):
    if not v: raise RuntimeError(s)

def main():
    need(os.name=='nt' and all(os.environ.get(k)==v for k,v in {'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'Windows','GITHUB_RUN_ATTEMPT':'1','GITHUB_EVENT_NAME':'push'}.items()),'HOSTED_FIRST_PUSH_ONLY')
    k=C.WinDLL('kernel32.dll',use_last_error=True,winmode=0x800); a=C.WinDLL('advapi32.dll',use_last_error=True,winmode=0x800)
    def bind(lib,name,args,rest):
        f=getattr(lib,name);f.argtypes=args;f.restype=rest;return f
    close=bind(k,'CloseHandle',[P],B); free=bind(k,'LocalFree',[P],P)
    current=bind(k,'GetCurrentProcess',[],P); token=bind(a,'OpenProcessToken',[P,D,C.POINTER(P)],B); info=bind(a,'GetTokenInformation',[P,D,P,D,C.POINTER(D)],B); sidstr=bind(a,'ConvertSidToStringSidW',[P,C.POINTER(W)],B)
    cv=bind(a,'ConvertStringSecurityDescriptorToSecurityDescriptorW',[W,D,C.POINTER(P),P],B)
    get=bind(a,'GetSecurityInfo',[P,D,D,P,P,C.POINTER(P),P,C.POINTER(P)],D)
    dacl=bind(a,'GetSecurityDescriptorDacl',[P,C.POINTER(B),C.POINTER(P),C.POINTER(B)],B)
    control=bind(a,'GetSecurityDescriptorControl',[P,C.POINTER(C.c_uint16),C.POINTER(D)],B)
    op=bind(k,'CreateFileW',[W,D,D,P,D,D,P],P)
    class SA(C.Structure):
        _fields_=[('length',D),('descriptor',P),('inherit',B)]
    create=bind(k,'CreateDirectoryW',[W,C.POINTER(SA)],B)
    t=P();s=W();need(token(current(),8,C.byref(t)),'TOKEN')
    try:
        size=D();info(t,1,None,0,C.byref(size));need(0<size.value<=65536,'TOKEN_SIZE');buf=C.create_string_buffer(size.value);need(info(t,1,buf,size,C.byref(size)),'TOKEN_USER');need(sidstr(P.from_buffer(buf),C.byref(s)),'SID');user=s.value
    finally:
        if s:free(C.cast(s,P))
        close(t)
    import re
    need(re.fullmatch(r'S-1-5-21-(?:[0-9]+-){3}[0-9]+',user) is not None,'USER_SID')
    base=pathlib.Path(os.environ['RUNNER_TEMP']);need(base.is_absolute() and base.resolve(strict=True)==base,'TEMP_SCOPE')
    for q in (base,*base.parents):need(q.is_dir() and not getattr(q.lstat(),'st_file_attributes',0)&1024,'REPARSE')
    root=pathlib.Path(tempfile.mkdtemp(prefix=RUN+'_',dir=base));need(root.parent==base,'ROOT_SCOPE')
    def aclbytes(p):
        n=int.from_bytes(C.string_at(p,8)[2:4],'little');need(8<=n<=65535,'ACL_SIZE');return C.string_at(p,n)
    def make(path,text):
        need(root in path.parents and not os.path.lexists(path),'FRESH_SCOPE');sd=P();need(cv(text,1,C.byref(sd),None),'SDDL')
        try:
            sa=SA(C.sizeof(SA),sd,0);need(create(str(path),C.byref(sa)), 'CREATE_'+str(C.get_last_error()))
        finally:free(sd)
    def verify(path,text):
        expected=P();actual=P();observed=P();want=P();present=B();default=B();flags=C.c_uint16();rev=D()
        h=op(str(path),0x20080,3,None,3,0x02200000,None);need(h not in (None,0,P(-1).value),'OPEN_'+str(C.get_last_error()))
        try:
            need(cv(text,1,C.byref(expected),None),'EXPECTED_SD');need(dacl(expected,C.byref(present),C.byref(want),C.byref(default)) and present.value and want.value,'EXPECTED_ACL')
            need(get(h,1,4,None,None,C.byref(actual),None,C.byref(observed))==0,'READBACK');need(control(observed,C.byref(flags),C.byref(rev)) and flags.value&0x1000,'PROTECTED');need(actual.value and aclbytes(actual)==aclbytes(want),'DACL_DIFF')
        finally:
            if expected.value:free(expected)
            if observed.value:free(observed)
            close(h)
    initial=f'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{user})'
    inherited=f'D:P(D;OICIIO;0x20080;;;BA)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{user})'
    parent=root/'parent';make(parent,inherited);verify(parent,inherited)
    run=parent/'run';make(run,initial);verify(run,initial)
    scratch=run/'scratch';make(scratch,initial);verify(scratch,initial)
    need(list(run.iterdir())==[scratch] and not list(scratch.iterdir()),'SYNTHETIC_TREE')
    print('PROBE_RESULT '+json.dumps({'run':RUN,'status':'PASS','checks':{'parent_protected_inheritable_deny':True,'explicit_run_acl':True,'explicit_scratch_acl':True,'readable_empty_tree':True},'native_pc_proven':False,'vhd_created':False,'core_changed':False,'provider_started':False,'privilege_adjusted':False,'runner_cleanup_only':True},sort_keys=True),flush=True)

if __name__=='__main__':
    try:main()
    except Exception as e:print('PROBE_RESULT '+json.dumps({'run':RUN,'status':'HOLD','failure':str(e)[:120],'core_changed':False},sort_keys=True),flush=True);sys.exit(3)
