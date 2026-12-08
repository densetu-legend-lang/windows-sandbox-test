"""Hosted only: inspect a temporary reduced token. No child launch or storage."""
import ctypes as C,os,sys,json
P=C.c_void_p;D=C.c_uint32;B=C.c_int32
RUN='R03_HOSTED_REDUCED_TOKEN_ELIGIBILITY_20261208_1'
def need(x,tag):
    if not x:raise RuntimeError(tag+'_'+str(C.get_last_error()))
def main():
    need(os.name=='nt' and all(os.environ.get(k)==v for k,v in {'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'Windows','GITHUB_RUN_ATTEMPT':'1','GITHUB_EVENT_NAME':'push'}.items()),'HOSTED_FIRST_PUSH_ONLY')
    k=C.WinDLL('kernel32.dll',use_last_error=True,winmode=0x800);a=C.WinDLL('advapi32.dll',use_last_error=True,winmode=0x800)
    def bind(lib,name,args,rest=B):
        f=getattr(lib,name);f.argtypes=args;f.restype=rest;return f
    op=bind(a,'OpenProcessToken',[P,D,C.POINTER(P)]);info=bind(a,'GetTokenInformation',[P,D,P,D,C.POINTER(D)])
    curr=bind(k,'GetCurrentProcess',[],P);close=bind(k,'CloseHandle',[P])
    free=bind(k,'LocalFree',[P],P);sid=bind(a,'ConvertStringSidToSidW',[C.c_wchar_p,C.POINTER(P)])
    class SIDATTR(C.Structure):_fields_=[('sid',P),('attr',D)]
    restrict=bind(a,'CreateRestrictedToken',[P,D,D,C.POINTER(SIDATTR),D,P,D,C.POINTER(SIDATTR),C.POINTER(P)])
    def num(t,kind):
        x=D();sz=D();need(info(t,kind,C.byref(x),C.sizeof(x),C.byref(sz)) and sz.value==4,'TOKEN_INFO_'+str(kind));return x.value
    def facts(t):
        return {name:num(t,kind) for name,kind in [('elevated',20),('elevation_type',18),('primary',8),('appcontainer',29),('ui_access',26)]}
    original=P();limited=P();admins=P();report={}
    try:
        need(op(curr(),0x0008|0x0002,C.byref(original)),'PARENT_QUERY_DUPLICATE')
        before=facts(original);report['parent']=before
        need(before['elevated']==1 and before['primary']==1 and before['appcontainer']==0,'PARENT_EXPECTATION')
        need(sid('S-1-5-32-544',C.byref(admins)),'ADMIN_GROUP_SID')
        disabled=SIDATTR(admins,0)
        # Documented DISABLE_MAX_PRIVILEGE and explicit admin group deny-only.
        # No SetTokenInformation, account creation, adjustment, or child launch.
        C.set_last_error(0);ok=restrict(original,1,1,C.byref(disabled),0,None,0,None,C.byref(limited))
        if not ok:
            report['create_error']=C.get_last_error();report['eligible']=False
        else:
            reduced=facts(limited);report['reduced']=reduced
            report['eligible']=reduced['elevated']==0 and reduced['primary']==1 and reduced['appcontainer']==0 and reduced['ui_access']==0
        need(facts(original)==before,'PARENT_TOKEN_CHANGED')
        report['parent_unchanged']=True
    finally:
        if limited.value:need(close(limited),'REDUCED_CLOSE')
        if admins.value:free(admins)
        if original.value:need(close(original),'PARENT_CLOSE')
    print('PROBE_RESULT '+json.dumps({'run':RUN,'status':'PASS','classification':'TOKEN_REDUCTION_OBSERVATION_NOT_CHILD_ACCESS','facts':report,'child_started':False,'vhd_created':False,'core_changed':False},sort_keys=True),flush=True)
if __name__=='__main__':
    try:main()
    except Exception as e:
        print('PROBE_RESULT '+json.dumps({'run':RUN,'status':'HOLD','failure':str(e)[:120],'core_changed':False},sort_keys=True),flush=True);sys.exit(3)
