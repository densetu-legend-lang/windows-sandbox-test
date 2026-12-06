"""Source-only diagnostic: active Job owner loss without VHD, Storage, ACL, WFP, Git or model operations.
Separate hosted one-shot, not a replay of the consumed combined trial. No local use.
"""
import ctypes as C
import hashlib,json,os,pathlib,queue,subprocess,sys,threading,time,uuid,stat,re,traceback
P=C.c_void_p;D=C.c_uint32
APPROVED=True
RUN='R03_ACTIVE_JOB_DETACHED_OWNER_LOSS_REPAIR1_20261206_1'
class Hold(RuntimeError):pass
def need(ok,why):
    if not ok:raise Hold(why)
def permit():
    need(APPROVED is True,'SOURCE_ONLY_NOT_AUTHORIZED')
    need(os.name=='nt' and all(os.environ.get(k)==v for k,v in {'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'Windows','GITHUB_RUN_ATTEMPT':'1','GITHUB_EVENT_NAME':'push'}.items()) and str(os.environ.get('GITHUB_RUN_ID','')).isdigit(),'HOSTED_FIRST_PUSH_REQUIRED')
    need(C.WinDLL('shell32.dll',winmode=0x800).IsUserAnAdmin()!=0,'ADMIN_REQUIRED')
def sha(b):return hashlib.sha256(b).hexdigest()
def file_sha():return sha(pathlib.Path(__file__).read_bytes())
def control():
    t=pathlib.Path(os.environ['RUNNER_TEMP']);need(t.is_absolute() and t.resolve(strict=True)==t,'TEMP_CANONICAL')
    for p in (t,*t.parents):plain(p,True)
    return t/(RUN+'_'+os.environ['GITHUB_RUN_ID'])
def plain(p,dir):
    s=p.lstat();need(not(getattr(s,'st_file_attributes',0)&0x400) and (stat.S_ISDIR(s.st_mode) if dir else stat.S_ISREG(s.st_mode)),'NOT_PLAIN')
    return s

import ctypes.wintypes as W
B=C.c_int32; S=C.c_size_t; Q=C.c_int64
class Basic(C.Structure):_fields_=[('a',Q),('b',Q),('flags',D),('min',S),('max',S),('active',D),('affinity',S),('priority',D),('scheduling',D)]
class Extended(C.Structure):_fields_=[('basic',Basic),('io',C.c_uint64*6),('memory',S*4)]
class Accounting(C.Structure):_fields_=[('times',Q*4),('faults',D),('total',D),('active',D),('terminated',D)]
class Startup(C.Structure):_fields_=[('cb',D),('reserved',P),('desktop',P),('title',P),('x',D),('y',D),('xs',D),('ys',D),('xc',D),('yc',D),('fill',D),('flags',D),('show',C.c_uint16),('reserved2len',C.c_uint16),('reserved2',P),('stdin',P),('stdout',P),('stderr',P)]
class StartupEx(C.Structure):_fields_=[('startup',Startup),('attrs',P)]
class PI(C.Structure):_fields_=[('process',P),('thread',P),('pid',D),('tid',D)]

ACTIVE_MARKER='ACTIVE_CHILD_READY.bin'
ACTIVE_EXIT=73
ACTIVE_SLEEP=120
# Fixed synthetic process: exclusive marker in the new owned control directory,
# then bounded sleep. It cannot run arbitrary commands or write the VHD.
ACTIVE_CODE="import os,sys,time\np=sys.argv[1]; pending=p+'.pending'; nonce=sys.argv[2]\nif os.path.lexists(p): raise FileExistsError(p)\ndata=(nonce+':'+str(os.getpid())+'\\n').encode('ascii')\nwith open(pending,'xb') as f:\n    if f.write(data)!=len(data): raise OSError('short marker write')\n    f.flush(); os.fsync(f.fileno())\n# Windows rename refuses an existing destination. Only publish the completed marker.\nif os.path.lexists(p): raise FileExistsError(p)\nos.rename(pending,p)\ntime.sleep(120); sys.exit(73)\n"

def native_api(k,name,args,rest=B):
    f=getattr(k,name);f.argtypes=args;f.restype=rest;return f

def native_checked(ok,label):
    need(ok,label+'_WIN32_'+str(C.get_last_error()))

def process_facts(k,h):
    pid=native_api(k,'GetProcessId',[P],D)(h)
    t=[W.FILETIME() for _ in range(4)]
    native_checked(native_api(k,'GetProcessTimes',[P,*([C.POINTER(W.FILETIME)]*4)])(h,*[C.byref(x) for x in t]),'ACTIVE_PROCESS_TIMES')
    creation=(int(t[0].dwHighDateTime)<<32)|int(t[0].dwLowDateTime)
    need(pid>0 and creation>0,'ACTIVE_PROCESS_IDENTITY')
    return {'pid':int(pid),'creation_filetime':creation}

def marker_bytes(nonce,pid):
    return (nonce+':'+str(pid)+'\n').encode('ascii')

def marker_check(c,nonce,pid):
    p=c/ACTIVE_MARKER;need(not os.path.lexists(str(p)+'.pending'),'ACTIVE_MARKER_NOT_PUBLISHED');st=plain(p,False);expected=marker_bytes(nonce,pid)
    need(st.st_nlink==1 and st.st_size==len(expected) and p.read_bytes()==expected,'ACTIVE_CHILD_MARKER')
    return sha(expected)

class ActiveJob:
    def __init__(self,c):
        permit();need(C.sizeof(P)==8 and [C.sizeof(t) for t in (Basic,Extended,Accounting,Startup,StartupEx,PI)]==[64,144,48,104,112,24],'ACTIVE_JOB_ABI')
        self.c=c;self.k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True);self.job=P();self.pi=PI();self.identity=None
        self.wait=native_api(self.k,'WaitForSingleObject',[P,D],D);self.close=native_api(self.k,'CloseHandle',[P]);self.query=native_api(self.k,'QueryInformationJobObject',[P,C.c_int,P,D,P])
    def active(self):
        state=Accounting();native_checked(self.query(self.job,1,C.byref(state),C.sizeof(state),None),'ACTIVE_ACCOUNTING')
        limits=Extended();native_checked(self.query(self.job,9,C.byref(limits),C.sizeof(limits),None),'ACTIVE_LIMITS')
        member=B();native_checked(native_api(self.k,'IsProcessInJob',[P,P,C.POINTER(B)])(self.pi.process,self.job,C.byref(member)),'ACTIVE_MEMBERSHIP')
        # Preserve every old predicate; distinguish the exact failing observation.
        need(limits.basic.flags==0x2000,f'ACTIVE_JOB_FLAGS_{limits.basic.flags}')
        need(state.total==1,f'ACTIVE_JOB_TOTAL_{state.total}')
        need(state.active==1,f'ACTIVE_JOB_ACTIVE_{state.active}')
        need(member.value==1,'ACTIVE_JOB_MEMBER_MISMATCH')
        wait=self.wait(self.pi.process,0);need(wait==258,f'ACTIVE_JOB_WAIT_{wait}')
        need(process_facts(self.k,self.pi.process)==self.identity,'ACTIVE_JOB_PROCESS_ID_CHANGED')
        return True
    def start(self):
        # Created only once, unnamed, noninheritable. Child is assigned at
        # process creation, not after resuming. No Job handle escapes manager.
        need(not self.job.value and not self.pi.process,'ACTIVE_JOB_NO_REPLAY');need(not os.path.lexists(self.c/ACTIVE_MARKER) and not os.path.lexists(str(self.c/ACTIVE_MARKER)+'.pending'),'ACTIVE_MARKER_EXISTS')
        self.job=P(native_api(self.k,'CreateJobObjectW',[P,C.c_wchar_p],P)(None,None));need(self.job.value not in (None,0,P(-1).value),'ACTIVE_JOB_CREATE')
        flags=D();native_checked(native_api(self.k,'GetHandleInformation',[P,C.POINTER(D)])(self.job,C.byref(flags)),'ACTIVE_JOB_HANDLE_FLAGS');need(flags.value&1==0,'ACTIVE_JOB_INHERITABLE')
        limits=Extended();limits.basic.flags=0x2000
        native_checked(native_api(self.k,'SetInformationJobObject',[P,C.c_int,P,D])(self.job,9,C.byref(limits),C.sizeof(limits)),'ACTIVE_JOB_LIMIT')
        init=native_api(self.k,'InitializeProcThreadAttributeList',[P,D,D,C.POINTER(S)]);update=native_api(self.k,'UpdateProcThreadAttribute',[P,D,S,P,S,P,P]);delete=native_api(self.k,'DeleteProcThreadAttributeList',[P],None)
        size=S();init(None,1,0,C.byref(size));need(0<size.value<65536,'ACTIVE_ATTR_SIZE');attrs=C.create_string_buffer(size.value);native_checked(init(attrs,1,0,C.byref(size)),'ACTIVE_ATTR_INIT')
        nonce=uuid.uuid4().hex
        try:
            jobs=(P*1)(self.job.value);native_checked(update(attrs,0,0x0002000d,C.byref(jobs),C.sizeof(jobs),None,None),'ACTIVE_JOB_LIST')
            si=StartupEx();si.startup.cb=C.sizeof(si);si.attrs=C.cast(attrs,P)
            cmd=C.create_unicode_buffer(subprocess.list2cmdline([sys.executable,'-I','-B','-S','-c',ACTIVE_CODE,str(self.c/ACTIVE_MARKER),nonce]))
            system=os.environ['SystemRoot'];env=C.create_unicode_buffer('\0'.join(k+'='+v for k,v in sorted({'SystemRoot':system,'WINDIR':system,'PATH':system+'\\System32','TEMP':str(self.c),'TMP':str(self.c)}.items(),key=lambda x:x[0].upper()))+'\0\0')
            native_checked(native_api(self.k,'CreateProcessW',[C.c_wchar_p,C.c_wchar_p,P,P,B,D,P,C.c_wchar_p,C.POINTER(StartupEx),C.POINTER(PI)])(sys.executable,cmd,None,None,False,0x00080000|0x400|4|0x00000008,env,str(self.c),C.byref(si),C.byref(self.pi)),'ACTIVE_CREATE_SUSPENDED')
            self.identity=process_facts(self.k,self.pi.process);need(self.identity['pid']==self.pi.pid,'ACTIVE_PID');self.active()
            need(native_api(self.k,'ResumeThread',[P],D)(self.pi.thread)==1,'ACTIVE_RESUME_COUNT')
        finally:delete(attrs)
        deadline=time.monotonic()+8
        while not os.path.lexists(self.c/ACTIVE_MARKER):
            need(self.wait(self.pi.process,0)==258 and time.monotonic()<deadline,'ACTIVE_READY_TIMEOUT');time.sleep(.03)
        # A published marker must be complete; never retry an invalid receipt.
        digest=marker_check(self.c,nonce,self.pi.pid)
        self.active();return dict(identity=self.identity,nonce=nonce,marker_sha256=digest,kill_on_close=True,creation_time_job=True,no_inherited_handles=True,active_at_handoff=True)
    def close_on_hold(self):
        # Manager failure before deliberate loss: stop only the owned job and
        # exact created process if necessary; never detach or delete storage.
        if self.job.value:
            native_checked(self.close(self.job),'ACTIVE_JOB_CLOSE');self.job=P()
        if self.pi.process:
            if self.wait(self.pi.process,5000)!=0:
                native_checked(native_api(self.k,'TerminateProcess',[P,D])(self.pi.process,1),'ACTIVE_EXACT_CHILD_STOP')
                need(self.wait(self.pi.process,5000)==0,'ACTIVE_EXACT_CHILD_WAIT')
            native_checked(self.close(self.pi.process),'ACTIVE_PROCESS_CLOSE');self.pi.process=None
        if self.pi.thread:native_checked(self.close(self.pi.thread),'ACTIVE_THREAD_CLOSE');self.pi.thread=None

class ChildWitness:
    # No Job handle and no disk handle. Query/synchronization rights only.
    def __init__(self,c,active):
        self.k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True);self.h=P();self.active=active;self.c=c
        self.wait=native_api(self.k,'WaitForSingleObject',[P,D],D);self.close_handle=native_api(self.k,'CloseHandle',[P]);self.code=native_api(self.k,'GetExitCodeProcess',[P,C.POINTER(D)])
        try:
            self.h=P(native_api(self.k,'OpenProcess',[D,B,D],P)(0x00101000,False,active['identity']['pid']));need(self.h.value not in (None,0,P(-1).value),'WITNESS_CHILD_OPEN');self.live()
        except BaseException:self.close();raise
    def live(self):
        need(process_facts(self.k,self.h)==self.active['identity'] and self.wait(self.h,0)==258,'WITNESS_CHILD_NOT_LIVE')
        value=D();native_checked(self.code(self.h,C.byref(value)),'WITNESS_CHILD_CODE');need(value.value==259,'WITNESS_CHILD_EXITED')
        need(marker_check(self.c,self.active['nonce'],self.active['identity']['pid'])==self.active['marker_sha256'],'WITNESS_MARKER_CHANGED');return True
    def stopped(self):
        need(self.wait(self.h,8000)==0 and process_facts(self.k,self.h)==self.active['identity'],'WITNESS_CHILD_STOP_UNCONFIRMED')
        value=D();native_checked(self.code(self.h,C.byref(value)),'WITNESS_CHILD_EXIT_CODE');need(value.value not in (ACTIVE_EXIT,259,0),'WITNESS_NATURAL_OR_UNKNOWN_EXIT');return value.value
    def close(self):
        if self.h.value:native_checked(self.close_handle(self.h),'WITNESS_CLOSE');self.h=P()

# Only protocol frames on manager stdout. No free-form exception messages or paths in public logs.
MAX_FRAME=4096
MAX_STDERR=16384
def error_receipt(e,stage):
    frames=traceback.extract_tb(e.__traceback__)
    loc=[{'function':f.name,'line':f.lineno} for f in frames if pathlib.Path(f.filename).name==pathlib.Path(__file__).name][-8:]
    code=str(e) if type(e) is Hold and re.fullmatch('[A-Z0-9_]{1,128}',str(e)) else None
    return {'stage':stage,'type':type(e).__name__,'code':code,'frames':loc,'winerror':getattr(e,'winerror',None) if type(getattr(e,'winerror',None)) is int else None}
def frame(kind,**fields):
    return dict(protocol='R03_ROLE_V1',kind=kind,run=RUN,role='manager',pid=os.getpid(),source=file_sha(),**fields)
def emit(obj):
    b=(json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True)+'\n').encode('ascii')
    need(len(b)<MAX_FRAME,'FRAME_TOO_LARGE');sys.stdout.buffer.write(b);sys.stdout.buffer.flush()
def validate_active(a,pid):
    need(type(a) is dict and set(a)=={'identity','nonce','marker_sha256','kill_on_close','creation_time_job','no_inherited_handles','active_at_handoff'},'ACTIVE_SCHEMA')
    i=a['identity'];need(type(i) is dict and set(i)=={'pid','creation_filetime'} and all(type(x) is int and x>0 for x in i.values()) and i['pid']!=pid,'ACTIVE_ID')
    need(type(a['nonce']) is str and re.fullmatch('[0-9a-f]{32}',a['nonce']) is not None,'ACTIVE_NONCE')
    need(a['marker_sha256']==sha(marker_bytes(a['nonce'],i['pid'])) and all(a[k] is True for k in ('kill_on_close','creation_time_job','no_inherited_handles','active_at_handoff')),'ACTIVE_EVIDENCE')
def decode_frame(b,pid,source):
    need(type(b) is bytes and b.endswith(b'\n') and 0<len(b)<MAX_FRAME,'FRAME_BOUNDS')
    try:
        def unique(pairs):
            r={}
            for k,v in pairs:
                need(k not in r,'FRAME_DUPLICATE_KEY');r[k]=v
            return r
        o=json.loads(b,object_pairs_hook=unique)
    except (ValueError,UnicodeError):raise Hold('FRAME_INVALID_JSON') from None
    common={'protocol','kind','run','role','pid','source'}
    need(type(o) is dict and o.get('protocol')=='R03_ROLE_V1' and o.get('run')==RUN and o.get('role')=='manager' and type(o.get('pid')) is int and o['pid']==pid and o.get('source')==source,'FRAME_BINDING')
    if o.get('kind')=='READY':
        need(set(o)==common|{'active'},'READY_SCHEMA');validate_active(o['active'],pid)
    elif o.get('kind')=='HOLD':
        need(set(o)==common|{'error','cleanup_error'},'HOLD_SCHEMA')
        for err in (o['error'],o['cleanup_error']):
            if err is None:continue
            need(type(err) is dict and set(err)=={'stage','type','code','frames','winerror'},'ERROR_SCHEMA')
            need(all(type(err[k]) is str and re.fullmatch('[A-Za-z0-9_]{1,128}',err[k]) for k in ('stage','type')),'ERROR_LABEL')
            need(err['code'] is None or (type(err['code']) is str and re.fullmatch('[A-Z0-9_]{1,128}',err['code'])),'ERROR_CODE')
            need(err['winerror'] is None or type(err['winerror']) is int,'ERROR_WINERROR')
            need(type(err['frames']) is list and len(err['frames'])<=8 and all(type(f) is dict and set(f)=={'function','line'} and type(f['function']) is str and re.fullmatch('[A-Za-z0-9_<>]{1,128}',f['function']) and type(f['line']) is int and f['line']>0 for f in err['frames']),'ERROR_FRAMES')
        need(o['error'] is not None,'ERROR_REQUIRED')
    else:raise Hold('FRAME_KIND')
    return o
class Drain:
    def __init__(self,stream,limit):
        self.stream=stream;self.limit=limit;self.total=0;self.digest=hashlib.sha256();self.prefix=bytearray();self.error=False;self.done=threading.Event()
        self.thread=threading.Thread(target=self.read,daemon=True);self.thread.start()
    def read(self):
        try:
            while True:
                b=self.stream.read(1024)
                if not b:break
                self.total+=len(b);self.digest.update(b);self.prefix.extend(b[:max(0,self.limit-len(self.prefix))])
        except Exception:self.error=True
        finally:self.done.set()
    def receipt(self):
        # No raw text in public logs; only bounded capture metadata, hashes, and completion state.
        need(self.done.wait(2),'DRAIN_EOF_UNCONFIRMED')
        return dict(bytes=self.total,sha256=self.digest.hexdigest(),prefix_sha256=sha(bytes(self.prefix)),truncated=self.total>self.limit,read_error=self.error)
def manager():
    stage='permit';active_job=None;error=cleanup=None;published=False
    try:
        permit();stage='control';c=control();plain(c,True)
        need(list(c.iterdir())==[c/'CLAIM.json'],'CONTROL_NOT_FRESH')
        claim=json.loads((c/'CLAIM.json').read_bytes());need(claim=={'run':RUN,'source':file_sha(),'parent':os.getppid()},'CLAIM_BINDING')
        stage='active_job_init';active_job=ActiveJob(c)
        stage='active_job_start';active=active_job.start();active_job.active()
        stage='ready';emit(frame('READY',active=active));published=True
        stage='hold_for_injection';sys.stdin.buffer.read(1);raise Hold('MANAGER_PIPE_ENDED')
    except Exception as e:error=error_receipt(e,stage)
    finally:
        if active_job is not None:
            try:active_job.close_on_hold()
            except Exception as e:cleanup=error_receipt(e,'active_job_cleanup')
    # A terminal report after READY is never a second READY. Parent does not treat it as success.
    emit(frame('HOLD',error=error,cleanup_error=cleanup));return 3

def run():
    permit();c=control();need(not os.path.lexists(c),'EXISTING_CONTROL_NO_REPLAY');c.mkdir(exist_ok=False)
    with (c/'CLAIM.json').open('x',encoding='ascii') as f:json.dump({'run':RUN,'source':file_sha(),'parent':os.getpid()},f);f.flush();os.fsync(f.fileno())
    p=witness=drain=None;stage='spawn';error=cleanup=remote=stderr=None;checks={};exit_code=None;raw_frame=None
    try:
        # Use the prior synthetic runner environment, no additional credentials or policy changes.
        env={k:os.environ[k] for k in ('SystemRoot','WINDIR','TEMP','TMP','USERPROFILE','LOCALAPPDATA','APPDATA','ProgramFiles','ProgramData','SystemDrive','COMPUTERNAME','USERNAME','USERDOMAIN','HOMEDRIVE','HOMEPATH','PSModulePath','RUNNER_TEMP','GITHUB_ACTIONS','RUNNER_ENVIRONMENT','RUNNER_OS','GITHUB_RUN_ATTEMPT','GITHUB_EVENT_NAME','GITHUB_RUN_ID') if k in os.environ}
        env['PATH']=str(pathlib.Path(os.environ['SystemRoot'])/'System32')
        p=subprocess.Popen([sys.executable,'-I','-B',str(pathlib.Path(__file__).resolve()),'--manager'],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,close_fds=True,creationflags=0x8)
        drain=Drain(p.stderr,MAX_STDERR);q=queue.Queue(1)
        def reader():
            try:q.put(p.stdout.readline(MAX_FRAME))
            except Exception:q.put(None)
        threading.Thread(target=reader,daemon=True).start();stage='receive'
        try:b=q.get(timeout=25)
        except queue.Empty:raise Hold('FRAME_TIMEOUT') from None
        if isinstance(b,bytes):raw_frame={'bytes':len(b),'sha256':sha(b)}
        o=decode_frame(b,p.pid,file_sha())
        if o['kind']=='HOLD':
            remote={'error':o['error'],'cleanup_error':o['cleanup_error']};raise Hold('REMOTE_MANAGER_HOLD')
        need(p.poll() is None,'MANAGER_NOT_LIVE');checks['typed_ready']=True
        stage='witness';witness=ChildWitness(c,o['active']);need(witness.live() and p.poll() is None,'ACTIVE_BEFORE_LOSS');checks['child_live_before_loss']=True
        stage='owner_loss';started=time.monotonic();p.kill();p.wait(timeout=8);need(p.returncode==1,'OWNER_STOP_UNCONFIRMED');checks['owner_signaled']=True
        stage='child_stop';exit_code=witness.stopped();need(time.monotonic()-started<20,'STOP_TIME_BOUND');checks['child_signaled_after_loss']=True
    except Exception as e:error=error_receipt(e,stage)
    finally:
        if witness is not None:
            try:witness.close()
            except Exception as e:cleanup=error_receipt(e,'witness_close')
        if p is not None:
            try:
                if p.poll() is None:
                    # For a structured terminal HOLD, give normal cleanup/exit a bounded opportunity.
                    if remote is not None:p.wait(timeout=3)
                    else:p.kill();p.wait(timeout=8)
                if drain is not None:stderr=drain.receipt();need(not stderr['read_error'] and not stderr['truncated'],'STDERR_INCOMPLETE')
            except Exception as e:
                cleanup=cleanup or error_receipt(e,'manager_cleanup')
                if p.poll() is None:
                    try:p.kill();p.wait(timeout=8)
                    except Exception:pass
            finally:
                for f in (p.stdin,p.stdout,p.stderr):
                    if f is not None:
                        try:f.close()
                        except Exception as e:cleanup=cleanup or error_receipt(e,'stream_close')
    ok=error is None and cleanup is None and set(checks)=={'typed_ready','child_live_before_loss','owner_signaled','child_signaled_after_loss'} and all(checks.values())
    return dict(status='PASS' if ok else 'HOLD',run=RUN,classification='HOSTED_ACTIVE_JOB_ONLY_DIAGNOSTIC_NOT_VOLUME_JOIN',checks=checks,error=error,remote_hold=remote,cleanup_error=cleanup,frame_receipt=raw_frame,stderr_receipt=stderr,manager_exit=p.returncode if p is not None else None,child_exit_code=exit_code,storage_changed=False,core_changed=False,volume_join_proven=False,local_pc_proven=False,formal_review=False)
if __name__=='__main__':
    try:
        if sys.argv[1:]==['--manager']:sys.exit(manager())
        need(not sys.argv[1:],'ARGUMENTS_FORBIDDEN');r=run();print('PROBE_RESULT '+json.dumps(r,sort_keys=True),flush=True);sys.exit(0 if r['status']=='PASS' else 3)
    except Exception as e:
        print('PROBE_RESULT '+json.dumps({'run':RUN,'status':'HOLD','error':error_receipt(e,'entry')},sort_keys=True),flush=True);sys.exit(3)
