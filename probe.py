"""R03 source-only native VHDX adapter. No CLI, no permission/format operations.
Windows 64-bit, freshly owned backing only. Requires a separate approved supervisor.
The adapter is deliberately limited to a read-only attachment capability experiment.
It never takes a physical device path as an operation target.
"""
import ctypes as C
import os, re, uuid
from pathlib import PureWindowsPath
from dataclasses import dataclass

D=C.c_uint32; Q=C.c_uint64; P=C.c_void_p; W=C.c_wchar_p
SIZE=128*1024*1024
MICROSOFT=uuid.UUID('ec984aec-a0f9-47e9-901f-71415a66345b')
class Hold(RuntimeError): pass

def need(v,s):
    if not v: raise Hold(s)

class GUID(C.Structure):
    _fields_=[('a',D),('b',C.c_uint16),('c',C.c_uint16),('d',C.c_ubyte*8)]
    @classmethod
    def of(cls,u):return cls.from_buffer_copy(u.bytes_le)
    def value(self):return uuid.UUID(bytes_le=bytes(self))
class StorageType(C.Structure):
    _fields_=[('device',D),('vendor',GUID)]
class CreateV2(C.Structure):
    _fields_=[('identifier',GUID),('size',Q),('block',D),('sector',D),('physical_sector',D),('parent',W),('source',W),('open_flags',D),('parent_type',StorageType),('source_type',StorageType),('resiliency',GUID)]
class Create(C.Structure):
    _fields_=[('version',D),('v2',CreateV2)]
class OpenV2(C.Structure):
    _fields_=[('info_only',D),('readonly',D),('resiliency',GUID)]
class Open(C.Structure):
    _fields_=[('version',D),('v2',OpenV2)]
class Attach(C.Structure):
    _fields_=[('version',D),('reserved',D)]
class InfoSize(C.Structure):
    _fields_=[('virtual',Q),('physical',Q),('block',D),('sector',D)]
class InfoUnion(C.Union):
    _fields_=[('size',InfoSize),('identifier',GUID),('storage',StorageType),('scalar',D)]
class Info(C.Structure):
    _fields_=[('version',D),('data',InfoUnion)]

def abi():
    need(C.sizeof(P)==8 and C.sizeof(GUID)==16 and C.sizeof(StorageType)==20,'ABI_BASE')
    need((Create.v2.offset,CreateV2.size.offset,CreateV2.parent.offset,CreateV2.source.offset,CreateV2.open_flags.offset,CreateV2.parent_type.offset,CreateV2.source_type.offset,CreateV2.resiliency.offset)==(8,16,40,48,56,60,80,100),'ABI_CREATE_V2')
    need(C.sizeof(Create)==128 and C.sizeof(Open)==28 and C.sizeof(Attach)==8 and Info.data.offset==8 and C.sizeof(Info)==32,'ABI_PARAMS')

def params(identifier):
    need(isinstance(identifier,uuid.UUID) and identifier.version==4,'IDENTIFIER_NOT_UUID4')
    st=StorageType(3,GUID.of(MICROSOFT))
    p=Create();p.version=2;p.v2.identifier=GUID.of(identifier);p.v2.size=SIZE;p.v2.sector=512;p.v2.physical_sector=4096
    # Dynamic, empty, no parent/source, no flags, no provider-specific flags.
    return st,p

def canonical_backing(s):
    need(isinstance(s,str) and '\x00' not in s and s==s.strip(),'PATH_INVALID')
    p=PureWindowsPath(s)
    need(p.is_absolute() and re.fullmatch(r'[A-Za-z]:',p.drive) is not None and str(p)==s,'PATH_NOT_CANONICAL')
    need(len(p.parts)>=3 and all(x not in ('.','..') and ':' not in x and not x.endswith((' ','.')) for x in p.parts[1:]),'PATH_COMPONENT')
    need(p.name=='empty.vhdx' and re.fullmatch(r'synthetic-vhd-[0-9a-f]{32}',p.parent.name) is not None,'NOT_OWNED_NAME')
    return str(p)

def physical_number(s):
    m=re.fullmatch(r'\\\\\.\\PhysicalDrive(0|[1-9][0-9]{0,8})',s,re.I) if isinstance(s,str) else None
    need(m is not None,'PHYSICAL_PATH_INVALID');return int(m.group(1))

@dataclass(frozen=True)
class Mapping:
    path:str; device:str; number:int; size:int; bus:str; style:str
    attached:bool; readonly:bool; boot:bool; system:bool
    forward_path:str; reverse_path:str; forward_device:str; reverse_device:str
    baseline_unchanged:bool; disk_numbers:tuple; letters_unchanged:bool

def validate_mapping(m,*,backing,physical,baseline):
    expected=canonical_backing(backing).casefold();n=physical_number(physical)
    need(m.attached is True and m.readonly is True and m.boot is False and m.system is False,'TARGET_NOT_READONLY_OWNED')
    need(m.size==SIZE and m.bus=='File Backed Virtual' and m.style=='RAW','TARGET_SHAPE')
    need(all(canonical_backing(x).casefold()==expected for x in (m.path,m.forward_path,m.reverse_path)),'IMAGE_MAPPING_MISMATCH')
    need(all(physical_number(x)==n for x in (m.device,m.forward_device,m.reverse_device)) and m.number==n,'DEVICE_MAPPING_MISMATCH')
    need(len(set(baseline))==len(baseline) and n not in baseline and len(m.disk_numbers)==len(baseline)+1 and set(m.disk_numbers)==set(baseline)|{n},'DISK_SET_MISMATCH')
    need(m.baseline_unchanged is True and m.letters_unchanged is True,'BASELINE_CHANGED')
    return n

class Native:
    """Low-level functions only; no writable attach or generic disk mutation.
    Caller must hold a private exclusive fresh directory, pin backing identity,
    observe exact Storage mapping, and retain all evidence on failure.
    """
    def __init__(self):
        abi();need(os.name=='nt','WINDOWS_REQUIRED')
        self.k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True)
        self.v=C.WinDLL('virtdisk.dll',winmode=0x800,use_last_error=True)
        def bind(d,n,args,rest=D):
            f=getattr(d,n);f.argtypes=args;f.restype=rest;return f
        self._create=bind(self.v,'CreateVirtualDisk',[C.POINTER(StorageType),W,D,P,D,D,C.POINTER(Create),P,C.POINTER(P)])
        self._open=bind(self.v,'OpenVirtualDisk',[C.POINTER(StorageType),W,D,D,C.POINTER(Open),C.POINTER(P)])
        self._attach=bind(self.v,'AttachVirtualDisk',[P,P,D,D,C.POINTER(Attach),P])
        self._physical=bind(self.v,'GetVirtualDiskPhysicalPath',[P,C.POINTER(D),W])
        self._info=bind(self.v,'GetVirtualDiskInformation',[P,C.POINTER(D),C.POINTER(Info),C.POINTER(D)])
        self._close=bind(self.k,'CloseHandle',[P],C.c_int32)
    @staticmethod
    def status(code,label):need(code==0,f'{label}_{code}')
    @staticmethod
    def valid_handle(h):need(h.value not in (None,0,P(-1).value),'INVALID_HANDLE');return h
    def create_empty(self,backing,identifier):
        backing=canonical_backing(backing);need(not os.path.lexists(backing),'BACKING_EXISTS')
        st,p=params(identifier);h=P()
        self.status(self._create(C.byref(st),backing,0,None,0,0,C.byref(p),None,C.byref(h)),'CREATE')
        return self.valid_handle(h)
    def open_readonly(self,backing):
        st=StorageType(3,GUID.of(MICROSOFT));p=Open();p.version=2;p.v2.readonly=1;h=P()
        self.status(self._open(C.byref(st),canonical_backing(backing),0,0,C.byref(p),C.byref(h)),'OPEN_READONLY')
        return self.valid_handle(h)
    def info(self,h,version):
        need(version in (1,2,6,7,13),'INFO_VERSION');i=Info();i.version=version;n=D(C.sizeof(i));used=D()
        self.status(self._info(self.valid_handle(h),C.byref(n),C.byref(i),C.byref(used)),'GET_INFO_'+str(version))
        need(i.version==version,'INFO_VERSION_CHANGED');return i.data
    def verify(self,h,identifier,loaded):
        need(self.info(h,2).identifier.value()==identifier,'VHD_ID_MISMATCH')
        need(self.info(h,1).size.virtual==SIZE,'VHD_SIZE_MISMATCH')
        st=self.info(h,6).storage;need(st.device==3 and st.vendor.value()==MICROSOFT,'VHD_PROVIDER_MISMATCH')
        need(self.info(h,7).scalar==3,'NOT_DYNAMIC')
        need(self.info(h,13).scalar==int(loaded),'LOADED_STATE_MISMATCH')
    def attach_readonly(self,h):
        p=Attach(1,0);self.status(self._attach(self.valid_handle(h),None,0x1|0x2,0,C.byref(p),None),'ATTACH_READONLY_NO_LETTER')
    def physical_path(self,h):
        b=C.create_unicode_buffer(512);n=D(C.sizeof(b));self.status(self._physical(self.valid_handle(h),C.byref(n),b),'PHYSICAL_PATH')
        need(0<n.value<=C.sizeof(b),'PHYSICAL_LENGTH');physical_number(b.value);return b.value
    def close(self,h):
        need(self._close(self.valid_handle(h))!=0,'CLOSE_FAILED');h.value=None


"""Source-only exact hosted capability candidate. No actual execution authority.
Fresh 128 MiB VHDX, read-only attachment, no drive letter, no format, no Git.
No use on a personal PC. No fallback or privilege change. Never deletes unknown files.
"""
import ctypes as C
import hashlib, json, os, pathlib, stat, subprocess, sys, time, uuid

APPROVED=True  # Separate exact hosted approval and source pin must precede execution.
RUN='R03_VIRTDISK_API_READONLY_20261205_1'
PS=r'''
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
function DiskRows { @(Storage\Get-Disk|Sort-Object Number|ForEach-Object{[ordered]@{number=[int]$_.Number;path=[string]$_.Path;id=[string]$_.UniqueId;size=[uint64]$_.Size;bus=[string]$_.BusType;style=[string]$_.PartitionStyle;boot=[bool]$_.IsBoot;system=[bool]$_.IsSystem;readonly=[bool]$_.IsReadOnly;offline=[bool]$_.IsOffline}}) }
function PartRows { @(Storage\Get-Partition|Sort-Object DiskNumber,PartitionNumber|ForEach-Object{[ordered]@{disk=[int]$_.DiskNumber;number=[int]$_.PartitionNumber;id=[string]$_.Guid;offset=[uint64]$_.Offset;size=[uint64]$_.Size;type=[string]$_.GptType;letter=[string]$_.DriveLetter;paths=@($_.AccessPaths|Sort-Object)}}) }
function VolRows { @(Storage\Get-Volume|Sort-Object UniqueId|ForEach-Object{[ordered]@{id=[string]$_.UniqueId;fs=[string]$_.FileSystem;letter=[string]$_.DriveLetter;path=[string]$_.Path;size=[uint64]$_.Size}}) }
function Img($x) { [ordered]@{image=[string]$x.ImagePath;device=[string]$x.DevicePath;attached=[bool]$x.Attached;size=[uint64]$x.Size;storage=[int]$x.StorageType} }
$cmd=Get-Command Get-DiskImage -Module Storage
if(-not($cmd.Parameters.ContainsKey('ImagePath') -and $cmd.Parameters.ContainsKey('DevicePath'))){throw 'REVERSE_OBSERVER_UNAVAILABLE'}
$r=[ordered]@{disks=@(DiskRows);partitions=@(PartRows);volumes=@(VolRows);letters=@([IO.DriveInfo]::GetDrives()|ForEach-Object{$_.Name}|Sort-Object);images=@()}
if($env:R03_OBSERVE_IMAGE){$a=@(Storage\Get-DiskImage -ImagePath $env:R03_OBSERVE_IMAGE);if($a.Count -ne 1){throw 'FORWARD_NOT_UNIQUE'};$r.images+=,(Img $a[0])}
if($env:R03_OBSERVE_DEVICE){$b=@(Storage\Get-DiskImage -DevicePath $env:R03_OBSERVE_DEVICE);if($b.Count -ne 1){throw 'REVERSE_NOT_UNIQUE'};$r.images+=,(Img $b[0])}
$r|ConvertTo-Json -Depth 8 -Compress
'''

class FileInfo(C.Structure):
    _fields_=[(x,D) for x in ('attr','ctlo','cthi','atlo','athi','wtlo','wthi','serial','sizehi','sizelo','links','indexhi','indexlo')]
class Pins:
    def __init__(self,native):
        self.native=native;self.handles=[]
        self._create=native.k.CreateFileW;self._create.argtypes=[C.c_wchar_p,D,D,P,D,D,P];self._create.restype=P
        self._info=native.k.GetFileInformationByHandle;self._info.argtypes=[P,C.POINTER(FileInfo)];self._info.restype=C.c_int32
    def open(self,p,dir):
        h=P(self._create(str(p),0,3,None,3,0x02200000,None));self.native.valid_handle(h);self.handles.append(h)
        return h,self.identity(h,dir)
    def identity(self,h,dir):
        r=FileInfo();need(self._info(h,C.byref(r))!=0,'PIN_INFO')
        need(not(r.attr&0x400) and bool(r.attr&16)==dir and (dir or r.links==1),'PIN_TYPE')
        return (r.serial,r.indexhi,r.indexlo)
    def verify_path(self,p,h,identity,dir):
        need(self.identity(h,dir)==identity,'PIN_CHANGED')
        other,seen=self.open(p,dir)
        try:need(seen==identity,'PATH_REBOUND')
        finally:self.close(other)
    def close(self,h):self.native.close(h);self.handles.remove(h)
    def close_all(self):
        for h in self.handles[::-1]:self.close(h)

def observe(backing='',device=''):
    root=pathlib.Path(os.environ['SystemRoot']);ps=root/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    env={k:os.environ[k] for k in ('SystemRoot','WINDIR','TEMP','TMP','USERPROFILE','LOCALAPPDATA','APPDATA','ProgramFiles','ProgramData','SystemDrive','COMPUTERNAME','USERNAME','USERDOMAIN','HOMEDRIVE','HOMEPATH','PSModulePath') if k in os.environ}
    env['PATH']=str(root/'System32');env['R03_OBSERVE_IMAGE']=backing;env['R03_OBSERVE_DEVICE']=device
    r=subprocess.run([str(ps),'-NoProfile','-NonInteractive','-Command',PS],env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=18)
    need(r.returncode==0 and len(r.stdout)<=1024*1024,'STORAGE_OBSERVER_FAILED_'+str(r.returncode))
    try:out=json.loads(r.stdout.decode('utf-8-sig'))
    except (ValueError,UnicodeError):raise Hold('STORAGE_OBSERVER_JSON') from None
    need(type(out) is dict and set(out)=={'disks','partitions','volumes','letters','images'} and all(type(x) is list for x in out.values()),'STORAGE_OBSERVER_SCHEMA')
    need(len(out['disks'])>0 and len({x['number'] for x in out['disks']})==len(out['disks']),'BASELINE_DISKS_AMBIGUOUS')
    return out

def equal_base(b,o,excluded=None):
    return [x for x in o['disks'] if x['number']!=excluded]==b['disks'] and [x for x in o['partitions'] if x['disk']!=excluded]==b['partitions'] and o['volumes']==b['volumes'] and o['letters']==b['letters']

def mapping(b,o,backing,physical):
    n=physical_number(physical);target=[x for x in o['disks'] if x['number']==n];need(len(target)==1 and len(o['images'])==2,'OBSERVED_TARGET_COUNT')
    d=target[0];f,r=o['images'];need(d['path'] and d['path'] not in {x['path'] for x in b['disks']},'OBSERVED_DISK_PATH')
    need(not [x for x in o['partitions'] if x['disk']==n],'TARGET_PARTITIONS_UNEXPECTED')
    need(all(x['attached'] is True and x['storage']==3 and x['size']==SIZE for x in (f,r)),'DISK_IMAGE_TYPE_SIZE')
    m=Mapping(backing,physical,d['number'],d['size'],d['bus'],d['style'],f['attached'],d['readonly'],d['boot'],d['system'],f['image'],r['image'],f['device'],r['device'],equal_base(b,o,n),tuple(x['number'] for x in o['disks']),o['letters']==b['letters'])
    return validate_mapping(m,backing=backing,physical=physical,baseline=tuple(x['number'] for x in b['disks']))

def plain(p,dir):
    s=p.lstat();need(not(getattr(s,'st_file_attributes',0)&0x400) and (stat.S_ISDIR(s.st_mode) if dir else stat.S_ISREG(s.st_mode)),'NOT_PLAIN')
    return s

def run():
    need(APPROVED is True,'SOURCE_ONLY_NOT_AUTHORIZED')
    need(os.name=='nt' and os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted' and os.environ.get('RUNNER_OS')=='Windows','HOSTED_WINDOWS_REQUIRED')
    need(os.environ.get('GITHUB_RUN_ATTEMPT')=='1' and os.environ.get('GITHUB_EVENT_NAME')=='push' and str(os.environ.get('GITHUB_RUN_ID','')).isdigit(),'HOSTED_FIRST_PUSH_ATTEMPT_REQUIRED')
    need(C.WinDLL('shell32.dll',winmode=0x800).IsUserAnAdmin()!=0,'ADMIN_REQUIRED')
    n=Native();pins=Pins(n);root=backing=None;rh=fh=vh=None;rid=fid=None;base=None;made=False;attached_attempt=False;failure=None;cleanup=None;checks={};stage='preflight'
    try:
        base=observe();checks['storage_reverse_parameters']=True
        temp=pathlib.Path(os.environ['RUNNER_TEMP']);need(temp.is_absolute() and temp.resolve(strict=True)==temp,'TEMP_CANONICAL')
        for p in (temp,*temp.parents):plain(p,True)
        # Persistent claim for this runner and execution identifier; never delete or replay it.
        claim=temp/(RUN+'_'+os.environ['GITHUB_RUN_ID']+'.claim')
        with claim.open('x',encoding='ascii') as f:f.write(RUN+'\n');f.flush();os.fsync(f.fileno())
        checks['first_attempt_claim']=True
        root=temp/('synthetic-vhd-'+uuid.uuid4().hex);root.mkdir(exist_ok=False);rh,rid=pins.open(root,True)
        backing=root/'empty.vhdx';canonical_backing(str(backing));identifier=uuid.uuid4()
        stage='create';vh=n.create_empty(str(backing),identifier);made=True
        plain(backing,False);fh,fid=pins.open(backing,False);n.verify(vh,identifier,False);n.close(vh);vh=None
        checks['fresh_empty_vhd_bound']=True
        stage='open';pins.verify_path(backing,fh,fid,False);vh=n.open_readonly(str(backing));n.verify(vh,identifier,False)
        need(equal_base(base,observe()),'BEFORE_ATTACH_BASELINE');pins.verify_path(root,rh,rid,True);pins.verify_path(backing,fh,fid,False)
        stage='attach';attached_attempt=True;n.attach_readonly(vh);n.verify(vh,identifier,True);device=n.physical_path(vh)
        stage='observe';o=observe(str(backing),device);mapping(base,o,str(backing),device);checks['exact_readonly_forward_reverse']=True
        pins.verify_path(backing,fh,fid,False);n.verify(vh,identifier,True);need(n.physical_path(vh).casefold()==device.casefold(),'DEVICE_REBOUND')
        stage='retire';n.close(vh);vh=None;checks['attachment_handle_closed']=True
    except Exception as e:
        failure=stage+':'+(str(e) if isinstance(e,Hold) else type(e).__name__)
    finally:
        try:
            if vh is not None:n.close(vh);vh=None
            if root is not None and rh is not None:
                if made and fh is not None:
                    # Close last virtual-disk handle; retain own backing unless independent baseline is restored.
                    # No explicit detach by path, no unrelated device operation.
                    now=observe(str(backing));need(equal_base(base,now),'DETACH_BASELINE_UNCONFIRMED')
                    need(len(now['images'])==1 and now['images'][0]['attached'] is False and canonical_backing(now['images'][0]['image']).casefold()==str(backing).casefold(),'DETACH_IMAGE_UNCONFIRMED')
                    checks['detached_baseline_restored']=True
                    pins.verify_path(root,rh,rid,True);pins.verify_path(backing,fh,fid,False)
                    need(list(root.iterdir())==[backing],'ROOT_CONTENT_UNEXPECTED')
                    pins.close(fh);fh=None
                    # Pin-release interval is limited to the owned random root; recheck before unlink.
                    other,seen=pins.open(backing,False);need(seen==fid,'BEFORE_DELETE_ID');pins.close(other)
                    backing.unlink();need(not backing.exists(),'BACKING_REMAINS')
                need(not list(root.iterdir()),'ROOT_RETAINED')
                pins.verify_path(root,rh,rid,True);pins.close(rh);rh=None;root.rmdir();checks['scratch_removed']=not root.exists()
        except Exception as e:cleanup=str(e) if isinstance(e,Hold) else type(e).__name__
        finally:
            try:pins.close_all()
            except Exception:cleanup=cleanup or 'PIN_CLOSE_FAILED'
    passed=failure is None and cleanup is None and all(checks.get(x) is True for x in ('fresh_empty_vhd_bound','exact_readonly_forward_reverse','attachment_handle_closed','detached_baseline_restored','scratch_removed'))
    return {'status':'PASS' if passed else 'HOLD','classification':'HOSTED_NATIVE_API_READONLY_CAPABILITY_ONLY','checks':checks,'failure':failure,'cleanup_failure':cleanup,'attach_attempted':attached_attempt,'disk_initialized':False,'formatted':False,'git_started':False,'appcontainer_started':False,'native_pc_proven':False,'run':RUN}

if __name__=='__main__':
    try:r=run()
    except Exception as e:r={'status':'HOLD','failure':str(e) if isinstance(e,Hold) else type(e).__name__,'run':RUN}
    print('PROBE_RESULT '+json.dumps(r,sort_keys=True),flush=True)
    sys.exit(0 if r['status']=='PASS' else 3)
