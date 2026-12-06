"""Hosted synthetic read-only VHD lifetime candidate; NOT AUTHORIZED.
Embedded exact reviewed modules; no external source or local PC use.
"""
import sys, types, hashlib
_source = '"""R03 source-only native VHDX adapter. No CLI, no permission/format operations.\nWindows 64-bit, freshly owned backing only. Requires a separate approved supervisor.\nThe adapter is deliberately limited to a read-only attachment capability experiment.\nIt never takes a physical device path as an operation target.\n"""\nimport ctypes as C\nimport os, re, uuid\nfrom pathlib import PureWindowsPath\nfrom dataclasses import dataclass\n\nD=C.c_uint32; Q=C.c_uint64; P=C.c_void_p; W=C.c_wchar_p\nSIZE=128*1024*1024\nMICROSOFT=uuid.UUID(\'ec984aec-a0f9-47e9-901f-71415a66345b\')\nclass Hold(RuntimeError): pass\n\ndef need(v,s):\n    if not v: raise Hold(s)\n\nclass GUID(C.Structure):\n    _fields_=[(\'a\',D),(\'b\',C.c_uint16),(\'c\',C.c_uint16),(\'d\',C.c_ubyte*8)]\n    @classmethod\n    def of(cls,u):return cls.from_buffer_copy(u.bytes_le)\n    def value(self):return uuid.UUID(bytes_le=bytes(self))\nclass StorageType(C.Structure):\n    _fields_=[(\'device\',D),(\'vendor\',GUID)]\nclass CreateV2(C.Structure):\n    _fields_=[(\'identifier\',GUID),(\'size\',Q),(\'block\',D),(\'sector\',D),(\'physical_sector\',D),(\'parent\',W),(\'source\',W),(\'open_flags\',D),(\'parent_type\',StorageType),(\'source_type\',StorageType),(\'resiliency\',GUID)]\nclass Create(C.Structure):\n    _fields_=[(\'version\',D),(\'v2\',CreateV2)]\nclass OpenV2(C.Structure):\n    _fields_=[(\'info_only\',D),(\'readonly\',D),(\'resiliency\',GUID)]\nclass Open(C.Structure):\n    _fields_=[(\'version\',D),(\'v2\',OpenV2)]\nclass Attach(C.Structure):\n    _fields_=[(\'version\',D),(\'reserved\',D)]\nclass InfoSize(C.Structure):\n    _fields_=[(\'virtual\',Q),(\'physical\',Q),(\'block\',D),(\'sector\',D)]\nclass InfoUnion(C.Union):\n    _fields_=[(\'size\',InfoSize),(\'identifier\',GUID),(\'storage\',StorageType),(\'scalar\',D)]\nclass Info(C.Structure):\n    _fields_=[(\'version\',D),(\'data\',InfoUnion)]\n\ndef abi():\n    need(C.sizeof(P)==8 and C.sizeof(GUID)==16 and C.sizeof(StorageType)==20,\'ABI_BASE\')\n    need((Create.v2.offset,CreateV2.size.offset,CreateV2.parent.offset,CreateV2.source.offset,CreateV2.open_flags.offset,CreateV2.parent_type.offset,CreateV2.source_type.offset,CreateV2.resiliency.offset)==(8,16,40,48,56,60,80,100),\'ABI_CREATE_V2\')\n    need(C.sizeof(Create)==128 and C.sizeof(Open)==28 and C.sizeof(Attach)==8 and Info.data.offset==8 and C.sizeof(Info)==32,\'ABI_PARAMS\')\n\ndef params(identifier):\n    need(isinstance(identifier,uuid.UUID) and identifier.version==4,\'IDENTIFIER_NOT_UUID4\')\n    st=StorageType(3,GUID.of(MICROSOFT))\n    p=Create();p.version=2;p.v2.identifier=GUID.of(identifier);p.v2.size=SIZE;p.v2.sector=512;p.v2.physical_sector=4096\n    # Dynamic, empty, no parent/source, no flags, no provider-specific flags.\n    return st,p\n\ndef canonical_backing(s):\n    need(isinstance(s,str) and \'\\x00\' not in s and s==s.strip(),\'PATH_INVALID\')\n    p=PureWindowsPath(s)\n    need(p.is_absolute() and re.fullmatch(r\'[A-Za-z]:\',p.drive) is not None and str(p)==s,\'PATH_NOT_CANONICAL\')\n    need(len(p.parts)>=3 and all(x not in (\'.\',\'..\') and \':\' not in x and not x.endswith((\' \',\'.\')) for x in p.parts[1:]),\'PATH_COMPONENT\')\n    need(p.name==\'empty.vhdx\' and re.fullmatch(r\'synthetic-vhd-[0-9a-f]{32}\',p.parent.name) is not None,\'NOT_OWNED_NAME\')\n    return str(p)\n\ndef physical_number(s):\n    m=re.fullmatch(r\'\\\\\\\\\\.\\\\PhysicalDrive(0|[1-9][0-9]{0,8})\',s,re.I) if isinstance(s,str) else None\n    need(m is not None,\'PHYSICAL_PATH_INVALID\');return int(m.group(1))\n\n@dataclass(frozen=True)\nclass Mapping:\n    path:str; device:str; number:int; size:int; bus:str; style:str\n    attached:bool; readonly:bool; boot:bool; system:bool\n    forward_path:str; reverse_path:str; forward_device:str; reverse_device:str\n    baseline_unchanged:bool; disk_numbers:tuple; letters_unchanged:bool\n\ndef validate_mapping(m,*,backing,physical,baseline):\n    expected=canonical_backing(backing).casefold();n=physical_number(physical)\n    need(m.attached is True and m.readonly is True and m.boot is False and m.system is False,\'TARGET_NOT_READONLY_OWNED\')\n    need(m.size==SIZE and m.bus==\'File Backed Virtual\' and m.style==\'RAW\',\'TARGET_SHAPE\')\n    need(all(canonical_backing(x).casefold()==expected for x in (m.path,m.forward_path,m.reverse_path)),\'IMAGE_MAPPING_MISMATCH\')\n    need(all(physical_number(x)==n for x in (m.device,m.forward_device,m.reverse_device)) and m.number==n,\'DEVICE_MAPPING_MISMATCH\')\n    need(len(set(baseline))==len(baseline) and n not in baseline and len(m.disk_numbers)==len(baseline)+1 and set(m.disk_numbers)==set(baseline)|{n},\'DISK_SET_MISMATCH\')\n    need(m.baseline_unchanged is True and m.letters_unchanged is True,\'BASELINE_CHANGED\')\n    return n\n\nclass Native:\n    """Low-level functions only; no writable attach or generic disk mutation.\n    Caller must hold a private exclusive fresh directory, pin backing identity,\n    observe exact Storage mapping, and retain all evidence on failure.\n    """\n    def __init__(self):\n        abi();need(os.name==\'nt\',\'WINDOWS_REQUIRED\')\n        self.k=C.WinDLL(\'kernel32.dll\',winmode=0x800,use_last_error=True)\n        self.v=C.WinDLL(\'virtdisk.dll\',winmode=0x800,use_last_error=True)\n        def bind(d,n,args,rest=D):\n            f=getattr(d,n);f.argtypes=args;f.restype=rest;return f\n        self._create=bind(self.v,\'CreateVirtualDisk\',[C.POINTER(StorageType),W,D,P,D,D,C.POINTER(Create),P,C.POINTER(P)])\n        self._open=bind(self.v,\'OpenVirtualDisk\',[C.POINTER(StorageType),W,D,D,C.POINTER(Open),C.POINTER(P)])\n        self._attach=bind(self.v,\'AttachVirtualDisk\',[P,P,D,D,C.POINTER(Attach),P])\n        self._physical=bind(self.v,\'GetVirtualDiskPhysicalPath\',[P,C.POINTER(D),W])\n        self._info=bind(self.v,\'GetVirtualDiskInformation\',[P,C.POINTER(D),C.POINTER(Info),C.POINTER(D)])\n        self._close=bind(self.k,\'CloseHandle\',[P],C.c_int32)\n    @staticmethod\n    def status(code,label):need(code==0,f\'{label}_{code}\')\n    @staticmethod\n    def valid_handle(h):need(h.value not in (None,0,P(-1).value),\'INVALID_HANDLE\');return h\n    def create_empty(self,backing,identifier):\n        backing=canonical_backing(backing);need(not os.path.lexists(backing),\'BACKING_EXISTS\')\n        st,p=params(identifier);h=P()\n        self.status(self._create(C.byref(st),backing,0,None,0,0,C.byref(p),None,C.byref(h)),\'CREATE\')\n        return self.valid_handle(h)\n    def open_readonly(self,backing):\n        st=StorageType(3,GUID.of(MICROSOFT));p=Open();p.version=2;p.v2.readonly=1;h=P()\n        self.status(self._open(C.byref(st),canonical_backing(backing),0,0,C.byref(p),C.byref(h)),\'OPEN_READONLY\')\n        return self.valid_handle(h)\n    def info(self,h,version):\n        need(version in (1,2,6,7,13),\'INFO_VERSION\');i=Info();i.version=version;n=D(C.sizeof(i));used=D()\n        self.status(self._info(self.valid_handle(h),C.byref(n),C.byref(i),C.byref(used)),\'GET_INFO_\'+str(version))\n        need(i.version==version,\'INFO_VERSION_CHANGED\');return i.data\n    def verify(self,h,identifier,loaded):\n        need(self.info(h,2).identifier.value()==identifier,\'VHD_ID_MISMATCH\')\n        need(self.info(h,1).size.virtual==SIZE,\'VHD_SIZE_MISMATCH\')\n        st=self.info(h,6).storage;need(st.device==3 and st.vendor.value()==MICROSOFT,\'VHD_PROVIDER_MISMATCH\')\n        need(self.info(h,7).scalar==3,\'NOT_DYNAMIC\')\n        need(self.info(h,13).scalar==int(loaded),\'LOADED_STATE_MISMATCH\')\n    def attach_readonly(self,h):\n        p=Attach(1,0);self.status(self._attach(self.valid_handle(h),None,0x1|0x2,0,C.byref(p),None),\'ATTACH_READONLY_NO_LETTER\')\n    def physical_path(self,h):\n        b=C.create_unicode_buffer(512);n=D(C.sizeof(b));self.status(self._physical(self.valid_handle(h),C.byref(n),b),\'PHYSICAL_PATH\')\n        need(0<n.value<=C.sizeof(b),\'PHYSICAL_LENGTH\');physical_number(b.value);return b.value\n    def close(self,h):\n        need(self._close(self.valid_handle(h))!=0,\'CLOSE_FAILED\');h.value=None\n'
assert hashlib.sha256(_source.encode("utf-8")).hexdigest() == 'f9fe94f34ec118b41aa2982e798b2391289e000582c2398163277d6705f8240f'
_module = types.ModuleType('virtdisk_backend')
_module.__file__ = 'virtdisk_backend.py'
sys.modules['virtdisk_backend'] = _module
exec(compile(_source, _module.__file__, "exec"), _module.__dict__)
_source = '"""Source-only exact hosted capability candidate. No actual execution authority.\nFresh 128 MiB VHDX, read-only attachment, no drive letter, no format, no Git.\nNo use on a personal PC. No fallback or privilege change. Never deletes unknown files.\n"""\nimport ctypes as C\nimport hashlib, json, os, pathlib, stat, subprocess, sys, time, uuid\nfrom virtdisk_backend import Native, Mapping, Hold, need, physical_number, canonical_backing, SIZE, P, D\n\nAPPROVED=False  # Separate exact hosted approval and source pin must precede execution.\nRUN=\'R03_VIRTDISK_API_READONLY_20261205_1\'\nPS=r\'\'\'\n$ErrorActionPreference=\'Stop\'\n$ProgressPreference=\'SilentlyContinue\'\n[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)\nfunction DiskRows { @(Storage\\Get-Disk|Sort-Object Number|ForEach-Object{[ordered]@{number=[int]$_.Number;path=[string]$_.Path;id=[string]$_.UniqueId;size=[uint64]$_.Size;bus=[string]$_.BusType;style=[string]$_.PartitionStyle;boot=[bool]$_.IsBoot;system=[bool]$_.IsSystem;readonly=[bool]$_.IsReadOnly;offline=[bool]$_.IsOffline}}) }\nfunction PartRows { @(Storage\\Get-Partition|Sort-Object DiskNumber,PartitionNumber|ForEach-Object{[ordered]@{disk=[int]$_.DiskNumber;number=[int]$_.PartitionNumber;id=[string]$_.Guid;offset=[uint64]$_.Offset;size=[uint64]$_.Size;type=[string]$_.GptType;letter=[string]$_.DriveLetter;paths=@($_.AccessPaths|Sort-Object)}}) }\nfunction VolRows { @(Storage\\Get-Volume|Sort-Object UniqueId|ForEach-Object{[ordered]@{id=[string]$_.UniqueId;fs=[string]$_.FileSystem;letter=[string]$_.DriveLetter;path=[string]$_.Path;size=[uint64]$_.Size}}) }\nfunction Img($x) { [ordered]@{image=[string]$x.ImagePath;device=[string]$x.DevicePath;attached=[bool]$x.Attached;size=[uint64]$x.Size;storage=[int]$x.StorageType} }\n$cmd=Get-Command Get-DiskImage -Module Storage\nif(-not($cmd.Parameters.ContainsKey(\'ImagePath\') -and $cmd.Parameters.ContainsKey(\'DevicePath\'))){throw \'REVERSE_OBSERVER_UNAVAILABLE\'}\n$r=[ordered]@{disks=@(DiskRows);partitions=@(PartRows);volumes=@(VolRows);letters=@([IO.DriveInfo]::GetDrives()|ForEach-Object{$_.Name}|Sort-Object);images=@()}\nif($env:R03_OBSERVE_IMAGE){$a=@(Storage\\Get-DiskImage -ImagePath $env:R03_OBSERVE_IMAGE);if($a.Count -ne 1){throw \'FORWARD_NOT_UNIQUE\'};$r.images+=,(Img $a[0])}\nif($env:R03_OBSERVE_DEVICE){$b=@(Storage\\Get-DiskImage -DevicePath $env:R03_OBSERVE_DEVICE);if($b.Count -ne 1){throw \'REVERSE_NOT_UNIQUE\'};$r.images+=,(Img $b[0])}\n$r|ConvertTo-Json -Depth 8 -Compress\n\'\'\'\n\nclass FileInfo(C.Structure):\n    _fields_=[(x,D) for x in (\'attr\',\'ctlo\',\'cthi\',\'atlo\',\'athi\',\'wtlo\',\'wthi\',\'serial\',\'sizehi\',\'sizelo\',\'links\',\'indexhi\',\'indexlo\')]\nclass Pins:\n    def __init__(self,native):\n        self.native=native;self.handles=[]\n        self._create=native.k.CreateFileW;self._create.argtypes=[C.c_wchar_p,D,D,P,D,D,P];self._create.restype=P\n        self._info=native.k.GetFileInformationByHandle;self._info.argtypes=[P,C.POINTER(FileInfo)];self._info.restype=C.c_int32\n    def open(self,p,dir):\n        h=P(self._create(str(p),0,3,None,3,0x02200000,None));self.native.valid_handle(h);self.handles.append(h)\n        return h,self.identity(h,dir)\n    def identity(self,h,dir):\n        r=FileInfo();need(self._info(h,C.byref(r))!=0,\'PIN_INFO\')\n        need(not(r.attr&0x400) and bool(r.attr&16)==dir and (dir or r.links==1),\'PIN_TYPE\')\n        return (r.serial,r.indexhi,r.indexlo)\n    def verify_path(self,p,h,identity,dir):\n        need(self.identity(h,dir)==identity,\'PIN_CHANGED\')\n        other,seen=self.open(p,dir)\n        try:need(seen==identity,\'PATH_REBOUND\')\n        finally:self.close(other)\n    def close(self,h):self.native.close(h);self.handles.remove(h)\n    def close_all(self):\n        for h in self.handles[::-1]:self.close(h)\n\ndef observe(backing=\'\',device=\'\'):\n    root=pathlib.Path(os.environ[\'SystemRoot\']);ps=root/\'System32\'/\'WindowsPowerShell\'/\'v1.0\'/\'powershell.exe\'\n    env={k:os.environ[k] for k in (\'SystemRoot\',\'WINDIR\',\'TEMP\',\'TMP\',\'USERPROFILE\',\'LOCALAPPDATA\',\'APPDATA\',\'ProgramFiles\',\'ProgramData\',\'SystemDrive\',\'COMPUTERNAME\',\'USERNAME\',\'USERDOMAIN\',\'HOMEDRIVE\',\'HOMEPATH\',\'PSModulePath\') if k in os.environ}\n    env[\'PATH\']=str(root/\'System32\');env[\'R03_OBSERVE_IMAGE\']=backing;env[\'R03_OBSERVE_DEVICE\']=device\n    r=subprocess.run([str(ps),\'-NoProfile\',\'-NonInteractive\',\'-Command\',PS],env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=18)\n    need(r.returncode==0 and len(r.stdout)<=1024*1024,\'STORAGE_OBSERVER_FAILED_\'+str(r.returncode))\n    try:out=json.loads(r.stdout.decode(\'utf-8-sig\'))\n    except (ValueError,UnicodeError):raise Hold(\'STORAGE_OBSERVER_JSON\') from None\n    need(type(out) is dict and set(out)=={\'disks\',\'partitions\',\'volumes\',\'letters\',\'images\'} and all(type(x) is list for x in out.values()),\'STORAGE_OBSERVER_SCHEMA\')\n    need(len(out[\'disks\'])>0 and len({x[\'number\'] for x in out[\'disks\']})==len(out[\'disks\']),\'BASELINE_DISKS_AMBIGUOUS\')\n    return out\n\ndef equal_base(b,o,excluded=None):\n    return [x for x in o[\'disks\'] if x[\'number\']!=excluded]==b[\'disks\'] and [x for x in o[\'partitions\'] if x[\'disk\']!=excluded]==b[\'partitions\'] and o[\'volumes\']==b[\'volumes\'] and o[\'letters\']==b[\'letters\']\n\ndef mapping(b,o,backing,physical):\n    from virtdisk_backend import validate_mapping\n    n=physical_number(physical);target=[x for x in o[\'disks\'] if x[\'number\']==n];need(len(target)==1 and len(o[\'images\'])==2,\'OBSERVED_TARGET_COUNT\')\n    d=target[0];f,r=o[\'images\'];need(d[\'path\'] and d[\'path\'] not in {x[\'path\'] for x in b[\'disks\']},\'OBSERVED_DISK_PATH\')\n    need(not [x for x in o[\'partitions\'] if x[\'disk\']==n],\'TARGET_PARTITIONS_UNEXPECTED\')\n    need(all(x[\'attached\'] is True and x[\'storage\']==3 and x[\'size\']==SIZE for x in (f,r)),\'DISK_IMAGE_TYPE_SIZE\')\n    m=Mapping(backing,physical,d[\'number\'],d[\'size\'],d[\'bus\'],d[\'style\'],f[\'attached\'],d[\'readonly\'],d[\'boot\'],d[\'system\'],f[\'image\'],r[\'image\'],f[\'device\'],r[\'device\'],equal_base(b,o,n),tuple(x[\'number\'] for x in o[\'disks\']),o[\'letters\']==b[\'letters\'])\n    return validate_mapping(m,backing=backing,physical=physical,baseline=tuple(x[\'number\'] for x in b[\'disks\']))\n\ndef plain(p,dir):\n    s=p.lstat();need(not(getattr(s,\'st_file_attributes\',0)&0x400) and (stat.S_ISDIR(s.st_mode) if dir else stat.S_ISREG(s.st_mode)),\'NOT_PLAIN\')\n    return s\n\ndef run():\n    need(APPROVED is True,\'SOURCE_ONLY_NOT_AUTHORIZED\')\n    need(os.name==\'nt\' and os.environ.get(\'GITHUB_ACTIONS\')==\'true\' and os.environ.get(\'RUNNER_ENVIRONMENT\')==\'github-hosted\' and os.environ.get(\'RUNNER_OS\')==\'Windows\',\'HOSTED_WINDOWS_REQUIRED\')\n    need(os.environ.get(\'GITHUB_RUN_ATTEMPT\')==\'1\' and os.environ.get(\'GITHUB_EVENT_NAME\')==\'push\' and str(os.environ.get(\'GITHUB_RUN_ID\',\'\')).isdigit(),\'HOSTED_FIRST_PUSH_ATTEMPT_REQUIRED\')\n    need(C.WinDLL(\'shell32.dll\',winmode=0x800).IsUserAnAdmin()!=0,\'ADMIN_REQUIRED\')\n    n=Native();pins=Pins(n);root=backing=None;rh=fh=vh=None;rid=fid=None;base=None;made=False;attached_attempt=False;failure=None;cleanup=None;checks={};stage=\'preflight\'\n    try:\n        base=observe();checks[\'storage_reverse_parameters\']=True\n        temp=pathlib.Path(os.environ[\'RUNNER_TEMP\']);need(temp.is_absolute() and temp.resolve(strict=True)==temp,\'TEMP_CANONICAL\')\n        for p in (temp,*temp.parents):plain(p,True)\n        # Persistent claim for this runner and execution identifier; never delete or replay it.\n        claim=temp/(RUN+\'_\'+os.environ[\'GITHUB_RUN_ID\']+\'.claim\')\n        with claim.open(\'x\',encoding=\'ascii\') as f:f.write(RUN+\'\\n\');f.flush();os.fsync(f.fileno())\n        checks[\'first_attempt_claim\']=True\n        root=temp/(\'synthetic-vhd-\'+uuid.uuid4().hex);root.mkdir(exist_ok=False);rh,rid=pins.open(root,True)\n        backing=root/\'empty.vhdx\';canonical_backing(str(backing));identifier=uuid.uuid4()\n        stage=\'create\';vh=n.create_empty(str(backing),identifier);made=True\n        plain(backing,False);fh,fid=pins.open(backing,False);n.verify(vh,identifier,False);n.close(vh);vh=None\n        checks[\'fresh_empty_vhd_bound\']=True\n        stage=\'open\';pins.verify_path(backing,fh,fid,False);vh=n.open_readonly(str(backing));n.verify(vh,identifier,False)\n        need(equal_base(base,observe()),\'BEFORE_ATTACH_BASELINE\');pins.verify_path(root,rh,rid,True);pins.verify_path(backing,fh,fid,False)\n        stage=\'attach\';attached_attempt=True;n.attach_readonly(vh);n.verify(vh,identifier,True);device=n.physical_path(vh)\n        stage=\'observe\';o=observe(str(backing),device);mapping(base,o,str(backing),device);checks[\'exact_readonly_forward_reverse\']=True\n        pins.verify_path(backing,fh,fid,False);n.verify(vh,identifier,True);need(n.physical_path(vh).casefold()==device.casefold(),\'DEVICE_REBOUND\')\n        stage=\'retire\';n.close(vh);vh=None;checks[\'attachment_handle_closed\']=True\n    except Exception as e:\n        failure=stage+\':\'+(str(e) if isinstance(e,Hold) else type(e).__name__)\n    finally:\n        try:\n            if vh is not None:n.close(vh);vh=None\n            if root is not None and rh is not None:\n                if made and fh is not None:\n                    # Close last virtual-disk handle; retain own backing unless independent baseline is restored.\n                    # No explicit detach by path, no unrelated device operation.\n                    now=observe(str(backing));need(equal_base(base,now),\'DETACH_BASELINE_UNCONFIRMED\')\n                    need(len(now[\'images\'])==1 and now[\'images\'][0][\'attached\'] is False and canonical_backing(now[\'images\'][0][\'image\']).casefold()==str(backing).casefold(),\'DETACH_IMAGE_UNCONFIRMED\')\n                    checks[\'detached_baseline_restored\']=True\n                    pins.verify_path(root,rh,rid,True);pins.verify_path(backing,fh,fid,False)\n                    need(list(root.iterdir())==[backing],\'ROOT_CONTENT_UNEXPECTED\')\n                    pins.close(fh);fh=None\n                    # Pin-release interval is limited to the owned random root; recheck before unlink.\n                    other,seen=pins.open(backing,False);need(seen==fid,\'BEFORE_DELETE_ID\');pins.close(other)\n                    backing.unlink();need(not backing.exists(),\'BACKING_REMAINS\')\n                need(not list(root.iterdir()),\'ROOT_RETAINED\')\n                pins.verify_path(root,rh,rid,True);pins.close(rh);rh=None;root.rmdir();checks[\'scratch_removed\']=not root.exists()\n        except Exception as e:cleanup=str(e) if isinstance(e,Hold) else type(e).__name__\n        finally:\n            try:pins.close_all()\n            except Exception:cleanup=cleanup or \'PIN_CLOSE_FAILED\'\n    passed=failure is None and cleanup is None and all(checks.get(x) is True for x in (\'fresh_empty_vhd_bound\',\'exact_readonly_forward_reverse\',\'attachment_handle_closed\',\'detached_baseline_restored\',\'scratch_removed\'))\n    return {\'status\':\'PASS\' if passed else \'HOLD\',\'classification\':\'HOSTED_NATIVE_API_READONLY_CAPABILITY_ONLY\',\'checks\':checks,\'failure\':failure,\'cleanup_failure\':cleanup,\'attach_attempted\':attached_attempt,\'disk_initialized\':False,\'formatted\':False,\'git_started\':False,\'appcontainer_started\':False,\'native_pc_proven\':False,\'run\':RUN}\n\nif __name__==\'__main__\':\n    try:r=run()\n    except Exception as e:r={\'status\':\'HOLD\',\'failure\':str(e) if isinstance(e,Hold) else type(e).__name__,\'run\':RUN}\n    print(\'PROBE_RESULT \'+json.dumps(r,sort_keys=True),flush=True)\n    sys.exit(0 if r[\'status\']==\'PASS\' else 3)\n'
assert hashlib.sha256(_source.encode("utf-8")).hexdigest() == 'e1ad1b2bd1393ed2789f79385874b9a258b17724f08e3d978bf8a78917dc337b'
_module = types.ModuleType('hosted_readonly_trial')
_module.__file__ = 'hosted_readonly_trial.py'
sys.modules['hosted_readonly_trial'] = _module
exec(compile(_source, _module.__file__, "exec"), _module.__dict__)
_source = "import ctypes as C\nimport os\nfrom virtdisk_backend import P,D,need\nfrom hosted_readonly_trial import Pins\n\nclass RetirePins(Pins):\n    def delete_verified(self,path,h,identity,dir):\n        # Reopen with DELETE access after releasing the non-delete-sharing pin.\n        # The replacement is checked BEFORE marking deletion; deletion applies\n        # to the exact checked handle, never a subsequent path lookup.\n        self.verify_path(path,h,identity,dir)\n        self.close(h)\n        delete=P(self._create(str(path),0x10000,3,None,3,0x02200000,None));self.native.valid_handle(delete);self.handles.append(delete)\n        try:\n            need(self.identity(delete,dir)==identity,'DELETE_IDENTITY_CHANGED')\n            f=self.native.k.SetFileInformationByHandle;f.argtypes=[P,C.c_int,P,D];f.restype=C.c_int32\n            flag=C.c_ubyte(1)\n            need(f(delete,4,C.byref(flag),C.sizeof(flag))!=0,'HANDLE_DELETE_FAILED')\n        finally:self.close(delete)\n        need(not os.path.lexists(path),'OWNED_PATH_REMAINS')\n"
assert hashlib.sha256(_source.encode("utf-8")).hexdigest() == 'fb3e5176ecdd1d5f9349963d153c89c02d0a18c7353bee281e3b576dbfc404fd'
_module = types.ModuleType('retire_pins')
_module.__file__ = 'retire_pins.py'
sys.modules['retire_pins'] = _module
exec(compile(_source, _module.__file__, "exec"), _module.__dict__)

"""One hosted-only read-only lifetime experiment. Not authorized on a personal PC.
No initialization, partition, format, mount letter, Git, ACL or Core mutation.
Fresh backing only. Forced exit of the exact synthetic attaching child, then
independent recovery from the surviving supervisor. No fallback or replay.
"""
import ctypes as C
import hashlib,json,os,pathlib,queue,re,subprocess,sys,threading,uuid
from virtdisk_backend import Native,Hold,need,StorageType,GUID,MICROSOFT,Open,Attach,Info,P,D,SIZE,canonical_backing,physical_number
from hosted_readonly_trial import Pins,plain,observe,equal_base,mapping
from retire_pins import RetirePins
APPROVED=True
RUN='R03_VHD_PERMANENT_READONLY_OWNER_EXIT_20261206_1'
FLAGS=0x1|0x2|0x4
RECOVERY_ACCESS=0x40000|0x80000

class LifetimeNative(Native):
    def __init__(self):
        super().__init__();self._detach=self.v.DetachVirtualDisk
        self._detach.argtypes=[P,D,D];self._detach.restype=D
    def verify_pair(self,h,identifier,loaded):
        self.verify(h,identifier,loaded)
        i=Info();i.version=14;n=D(C.sizeof(i));used=D()
        self.status(self._info(self.valid_handle(h),C.byref(n),C.byref(i),C.byref(used)),'GET_INFO_14')
        need(i.version==14 and 24<=used.value<=C.sizeof(i) and i.data.identifier.value()==identifier,'VIRTUAL_ID_MISMATCH')
    def open_recovery(self,backing):
        # Version 1 RWDepth=0, read-only backing, only DETACH and GET_INFO.
        st=StorageType(3,GUID.of(MICROSOFT));p=Open();p.version=1;h=P()
        self.status(self._open(C.byref(st),canonical_backing(backing),RECOVERY_ACCESS,0,C.byref(p),C.byref(h)),'OPEN_RECOVERY')
        return self.valid_handle(h)
    def attach_owned_readonly(self,h):
        p=Attach(1,0);self.status(self._attach(self.valid_handle(h),None,FLAGS,0,C.byref(p),None),'ATTACH_PERMANENT_READONLY')
    def detach_owned(self,h):
        self.status(self._detach(self.valid_handle(h),0,0),'DETACH_OWNED')

def permitted():
    need(APPROVED is True,'SOURCE_ONLY_NOT_AUTHORIZED')
    need(os.name=='nt' and all(os.environ.get(k)==v for k,v in {'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'Windows','GITHUB_RUN_ATTEMPT':'1','GITHUB_EVENT_NAME':'push'}.items()) and str(os.environ.get('GITHUB_RUN_ID','')).isdigit(),'HOSTED_FIRST_PUSH_REQUIRED')
    need(C.WinDLL('shell32.dll',winmode=0x800).IsUserAnAdmin()!=0,'ADMIN_REQUIRED')

def root_temp():
    t=pathlib.Path(os.environ['RUNNER_TEMP']);need(t.is_absolute() and t.resolve(strict=True)==t,'TEMP_CANONICAL')
    for p in (t,*t.parents):plain(p,True)
    return t

def file_digest(p):return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def claim_path(t):return t/(RUN+'_'+os.environ['GITHUB_RUN_ID']+'.claim')

def ready_record(raw,expected_pid):
    need(isinstance(raw,bytes) and 0<len(raw)<1024 and raw.endswith(b'\n'),'READY_BOUNDED')
    try:r=json.loads(raw)
    except (ValueError,UnicodeError):raise Hold('READY_JSON') from None
    need(type(r) is dict and set(r)=={'pid','device','ready'} and type(r['pid']) is int and r['pid']==expected_pid and r['ready'] is True,'READY_IDENTITY')
    physical_number(r['device']);return r['device']

def exact_image(o,backing):
    need(len(o['images'])==1,'IMAGE_COUNT');i=o['images'][0]
    need(canonical_backing(i['image']).casefold()==canonical_backing(backing).casefold() and type(i['attached']) is bool and i['storage']==3,'IMAGE_IDENTITY')
    return i

def detached(base,o,backing):
    i=exact_image(o,backing)
    need(i['attached'] is False and equal_base(base,o),'DETACH_BASELINE_UNCONFIRMED')

def verify_retained(base,o,backing,device,expected_device=None):
    if expected_device is not None:need(device.casefold()==expected_device.casefold(),'DEVICE_REBOUND')
    return mapping(base,o,backing,device)

def child():
    permitted();t=root_temp();p=claim_path(t);plain(p,False)
    need(p.stat().st_size<=4096,'CLAIM_TOO_LARGE')
    data=json.loads(p.read_text(encoding='ascii'))
    need(set(data)=={'run','parent','backing','identifier','root_id','file_id','source_sha256','baseline_sha256'} and data['run']==RUN and data['parent']==os.getppid() and data['source_sha256']==file_digest(__file__),'CLAIM_IDENTITY')
    backing=pathlib.Path(canonical_backing(data['backing']));need(backing.parent.parent==t,'OWNED_ROOT')
    identifier=uuid.UUID(data['identifier']);need(identifier.version==4,'CREATE_ID')
    n=LifetimeNative();pins=Pins(n);h=None
    try:
        rh,rid=pins.open(backing.parent,True);fh,fid=pins.open(backing,False)
        need(list(rid)==data['root_id'] and list(fid)==data['file_id'],'CHILD_BACKING_MISMATCH')
        h=n.open_readonly(str(backing));n.verify_pair(h,identifier,False)
        pins.verify_path(backing.parent,rh,rid,True);pins.verify_path(backing,fh,fid,False)
        n.attach_owned_readonly(h);n.verify_pair(h,identifier,True)
        print(json.dumps({'pid':os.getpid(),'device':n.physical_path(h),'ready':True}),flush=True)
        # Parent deliberately terminates this exact process. EOF is a failure
        # path: close our own handle; the permanent attachment can remain.
        sys.stdin.buffer.read(1)
    finally:
        if h is not None:n.close(h)
        pins.close_all()
    raise Hold('PARENT_PIPE_ENDED')

def run():
    permitted();t=root_temp();n=LifetimeNative();pins=RetirePins(n)
    root=backing=rh=fh=rid=fid=h=proc=None;base=None;identifier=None;device=None
    failure=cleanup=None;checks={};stage='preflight';spawned=False;stopped=False
    def custody():
        pins.verify_path(root,rh,rid,True);pins.verify_path(backing,fh,fid,False)
    def stop_child():
        nonlocal stopped
        if proc is None:
            need(not spawned,'CHILD_HANDLE_UNCONFIRMED');stopped=True;return
        if proc.poll() is None:proc.kill()
        proc.wait(timeout=8);need(proc.poll() is not None,'CHILD_STOP_UNCONFIRMED');stopped=True
    try:
        base=observe();need(not base['images'],'BASELINE_IMAGES')
        claim=claim_path(t)
        # Reserve before creating any VHD. The claim is never removed.
        with claim.open('x',encoding='ascii') as f:f.write('RESERVED\n');f.flush();os.fsync(f.fileno())
        root=t/('synthetic-vhd-'+uuid.uuid4().hex);root.mkdir(exist_ok=False);rh,rid=pins.open(root,True)
        backing=root/'empty.vhdx';identifier=uuid.uuid4();stage='create'
        h=n.create_empty(str(backing),identifier);plain(backing,False);fh,fid=pins.open(backing,False)
        n.verify_pair(h,identifier,False);n.close(h);h=None
        checks['fresh_backing_bound']=True
        stage='recovery_preflight';custody();h=n.open_recovery(str(backing));n.verify_pair(h,identifier,False);n.close(h);h=None
        need(equal_base(base,observe()),'BEFORE_ATTACH_BASELINE');custody()
        checks['recovery_open_preflight']=True
        # Flush exact synthetic recovery identity before handing off. No live
        # parent VHD handle remains when the attaching child is launched.
        record={'run':RUN,'parent':os.getpid(),'backing':str(backing),'identifier':str(identifier),'root_id':list(rid),'file_id':list(fid),'source_sha256':file_digest(__file__),'baseline_sha256':hashlib.sha256(json.dumps(base,sort_keys=True).encode()).hexdigest()}
        with claim.open('r+',encoding='ascii') as f:
            need(f.read()=='RESERVED\n','CLAIM_CHANGED');f.seek(0);json.dump(record,f,sort_keys=True);f.truncate();f.flush();os.fsync(f.fileno())
        checks['identity_journal_flushed']=True
        stage='spawn';spawned=True
        env={k:os.environ[k] for k in ('SystemRoot','WINDIR','TEMP','TMP','USERPROFILE','LOCALAPPDATA','APPDATA','SystemDrive','RUNNER_TEMP','GITHUB_ACTIONS','RUNNER_ENVIRONMENT','RUNNER_OS','GITHUB_RUN_ATTEMPT','GITHUB_EVENT_NAME','GITHUB_RUN_ID') if k in os.environ}
        env['PATH']=str(pathlib.Path(os.environ['SystemRoot'])/'System32')
        proc=subprocess.Popen([sys.executable,'-I','-B',str(pathlib.Path(__file__).resolve()),'--owned-child'],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,close_fds=True,creationflags=0x8)
        q=queue.Queue(1)
        def read_ready():
            try:q.put(proc.stdout.readline(1024))
            except Exception:q.put(b'')
        threading.Thread(target=read_ready,daemon=True).start()
        stage='ready'
        try:raw=q.get(timeout=22)
        except queue.Empty:raise Hold('READY_TIMEOUT') from None
        device=ready_record(raw,proc.pid);need(proc.poll() is None,'CHILD_EXIT_BEFORE_OBSERVE')
        custody();verify_retained(base,observe(str(backing),device),str(backing),device);custody()
        checks['attached_mapping_verified']=True
        stage='owner_exit';need(proc.poll() is None,'CHILD_EXIT_BEFORE_FORCED_STOP');stop_child()
        need(proc.returncode==1,'FORCED_EXIT_CODE_UNCONFIRMED')
        checks['attaching_child_terminated']=True
        # Native attaching handle died with the child. Parent has not opened a
        # VHD handle since preflight. Storage observations are read-only.
        stage='retention';custody();verify_retained(base,observe(str(backing),device),str(backing),device);custody()
        checks['retained_after_owner_exit']=True
    except Exception as e:failure=stage+':'+(str(e) if isinstance(e,Hold) else type(e).__name__)
    finally:
        try:
            stop_child()
            if h is not None:n.close(h);h=None
            if fh is not None and stopped:
                custody();o=observe(str(backing));i=exact_image(o,str(backing))
                if i['attached']:
                    actual=i['device'];physical_number(actual)
                    verify_retained(base,observe(str(backing),actual),str(backing),actual,device)
                    custody();h=n.open_recovery(str(backing));n.verify_pair(h,identifier,True)
                    need(n.physical_path(h).casefold()==actual.casefold(),'RECOVERY_DEVICE_REBOUND')
                    verify_retained(base,observe(str(backing),actual),str(backing),actual,device);custody()
                    n.verify_pair(h,identifier,True);need(n.physical_path(h).casefold()==actual.casefold(),'RECOVERY_DEVICE_REBOUND')
                    n.detach_owned(h);n.close(h);h=None;checks['explicit_detach_returned']=True
                detached(base,observe(str(backing)),str(backing));checks['detached_baseline_restored']=True
                # Retain backing for every failed/ambiguous experiment, even if detached.
                if failure is None and checks.get('explicit_detach_returned') is True:
                    custody();need(list(root.iterdir())==[backing],'ROOT_CONTENT_CHANGED')
                    pins.delete_verified(backing,fh,fid,False);fh=None
                    need(not list(root.iterdir()),'ROOT_NOT_EMPTY');pins.delete_verified(root,rh,rid,True);rh=None;checks['scratch_removed']=True
        except Exception as e:cleanup=str(e) if isinstance(e,Hold) else type(e).__name__
        finally:
            try:
                if h is not None:n.close(h)
                pins.close_all()
            except Exception:cleanup=cleanup or 'HANDLE_CLOSE_FAILED'
            if proc is not None:
                for f in (proc.stdin,proc.stdout):
                    if f is not None and stopped:f.close()
    required=('fresh_backing_bound','recovery_open_preflight','identity_journal_flushed','attached_mapping_verified','attaching_child_terminated','retained_after_owner_exit','explicit_detach_returned','detached_baseline_restored','scratch_removed')
    ok=failure is None and cleanup is None and all(checks.get(k) is True for k in required)
    return dict(status='PASS' if ok else 'HOLD',classification='HOSTED_READONLY_SINGLE_OWNER_EXIT_RECOVERY_ONLY',checks=checks,failure=failure,cleanup_failure=cleanup,backing_may_remain=not checks.get('scratch_removed',False),child_stop_confirmed=stopped,core_changed=False,formatted=False,git_started=False,appcontainer_started=False,simultaneous_death_proven=False,native_pc_proven=False,run=RUN)
if __name__=='__main__':
    try:
        if sys.argv[1:]==['--owned-child']:child()
        else:
            need(not sys.argv[1:],'ARGUMENTS_FORBIDDEN');r=run();print('PROBE_RESULT '+json.dumps(r,sort_keys=True),flush=True);sys.exit(0 if r['status']=='PASS' else 3)
    except Exception as e:
        print('PROBE_RESULT '+json.dumps({'status':'HOLD','failure':str(e) if isinstance(e,Hold) else type(e).__name__,'run':RUN},sort_keys=True),flush=True);sys.exit(3)
