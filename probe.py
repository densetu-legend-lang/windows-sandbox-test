"""Source-only hosted writable-permanent trial; no personal PC use.
Embedded exact fixed modules. NOT AUTHORIZED.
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
_source = '"""Pure, source-only preflight guard; no OS operations, no execution authority.\nInput observations must later come from independently queried native APIs.\nNo device or filesystem operations in this module. An approval-bound adapter is absent.\n"""\nfrom dataclasses import dataclass\nfrom pathlib import PureWindowsPath\nimport re\nfrom functools import wraps\n\nclass Hold(ValueError): pass\n\ndef need(ok, label):\n    if not ok: raise Hold(label)\n\ndef terminal_on_hold(fn):\n    @wraps(fn)\n    def checked(self,*a,**kw):\n        try:return fn(self,*a,**kw)\n        except Hold as exc:\n            self.phase=\'HOLD\';self.last_hold=str(exc)\n            raise\n    return checked\n\ndef plain_text(s):\n    return isinstance(s,str) and bool(s) and s.strip()==s and \'\\x00\' not in s\n\ndef path(s):\n    need(plain_text(s),\'PATH_EMPTY\')\n    p=PureWindowsPath(s)\n    need(p.is_absolute() and len(p.drive)==2 and \'..\' not in p.parts and not any(\':\' in x for x in p.parts[1:]),\'PATH_NOT_LOCAL_CANONICAL\')\n    return str(p).casefold()\n\n@dataclass(frozen=True)\nclass Disk:\n    number:int\n    device_path:str\n    unique_id:str\n    size:int\n    bus:str\n    boot:bool\n    system:bool\n    readonly:bool\n    offline:bool\n    style:str\n\n@dataclass(frozen=True)\nclass Partition:\n    disk_number:int\n    number:int\n    offset:int\n    size:int\n    identity:str\n    kind:str\n    drive_letter:str\n    access_paths:tuple[str,...]\n\n@dataclass(frozen=True)\nclass Volume:\n    identity:str\n    filesystem:str\n    drive_letter:str\n    disk_number:int\n    partition_number:int\n    root_is_plain:bool\n\n@dataclass(frozen=True)\nclass Observation:\n    hosted:bool\n    elevated:bool\n    vhd_path:str\n    reverse_vhd_path:str\n    attached:bool\n    backing_file_identity:str\n    disks:tuple[Disk,...]\n    target_number:int\n    partitions:tuple[Partition,...]\n    target_volumes:tuple[Volume,...]\n    occupied_letters:frozenset[str]\n    # The native adapter must independently enumerate these; not self-reported by child.\n    baseline_other_mappings_unchanged:bool\n    exclusive_fresh_backing:bool\n    vhd_size:int\n    vhd_type:str\n\nclass Guard:\n    """Immutable expected identity and strict per-stage observations.\n    Stage names are not authority: an adapter must re-read before each operation,\n    not use stale objects, and stop on any failed observation or ambiguous result.\n    """\n    SIZE=128*1024*1024\n    def __init__(self, *, fresh_path, backing_file_identity, baseline_disks, baseline_letters, chosen_letter):\n        self.expected_path=path(fresh_path)\n        need(PureWindowsPath(fresh_path).name.lower()==\'empty.vhdx\',\'FIXED_NAME\')\n        need(re.fullmatch(r\'synthetic-vhd-[0-9a-f]{32}\',PureWindowsPath(fresh_path).parent.name) is not None,\'FRESH_NAME\')\n        need(plain_text(backing_file_identity),\'BACKING_ID\')\n        self.backing=backing_file_identity\n        self.base=tuple(baseline_disks);self.base_letters=frozenset(baseline_letters)\n        self.letter=chosen_letter\n        need(self.base and len({d.number for d in self.base})==len(self.base) and all(plain_text(d.device_path) for d in self.base),\'BASELINE_AMBIGUOUS\')\n        need(len({d.device_path.casefold() for d in self.base})==len(self.base),\'BASELINE_PATH_AMBIGUOUS\')\n        need(re.fullmatch(\'[D-Z]\',self.letter) is not None and self.letter not in self.base_letters,\'LETTER_NOT_FRESH\')\n        need(all(re.fullmatch(\'[A-Z]\',x) for x in self.base_letters),\'BASELINE_LETTERS\')\n        self.bound_number=None; self.bound_device=None; self.gpt_id=None; self.partition=None; self.volume_id=None; self.phase=\'NEW\';self.last_hold=None\n    def _disk(self,o,style):\n        need(o.hosted is True and o.elevated is True,\'HOSTED_ADMIN_REQUIRED\')\n        need(o.exclusive_fresh_backing is True and o.backing_file_identity==self.backing,\'BACKING_CUSTODY\')\n        need(o.attached is True and path(o.vhd_path)==self.expected_path and path(o.reverse_vhd_path)==self.expected_path,\'VHD_MAPPING\')\n        need(o.vhd_size==self.SIZE and o.vhd_type==\'Dynamic\',\'VHD_SHAPE\')\n        need(o.baseline_other_mappings_unchanged is True,\'BASELINE_MAPPING_CHANGED\')\n        need(len({d.number for d in o.disks})==len(o.disks),\'DUPLICATE_DISK\')\n        need(len(o.disks)==len(self.base)+1,\'DISK_SET_CHANGED\')\n        need({d for d in o.disks if d.number!=o.target_number}==set(self.base),\'BASELINE_DISKS_CHANGED\')\n        hits=[d for d in o.disks if d.number==o.target_number]\n        need(len(hits)==1,\'TARGET_NOT_UNIQUE\');d=hits[0]\n        need(d.number not in {b.number for b in self.base} and plain_text(d.device_path) and d.device_path.casefold() not in {b.device_path.casefold() for b in self.base},\'TARGET_PREEXISTING\')\n        need(d.bus==\'File Backed Virtual\' and d.size==self.SIZE and d.boot is False and d.system is False and d.readonly is False and d.offline is False,\'TARGET_NOT_OWNED_WRITABLE_VIRTUAL\')\n        need(d.style==style,\'PARTITION_STYLE\')\n        if self.bound_number is not None: need((d.number,d.device_path.casefold())==(self.bound_number,self.bound_device),\'TARGET_REBOUND\')\n        if style==\'GPT\':\n            need(plain_text(d.unique_id) and d.unique_id.casefold() not in {b.unique_id.casefold() for b in self.base if b.unique_id},\'GPT_ID_MISSING_OR_PREEXISTING\')\n            if self.gpt_id is not None: need(d.unique_id.casefold()==self.gpt_id,\'GPT_ID_CHANGED\')\n        return d\n    @terminal_on_hold\n    def before_initialize(self,o):\n        need(self.phase==\'NEW\',\'SEQUENCE\')\n        d=self._disk(o,\'RAW\')\n        need(not o.partitions and not o.target_volumes,\'RAW_NOT_EMPTY\')\n        need(o.occupied_letters==self.base_letters,\'LETTER_SET_CHANGED\')\n        self.bound_number=d.number;self.bound_device=d.device_path.casefold();self.phase=\'INITIALIZE_CHECKED\'\n        return d\n    @terminal_on_hold\n    def before_partition(self,o):\n        need(self.phase==\'INITIALIZE_CHECKED\',\'SEQUENCE\');d=self._disk(o,\'GPT\')\n        # Windows may create a small MSR automatically. Never select it for format.\n        need(len(o.partitions)<=1 and all(p.disk_number==d.number and p.kind==\'MSR\' and p.number>0 and 0<p.size<=16*1024*1024 and p.offset>0 and p.offset+p.size<=d.size and not p.drive_letter and not p.access_paths for p in o.partitions),\'UNEXPECTED_GPT_PARTITION\')\n        need(not o.target_volumes and o.occupied_letters==self.base_letters,\'VOLUME_OR_LETTER_UNEXPECTED\')\n        self.gpt_id=d.unique_id.casefold();self.phase=\'PARTITION_CHECKED\'\n        return d\n    def _data_partition(self,o,d,letter):\n        need(len({p.number for p in o.partitions})==len(o.partitions) and all(p.disk_number==d.number and p.number>0 and p.offset>0 and p.size>0 and p.offset+p.size<=d.size for p in o.partitions),\'PARTITION_SET\')\n        msr=[p for p in o.partitions if p.kind==\'MSR\'];data=[p for p in o.partitions if p.kind==\'BasicData\']\n        need(len(msr)<=1 and len(data)==1 and len(o.partitions)==len(msr)+1 and all(p.size<=16*1024*1024 and not p.drive_letter and not p.access_paths for p in msr),\'PARTITION_TYPES\')\n        p=data[0];need(plain_text(p.identity) and p.size>=32*1024*1024 and p.drive_letter==letter,\'DATA_PARTITION_ID_OR_LETTER\')\n        need(all(p.offset+p.size<=m.offset or m.offset+m.size<=p.offset for m in msr),\'PARTITION_OVERLAP\')\n        identity=(p.disk_number,p.number,p.offset,p.size,p.identity.casefold())\n        if self.partition is not None:need(identity==self.partition,\'PARTITION_REBOUND\')\n        # Access paths may contain the exact volume GUID and the selected root only.\n        # An adapter must independently classify/normalize volume GUID paths.\n        roots=[x for x in p.access_paths if re.fullmatch(r\'[A-Z]:\\\\\',x)]\n        need(roots==([self.letter+\':\\\\\'] if letter else []),\'PARTITION_ACCESS_PATH\')\n        need(all(re.fullmatch(r\'\\\\\\\\\\?\\\\Volume\\{[0-9a-fA-F-]{36}\\}\\\\\',x) or x in roots for x in p.access_paths),\'UNEXPECTED_MOUNT_PATH\')\n        return p,identity\n    @terminal_on_hold\n    def before_format(self,o):\n        need(self.phase==\'PARTITION_CHECKED\',\'SEQUENCE\');d=self._disk(o,\'GPT\');p,identity=self._data_partition(o,d,\'\')\n        need(o.occupied_letters==self.base_letters,\'LETTER_SET_CHANGED\')\n        # Format-Volume -Partition must be available and use this exact partition object.\n        need(len(o.target_volumes)<=1 and all(v.disk_number==d.number and v.partition_number==p.number and v.filesystem in (\'\',\'RAW\',\'Unknown\') and not v.drive_letter for v in o.target_volumes),\'VOLUME_ALREADY_FORMATTED_OR_WRONG\')\n        self.partition=identity;self.phase=\'FORMAT_CHECKED\';return p\n    @terminal_on_hold\n    def before_assign(self,o):\n        need(self.phase==\'FORMAT_CHECKED\',\'SEQUENCE\');d=self._disk(o,\'GPT\');p,_=self._data_partition(o,d,\'\')\n        v=self._volume(o,d,p,\'\');need(o.occupied_letters==self.base_letters,\'LETTER_SET_CHANGED\')\n        self.volume_id=v.identity.casefold();self.phase=\'ASSIGN_CHECKED\';return p\n    def _volume(self,o,d,p,letter):\n        need(len(o.target_volumes)==1,\'VOLUME_COUNT\');v=o.target_volumes[0]\n        need(plain_text(v.identity) and v.filesystem==\'NTFS\' and v.drive_letter==letter and v.disk_number==d.number and v.partition_number==p.number,\'VOLUME_MAPPING\')\n        if self.volume_id is not None:need(v.identity.casefold()==self.volume_id,\'VOLUME_REBOUND\')\n        return v\n    @terminal_on_hold\n    def before_synthetic_write(self,o):\n        need(self.phase==\'ASSIGN_CHECKED\',\'SEQUENCE\');d=self._disk(o,\'GPT\');p,_=self._data_partition(o,d,self.letter);v=self._volume(o,d,p,self.letter)\n        need(o.occupied_letters==self.base_letters|{self.letter} and v.root_is_plain is True,\'ROOT_OR_MAPPING_UNCONFIRMED\')\n        self.phase=\'WRITE_CHECKED\';return v\n    @terminal_on_hold\n    def before_detach(self,o,*,children_stopped,marker_closed):\n        need(self.phase==\'WRITE_CHECKED\',\'SEQUENCE\');d=self._disk(o,\'GPT\');p,_=self._data_partition(o,d,self.letter);v=self._volume(o,d,p,self.letter)\n        need(children_stopped is True and marker_closed is True,\'STOP_OR_HANDLE_UNCONFIRMED\')\n        need(o.occupied_letters==self.base_letters|{self.letter} and v.root_is_plain is True,\'ROOT_OR_MAPPING_UNCONFIRMED\')\n        self.phase=\'DETACH_CHECKED\';return self.expected_path\n    @terminal_on_hold\n    def abort_detach(self,o,*,children_stopped,marker_closed):\n        """Only a previously held owned VHD may be retired after a failure.\n        Does not permit further disk mutation, and ambiguity retains evidence.\n        No cleanup of a volume whose backing/disk identity was never bound.\n        """\n        need(self.phase==\'HOLD\' and self.bound_number is not None,\'ABORT_WITHOUT_BOUND_TARGET\')\n        need(children_stopped is True and marker_closed is True,\'STOP_OR_HANDLE_UNCONFIRMED\')\n        need(o.hosted is True and o.elevated is True and o.attached is True and o.exclusive_fresh_backing is True and o.backing_file_identity==self.backing,\'ABORT_BACKING_UNCONFIRMED\')\n        need(path(o.vhd_path)==self.expected_path and path(o.reverse_vhd_path)==self.expected_path and o.target_number==self.bound_number,\'ABORT_MAPPING\')\n        need(o.vhd_size==self.SIZE and o.vhd_type==\'Dynamic\',\'ABORT_VHD_SHAPE\')\n        matches=[d for d in o.disks if d.number==self.bound_number]\n        need(len(matches)==1 and len(o.disks)==len(self.base)+1 and {d for d in o.disks if d.number!=self.bound_number}==set(self.base),\'ABORT_DISK_SET\')\n        d=matches[0]\n        need(d.device_path.casefold()==self.bound_device and d.bus==\'File Backed Virtual\' and d.size==self.SIZE and d.boot is False and d.system is False,\'ABORT_TARGET_REBOUND\')\n        need(o.baseline_other_mappings_unchanged is True,\'ABORT_BASELINE_MAPPING_CHANGED\')\n        self.phase=\'DETACH_CHECKED\';return self.expected_path\n    @terminal_on_hold\n    def after_detach(self,*,attached,backing_file_identity,remaining_disks,occupied_letters,other_mappings_unchanged):\n        need(self.phase==\'DETACH_CHECKED\',\'SEQUENCE\')\n        need(attached is False and backing_file_identity==self.backing,\'DETACH_OR_BACKING_UNCONFIRMED\')\n        need(set(remaining_disks)==set(self.base) and len(remaining_disks)==len(self.base) and occupied_letters==self.base_letters and other_mappings_unchanged is True,\'BASELINE_NOT_RESTORED\')\n        self.phase=\'CLEANUP_ELIGIBLE\';return True\n'
assert hashlib.sha256(_source.encode("utf-8")).hexdigest() == '9caf115a06ffd7266c17f34d270bb78abc4f4b3e4c555d124f9414a621c8a1cd'
_module = types.ModuleType('volume_guard')
_module.__file__ = 'volume_guard.py'
sys.modules['volume_guard'] = _module
exec(compile(_source, _module.__file__, "exec"), _module.__dict__)
_source = '"""Hosted-only source candidate. Never run on local Windows. No Git, AppContainer or Core.\nAll storage mutations are exact-object and guarded by independently read observations.\n"""\nimport ctypes as C\nimport hashlib,json,os,pathlib,re,stat,subprocess,sys,uuid,time\nfrom virtdisk_backend import Native, Hold, need, StorageType, GUID, MICROSOFT, Open, Attach, Info, P,D, SIZE, canonical_backing, physical_number\nfrom hosted_readonly_trial import Pins, plain\nimport volume_guard as G\nAPPROVED=False\nRUN=\'R03_VIRTDISK_WRITABLE_DUAL_ID_REPAIR_20261205_1\'\nSTAGE_PS=\'# Source-only, invoked by the fixed hosted supervisor. No arbitrary commands.\\n$ErrorActionPreference=\\\'Stop\\\'\\n$ProgressPreference=\\\'SilentlyContinue\\\'\\n$WarningPreference=\\\'SilentlyContinue\\\'\\n[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)\\n[Console]::InputEncoding=[Text.UTF8Encoding]::new($false)\\nfunction Need([bool]$ok,[string]$tag) { if(-not $ok){throw $tag} }\\nfunction NoLetter($x){ if([string]$x -eq [string][char]0){return \\\'\\\'};return [string]$x }\\nfunction DiskRow($d){[ordered]@{number=[int]$d.Number;path=[string]$d.Path;id=[string]$d.UniqueId;size=[uint64]$d.Size;bus=[string]$d.BusType;style=[string]$d.PartitionStyle;boot=[bool]$d.IsBoot;system=[bool]$d.IsSystem;readonly=[bool]$d.IsReadOnly;offline=[bool]$d.IsOffline}}\\nfunction PartRow($p){[ordered]@{disk=[int]$p.DiskNumber;number=[int]$p.PartitionNumber;id=[string]$p.Guid;offset=[uint64]$p.Offset;size=[uint64]$p.Size;type=[string]$p.GptType;letter=(NoLetter $p.DriveLetter);paths=@($p.AccessPaths|Where-Object{$_}|Sort-Object)}}\\nfunction VolRow($v){[ordered]@{id=[string]$v.UniqueId;fs=[string]$v.FileSystem;letter=(NoLetter $v.DriveLetter);path=[string]$v.Path;size=[uint64]$v.Size}}\\nfunction Img($x){[ordered]@{image=[string]$x.ImagePath;device=[string]$x.DevicePath;attached=[bool]$x.Attached;size=[uint64]$x.Size;storage=[int]$x.StorageType}}\\nfunction Json($x){ ConvertTo-Json -InputObject $x -Depth 12 -Compress }\\nNeed ($env:GITHUB_ACTIONS -eq \\\'true\\\' -and $env:RUNNER_ENVIRONMENT -eq \\\'github-hosted\\\' -and $env:RUNNER_OS -eq \\\'Windows\\\' -and $env:GITHUB_RUN_ATTEMPT -eq \\\'1\\\' -and $env:GITHUB_EVENT_NAME -eq \\\'push\\\') \\\'HOSTED_FIRST_PUSH_REQUIRED\\\'\\nNeed (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) \\\'ADMIN_REQUIRED\\\'\\nforeach($n in @(\\\'Get-Disk\\\',\\\'Get-Partition\\\',\\\'Get-Volume\\\',\\\'Get-DiskImage\\\',\\\'Initialize-Disk\\\',\\\'New-Partition\\\',\\\'Format-Volume\\\',\\\'Set-Partition\\\')){Need ([bool](Get-Command $n -Module Storage -ErrorAction SilentlyContinue)) \\\'STORAGE_UNAVAILABLE\\\'}\\nNeed ((Get-Command Get-DiskImage -Module Storage).Parameters.ContainsKey(\\\'ImagePath\\\') -and (Get-Command Get-DiskImage -Module Storage).Parameters.ContainsKey(\\\'DevicePath\\\') -and (Get-Command Get-Volume -Module Storage).Parameters.ContainsKey(\\\'Partition\\\') -and (Get-Command Format-Volume -Module Storage).Parameters.ContainsKey(\\\'Partition\\\')) \\\'OBJECT_PARAMETERS_UNAVAILABLE\\\'\\nforeach($n in @(\\\'Initialize-Disk\\\',\\\'New-Partition\\\',\\\'Set-Partition\\\')){Need ((Get-Command $n -Module Storage).Parameters.ContainsKey(\\\'InputObject\\\')) \\\'OBJECT_PARAMETERS_UNAVAILABLE\\\'}\\nNeed (-not (Get-Service -Name ClusSvc -ErrorAction SilentlyContinue|Where-Object Status -eq Running)) \\\'CLUSTER_RUNNING\\\'\\n$stage=$env:R03_STAGE\\nNeed ($stage -in @(\\\'observe\\\',\\\'initialize\\\',\\\'partition\\\',\\\'format\\\',\\\'assign\\\')) \\\'STAGE_INVALID\\\'\\n$backing=$env:R03_OBSERVE_IMAGE;$device=$env:R03_OBSERVE_DEVICE\\n$ds=@(Storage\\\\Get-Disk|Sort-Object Number);$ps=@(Storage\\\\Get-Partition|Sort-Object DiskNumber,PartitionNumber);$vs=@(Storage\\\\Get-Volume|Sort-Object UniqueId)\\n$r=[ordered]@{disks=@($ds|ForEach-Object{DiskRow $_});partitions=@($ps|ForEach-Object{PartRow $_});volumes=@($vs|ForEach-Object{VolRow $_});letters=@([IO.DriveInfo]::GetDrives()|ForEach-Object{$_.Name.Substring(0,1).ToUpperInvariant()}|Sort-Object -Unique);images=@();target_volumes=@();root_is_plain=$false;ps_letters=@(Get-PSDrive -PSProvider FileSystem|ForEach-Object{$_.Name.ToUpperInvariant()}|Sort-Object -Unique)}\\n$target=$null;$part=$null\\nif($backing){\\n    $f=@(Storage\\\\Get-DiskImage -ImagePath $backing);Need ($f.Count -eq 1) \\\'FORWARD_NOT_UNIQUE\\\';$r.images+=,(Img $f[0])\\n}\\nif($device){\\n    Need ($device -match \\\'^\\\\\\\\\\\\\\\\\\\\.\\\\\\\\PhysicalDrive(0|[1-9][0-9]{0,8})$\\\') \\\'DEVICE_PATH\\\';$num=[int]$Matches[1]\\n    $reverse=@(Storage\\\\Get-DiskImage -DevicePath $device);Need ($reverse.Count -eq 1) \\\'REVERSE_NOT_UNIQUE\\\';$r.images+=,(Img $reverse[0])\\n    $hits=@($ds|Where-Object Number -eq $num);Need ($hits.Count -eq 1) \\\'TARGET_COUNT\\\';$target=$hits[0]\\n    $data=@($ps|Where-Object{$_.DiskNumber -eq $num -and [string]$_.GptType -eq \\\'{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}\\\'})\\n    Need ($data.Count -le 1) \\\'DATA_PARTITION_COUNT\\\'\\n    if($data.Count -eq 1){\\n       $part=$data[0]\\n       # A raw volume may not be enumerated. If enumeration is incomplete the\\n       # independent all-volume baseline check will fail closed before mutation.\\n       $tv=@(Storage\\\\Get-Volume -Partition $part -ErrorAction SilentlyContinue)\\n       Need ($tv.Count -le 1) \\\'TARGET_VOLUME_COUNT\\\'\\n       foreach($v in $tv){$vr=VolRow $v;$vr[\\\'disk\\\']=[int]$part.DiskNumber;$vr[\\\'partition\\\']=[int]$part.PartitionNumber;$r.target_volumes+=,$vr}\\n       $letter=NoLetter $part.DriveLetter\\n       if($letter){\\n          Need ($letter -match \\\'^[D-Z]$\\\') \\\'LETTER_SHAPE\\\'\\n          $rev=@(Storage\\\\Get-Partition -DriveLetter $letter);Need ($rev.Count -eq 1 -and $rev[0].DiskNumber -eq $num -and $rev[0].Guid -eq $part.Guid -and $rev[0].Offset -eq $part.Offset -and $rev[0].Size -eq $part.Size) \\\'LETTER_REVERSE_MAPPING\\\'\\n          $ri=Get-Item -LiteralPath ($letter+\\\':\\\\\\\') -Force\\n          $r.root_is_plain=($ri.PSIsContainer -and -not ($ri.Attributes -band [IO.FileAttributes]::ReparsePoint))\\n       }\\n    }\\n}\\n$snapshot=Json $r\\nif($stage -eq \\\'observe\\\'){$snapshot;exit 0}\\n# Python independently checked the previous complete snapshot, including the\\n# unchanged baseline and exact native VHD device. Compare immediately before\\n# invoking a fixed cmdlet on the freshly read object, never a supplied number.\\n$expected=[Console]::In.ReadToEnd()\\nNeed ($snapshot -ceq $expected) \\\'SNAPSHOT_CHANGED_NO_MUTATION\\\'\\nNeed ($target -and $r.images.Count -eq 2 -and $r.images[0].attached -and $r.images[1].attached -and $r.images[0].image -ieq $backing -and $r.images[1].image -ieq $backing -and $r.images[0].device -ieq $device -and $r.images[1].device -ieq $device) \\\'MAPPING_CHANGED\\\'\\nNeed ([string]$target.BusType -eq \\\'File Backed Virtual\\\' -and [uint64]$target.Size -eq 128MB -and -not $target.IsBoot -and -not $target.IsSystem -and -not $target.IsOffline -and -not $target.IsReadOnly) \\\'TARGET_SHAPE\\\'\\nswitch($stage){\\n \\\'initialize\\\' {Need ([string]$target.PartitionStyle -eq \\\'RAW\\\' -and @($ps|Where-Object DiskNumber -eq $target.Number).Count -eq 0) \\\'RAW_REQUIRED\\\';Storage\\\\Initialize-Disk -InputObject $target -PartitionStyle GPT -Confirm:$false|Out-Null}\\n \\\'partition\\\' {Need ([string]$target.PartitionStyle -eq \\\'GPT\\\' -and -not $part) \\\'GPT_NO_DATA_REQUIRED\\\';Storage\\\\New-Partition -InputObject $target -UseMaximumSize -GptType \\\'{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}\\\'|Out-Null}\\n \\\'format\\\' {Need ($part -and [string]$target.PartitionStyle -eq \\\'GPT\\\' -and -not (NoLetter $part.DriveLetter)) \\\'UNMOUNTED_DATA_REQUIRED\\\';Storage\\\\Format-Volume -Partition $part -FileSystem NTFS -NewFileSystemLabel \\\'SYNTHETIC\\\' -Confirm:$false|Out-Null}\\n \\\'assign\\\' {$letter=$env:R03_LETTER;Need ($part -and [string]$target.PartitionStyle -eq \\\'GPT\\\' -and -not (NoLetter $part.DriveLetter) -and $r.target_volumes.Count -eq 1 -and $r.target_volumes[0].fs -eq \\\'NTFS\\\' -and $letter -match \\\'^[D-Z]$\\\' -and $letter -notin $r.letters -and $letter -notin $r.ps_letters) \\\'FRESH_NTFS_LETTER_REQUIRED\\\';Storage\\\\Set-Partition -InputObject $part -NewDriveLetter ([char]$letter) -Confirm:$false|Out-Null}\\n}\\n\\\'{"mutation_returned":true}\\\'\\n\'\nclass WriteNative(Native):\n    def open_writable_owned(self,backing):\n        st=StorageType(3,GUID.of(MICROSOFT));p=Open();p.version=2;p.v2.readonly=0;h=P()\n        self.status(self._open(C.byref(st),canonical_backing(backing),0,0,C.byref(p),C.byref(h)),\'OPEN_WRITABLE\')\n        return self.valid_handle(h)\n    def attach_writable_owned(self,h):\n        p=Attach(1,0);self.status(self._attach(self.valid_handle(h),None,0x2,0,C.byref(p),None),\'ATTACH_WRITABLE_NO_LETTER\')\n\n    def info(self,h,version):\n        if version!=14:return super().info(h,version)\n        i=Info();i.version=14;n=D(C.sizeof(i));used=D()\n        self.status(self._info(self.valid_handle(h),C.byref(n),C.byref(i),C.byref(used)),\'GET_INFO_14\')\n        need(i.version==14,\'INFO_VERSION_CHANGED\')\n        # GUID occupies bytes 8..23 in the already verified native ABI.\n        need(24<=used.value<=C.sizeof(i),\'INFO_14_SIZE\')\n        return i.data\n    def sample(self,h,loaded):\n        # In post-init observation only, do not stop at legacy-ID inequality.\n        # All shape and ownership checks remain independent of both identifiers.\n        a=self.info(h,2).identifier.value();b=self.info(h,14).identifier.value()\n        need(self.info(h,1).size.virtual==SIZE,\'VHD_SIZE_MISMATCH\')\n        st=self.info(h,6).storage;need(st.device==3 and st.vendor.value()==MICROSOFT,\'VHD_PROVIDER_MISMATCH\')\n        need(self.info(h,7).scalar==3,\'NOT_DYNAMIC\')\n        need(self.info(h,13).scalar==int(loaded),\'LOADED_STATE_MISMATCH\')\n        return (a,b)\n\nclass DualIdentity:\n    """Stable VHDX identity + exactly one observed legacy-ID transition.\n    Caller must also retain file custody, handle, physical mapping and Guard.\n    No reset, wildcard, or fallback is provided.\n    """\n    def __init__(self,identifier):\n        need(isinstance(identifier,uuid.UUID) and identifier.version==4,\'CREATE_ID_TYPE\')\n        self.created=identifier;self.legacy=identifier;self.phase=\'PRE_INIT\';self.transition=None\n    def _pair(self,ids):\n        need(isinstance(ids,tuple) and len(ids)==2 and all(isinstance(x,uuid.UUID) and x.int!=0 for x in ids),\'DUAL_ID_INVALID\')\n        need(ids[1]==self.created,\'VIRTUAL_DISK_ID_CHANGED\')\n        return ids[0]\n    def check(self,ids):\n        try:\n            need(self.phase in (\'PRE_INIT\',\'POST_INIT\'),\'DUAL_ID_TERMINAL\')\n            need(self._pair(ids)==self.legacy,\'LEGACY_ID_CHANGED_OUTSIDE_INIT\')\n        except Hold:\n            self.phase=\'HOLD\';raise\n    def confirm_initialize(self,first,second,guard,*,initialize_returned):\n        try:\n            need(self.phase==\'PRE_INIT\' and self.transition is None,\'INIT_TRANSITION_REPEATED\')\n            need(initialize_returned is True and guard.phase==\'PARTITION_CHECKED\' and guard.bound_number is not None and bool(guard.bound_device) and bool(guard.gpt_id),\'INIT_MAPPING_NOT_CONFIRMED\')\n            after=self._pair(first);need(self._pair(second)==after,\'POST_INIT_ID_UNSTABLE\')\n            # Only the legacy field may change; the creation UUID never changes.\n            self.transition={\'identifier_2_before\':str(self.legacy),\'identifier_2_after\':str(after),\'virtual_disk_id_14\':str(self.created)}\n            self.legacy=after;self.phase=\'POST_INIT\'\n        except Hold:\n            self.phase=\'HOLD\';raise\n\nclass RetirePins(Pins):\n    def delete_verified(self,path,h,identity,dir):\n        # Reopen with DELETE access after releasing the non-delete-sharing pin.\n        # The replacement is checked BEFORE marking deletion; deletion applies\n        # to the exact checked handle, never a subsequent path lookup.\n        self.verify_path(path,h,identity,dir)\n        self.close(h)\n        delete=P(self._create(str(path),0x10000,3,None,3,0x02200000,None));self.native.valid_handle(delete);self.handles.append(delete)\n        try:\n            need(self.identity(delete,dir)==identity,\'DELETE_IDENTITY_CHANGED\')\n            f=self.native.k.SetFileInformationByHandle;f.argtypes=[P,C.c_int,P,D];f.restype=C.c_int32\n            flag=C.c_ubyte(1)\n            need(f(delete,4,C.byref(flag),C.sizeof(flag))!=0,\'HANDLE_DELETE_FAILED\')\n        finally:self.close(delete)\n        need(not os.path.lexists(path),\'OWNED_PATH_REMAINS\')\n\ndef hosted():\n    return os.name==\'nt\' and all(os.environ.get(k)==v for k,v in {\'GITHUB_ACTIONS\':\'true\',\'RUNNER_ENVIRONMENT\':\'github-hosted\',\'RUNNER_OS\':\'Windows\',\'GITHUB_RUN_ATTEMPT\':\'1\',\'GITHUB_EVENT_NAME\':\'push\'}.items()) and str(os.environ.get(\'GITHUB_RUN_ID\',\'\')).isdigit()\n\ndef invoke(stage,backing=\'\',device=\'\',letter=\'\',expected=\'\'):\n    need(APPROVED is True and hosted(),\'HOSTED_APPROVAL_REQUIRED\')\n    need(stage in (\'observe\',\'initialize\',\'partition\',\'format\',\'assign\'),\'STAGE\')\n    if stage!=\'observe\':need(bool(expected) and bool(backing) and bool(device),\'MUTATION_INPUTS\')\n    root=pathlib.Path(os.environ[\'SystemRoot\']);ps=root/\'System32\'/\'WindowsPowerShell\'/\'v1.0\'/\'powershell.exe\'\n    env={k:os.environ[k] for k in (\'SystemRoot\',\'WINDIR\',\'TEMP\',\'TMP\',\'USERPROFILE\',\'LOCALAPPDATA\',\'APPDATA\',\'ProgramFiles\',\'ProgramData\',\'SystemDrive\',\'COMPUTERNAME\',\'USERNAME\',\'USERDOMAIN\',\'HOMEDRIVE\',\'HOMEPATH\',\'PSModulePath\',\'GITHUB_ACTIONS\',\'RUNNER_ENVIRONMENT\',\'RUNNER_OS\',\'GITHUB_RUN_ATTEMPT\',\'GITHUB_EVENT_NAME\') if k in os.environ}\n    env.update(PATH=str(root/\'System32\'),R03_STAGE=stage,R03_OBSERVE_IMAGE=backing,R03_OBSERVE_DEVICE=device,R03_LETTER=letter)\n    # On any timeout or nonzero exit, supervisor retains backing (even if it\n    # observes detach) because a storage provider operation might be in flight.\n    p=subprocess.run([str(ps),\'-NoProfile\',\'-NonInteractive\',\'-Command\',STAGE_PS],input=expected.encode(\'utf-8\'),env=env,capture_output=True,timeout=18)\n    need(p.returncode==0 and len(p.stdout)<=1024*1024,\'STORAGE_STAGE_FAILED_\'+stage+\'_\'+str(p.returncode))\n    raw=p.stdout.decode(\'utf-8-sig\').rstrip(\'\\r\\n\');data=json.loads(raw)\n    if stage==\'observe\':\n        need(type(data) is dict and set(data)=={\'disks\',\'partitions\',\'volumes\',\'letters\',\'images\',\'target_volumes\',\'root_is_plain\',\'ps_letters\'},\'OBSERVATION_SCHEMA\')\n        need(all(type(data[k]) is list for k in (\'disks\',\'partitions\',\'volumes\',\'letters\',\'images\',\'target_volumes\',\'ps_letters\')) and type(data[\'root_is_plain\']) is bool,\'OBSERVATION_TYPES\')\n    else:need(data=={\'mutation_returned\':True},\'MUTATION_RETURN_UNCONFIRMED\')\n    return raw,data\n\ndef disk(d):return G.Disk(d[\'number\'],d[\'path\'],d[\'id\'],d[\'size\'],d[\'bus\'],d[\'boot\'],d[\'system\'],d[\'readonly\'],d[\'offline\'],d[\'style\'])\ndef part(p):\n    kind={\'{e3c9e316-0b5c-4db8-817d-f92df00215ae}\':\'MSR\',\'{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}\':\'BasicData\'}.get(p[\'type\'].lower(),\'Unknown\')\n    return G.Partition(p[\'disk\'],p[\'number\'],p[\'offset\'],p[\'size\'],p[\'id\'],kind,p[\'letter\'],tuple(p[\'paths\']))\ndef letter_set(o):\n    need(len(o[\'letters\'])==len(set(o[\'letters\'])) and all(re.fullmatch(\'[A-Z]\',x) for x in o[\'letters\']),\'LETTER_SCHEMA\')\n    return frozenset(o[\'letters\'])\ndef free_letter(b):\n    occupied=letter_set(b)|frozenset(b[\'ps_letters\'])|{p[\'letter\'] for p in b[\'partitions\']}|{v[\'letter\'] for v in b[\'volumes\']}\n    found=next((x for x in \'ZYXWVUTSRQPONMLKJIHGFED\' if x not in occupied),None);need(found is not None,\'NO_FREE_LETTER\');return found\n\ndef make_observation(base,o,backing,device,identity):\n    n=physical_number(device);expected=canonical_backing(backing).casefold()\n    need(len(o[\'images\'])==2,\'IMAGE_COUNT\')\n    for i in o[\'images\']:\n        need(i[\'attached\'] is True and i[\'storage\']==3 and i[\'size\']==SIZE and canonical_backing(i[\'image\']).casefold()==expected and physical_number(i[\'device\'])==n,\'IMAGE_MAPPING\')\n    need(len(o[\'target_volumes\'])<=1,\'TARGET_VOLUME_COUNT\')\n    target_ids=[];vol=[]\n    for v in o[\'target_volumes\']:\n        need(v[\'id\'] and v[\'id\'] not in {b[\'id\'] for b in base[\'volumes\']},\'VOLUME_PREEXISTING\')\n        matches=[x for x in o[\'volumes\'] if x[\'id\']==v[\'id\']]\n        need(len(matches)==1 and matches[0]=={k:v[k] for k in (\'id\',\'fs\',\'letter\',\'path\',\'size\')},\'VOLUME_FORWARD_REVERSE\')\n        target_ids.append(v[\'id\']);vol.append(G.Volume(v[\'id\'],v[\'fs\'],v[\'letter\'],v[\'disk\'],v[\'partition\'],o[\'root_is_plain\']))\n    others=[x for x in o[\'volumes\'] if x[\'id\'] not in target_ids]\n    unchanged=([x for x in o[\'partitions\'] if x[\'disk\']!=n]==base[\'partitions\'] and others==base[\'volumes\'])\n    # PSDrive may omit a new volume or include it; it may not introduce another root.\n    need(set(o[\'ps_letters\'])-set(base[\'ps_letters\'])<=set(o[\'letters\'])-set(base[\'letters\']) and set(base[\'ps_letters\'])<=set(o[\'ps_letters\']),\'PSDRIVE_BASELINE_CHANGED\')\n    need(len({d[\'number\'] for d in o[\'disks\']})==len(o[\'disks\']),\'DUPLICATE_DISKS\')\n    need(len({(p[\'disk\'],p[\'number\']) for p in o[\'partitions\']})==len(o[\'partitions\']),\'DUPLICATE_PARTITIONS\')\n    need(len({v[\'id\'] for v in o[\'volumes\']})==len(o[\'volumes\']),\'DUPLICATE_VOLUMES\')\n    return G.Observation(True,True,backing,o[\'images\'][1][\'image\'],True,identity,tuple(disk(d) for d in o[\'disks\']),n,tuple(part(p) for p in o[\'partitions\'] if p[\'disk\']==n),tuple(vol),letter_set(o),unchanged,True,SIZE,\'Dynamic\')\n\ndef detached(base,o,backing):\n    need(all(o[k]==base[k] for k in (\'disks\',\'partitions\',\'volumes\',\'letters\',\'ps_letters\')),\'BASELINE_NOT_RESTORED\')\n    need(not o[\'target_volumes\'] and len(o[\'images\'])==1,\'DETACH_SCHEMA\')\n    i=o[\'images\'][0];need(i[\'attached\'] is False and canonical_backing(i[\'image\']).casefold()==canonical_backing(backing).casefold(),\'DETACH_IMAGE\')\n    return True\n\ndef stage_check(guard,stage,o):\n    methods={\'initialize\':guard.before_initialize,\'partition\':guard.before_partition,\'format\':guard.before_format,\'assign\':guard.before_assign,\'marker\':guard.before_synthetic_write}\n    need(stage in methods,\'STAGE_UNKNOWN\');return methods[stage](o)\n'
assert hashlib.sha256(_source.encode("utf-8")).hexdigest() == '05ea227088869275ed706828c42dcf77c996fa17438d772b917590e7315ad149'
_module = types.ModuleType('write_components')
_module.__file__ = 'write_components.py'
sys.modules['write_components'] = _module
exec(compile(_source, _module.__file__, "exec"), _module.__dict__)
_source = '"""Pure stop and recovery evidence contract. No OS or filesystem operations.\nNot authority; actual trusted observations are mandatory. A receipt alone is\nnever a substitute for a retained live job/role observer. No restart execution.\n"""\nfrom dataclasses import dataclass\nimport re\n\nclass Hold(ValueError): pass\n\ndef need(ok,why):\n    if not ok: raise Hold(why)\n\n@dataclass(frozen=True)\nclass RecoveryBinding:\n    run: str\n    claim_sha: str\n    ready_sha: str\n    backing_identity: tuple\n    vhd_id: str\n    legacy_id: str\n    device: str\n    snapshot_sha: str\n\n    def validate(self):\n        need(type(self.run) is str and self.run.startswith(\'R03_\'),\'RUN\')\n        need(all(type(x) is str and re.fullmatch(\'[0-9a-f]{64}\',x) for x in (self.claim_sha,self.ready_sha,self.snapshot_sha)),\'HASH\')\n        need(type(self.backing_identity) is tuple and len(self.backing_identity)==3 and all(type(x) is int and 0<=x<=0xffffffff for x in self.backing_identity),\'FILE_ID\')\n        import uuid\n        for x in (self.vhd_id,self.legacy_id):\n            try:u=uuid.UUID(x)\n            except (ValueError,TypeError,AttributeError):raise Hold(\'UUID\') from None\n            need(str(u)==x and u.int!=0,\'UUID\')\n        need(type(self.device) is str and re.fullmatch(r\'\\\\\\\\\\.\\\\PhysicalDrive(0|[1-9][0-9]{0,8})\',self.device,re.I),\'DEVICE\')\n        return self\n\nclass RecoveryGate:\n    """Only a single synthetic hosted recovery sequence. Local integration must\n    additionally observe real retained Job and WFP custody; synthetic stop facts\n    never satisfy the local contract. Terminal HOLD means retain/no replay.\n    """\n    def __init__(self,binding):\n        self.binding=binding.validate();self.phase=\'BOUND\';self.reason=None\n    def step(self,event,binding,**facts):\n        try:\n            need(self.phase not in (\'HOLD\',\'RETIRED\'),\'TERMINAL\')\n            need(binding==self.binding,\'BINDING_CHANGED\')\n            rules={\n                (\'BOUND\',\'writer_stopped\'):(\'WRITER_STOPPED\',(\'writer_handle_signaled\',\'consumer_handle_live\',\'attached_exact\')),\n                (\'WRITER_STOPPED\',\'consumer_stopped\'):(\'STOPPED\',(\'writer_handle_signaled\',\'consumer_handle_signaled\',\'attached_exact\',\'no_mutation_inflight\')),\n                (\'STOPPED\',\'detach\'):(\'DETACH_ALLOWED\',(\'writer_handle_signaled\',\'consumer_handle_signaled\',\'journal_pinned\',\'native_mapping_exact\',\'both_ids_exact\',\'recovery_handle_bound\')),\n                (\'DETACH_ALLOWED\',\'detached\'):(\'DETACHED\',(\'explicit_detach_returned\',\'baseline_restored\',\'image_detached\')),\n                (\'DETACHED\',\'delete\'):(\'RETIRED\',(\'backing_identity_exact\',\'scratch_removed\')),\n            }\n            need((self.phase,event) in rules,\'ORDER\')\n            nxt,keys=rules[self.phase,event]\n            need(set(facts)==set(keys) and all(facts[k] is True for k in keys),\'MISSING_OBSERVATION\')\n            self.phase=nxt;return nxt\n        except Hold as e:\n            self.phase=\'HOLD\';self.reason=str(e);raise\n    def all_observers_lost(self):\n        self.phase=\'HOLD\';self.reason=\'LIVE_STOP_EVIDENCE_LOST_RETAIN_NO_AUTOMATIC_RECOVERY\'\n'
assert hashlib.sha256(_source.encode("utf-8")).hexdigest() == 'cc7696116966c4aa5c4ca02d452d6790daa3b41478570fc85277cbe7edaba5c2'
_module = types.ModuleType('recovery_gate')
_module.__file__ = 'recovery_gate.py'
sys.modules['recovery_gate'] = _module
exec(compile(_source, _module.__file__, "exec"), _module.__dict__)

"""Source-only hosted writable + permanent lifetime experiment, NOT AUTHORIZED.
Fresh 128MiB VHDX only; no Git, AppContainer, WFP, local PC or Core operations.
Previous read-only retention and writable nonpermanent trials are not replayed.
The previous writer and consumer finish first; a NEW fixed idle child is active in an unnamed kill-on-close Job at the last owner loss.
External witness holds only the exact child process query/wait handle, no Job or disk handle before owner death. Always retain backing for disposable runner teardown; no detach/delete or recovery authority.
"""
import ctypes as C
import hashlib,json,os,pathlib,queue,subprocess,sys,threading,time,uuid
import write_components as J
import volume_guard as G
import recovery_gate as R
from virtdisk_backend import P,D,Open,Attach,StorageType,GUID,MICROSOFT,Hold,need,canonical_backing,physical_number
APPROVED=True
RUN='R03_VHD_ACTIVE_CHILD_LAST_OWNER_LOSS_20261206_1'
class Native(J.WriteNative):
    def __init__(self):
        super().__init__();self._detach=self.v.DetachVirtualDisk
        self._detach.argtypes=[P,D,D];self._detach.restype=D
    def attach_writable_owned(self,h):
        p=Attach(1,0);self.status(self._attach(self.valid_handle(h),None,0x2|0x4,0,C.byref(p),None),'ATTACH_WRITABLE_PERMANENT_NO_LETTER')
    def open_recovery(self,backing):
        st=StorageType(3,GUID.of(MICROSOFT));p=Open();p.version=1;h=P()
        self.status(self._open(C.byref(st),canonical_backing(backing),0x40000|0x80000,0,C.byref(p),C.byref(h)),'OPEN_RECOVERY')
        return self.valid_handle(h)
    def detach_owned(self,h):self.status(self._detach(self.valid_handle(h),0,0),'DETACH_OWNED')

def permit():
    need(APPROVED is True,'SOURCE_ONLY_NOT_AUTHORIZED');need(J.hosted(),'HOSTED_FIRST_PUSH_REQUIRED')
    need(C.WinDLL('shell32.dll',winmode=0x800).IsUserAnAdmin()!=0,'ADMIN_REQUIRED');J.APPROVED=True

def sha(b):return hashlib.sha256(b).hexdigest()
def raw(obj):return (json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True)+'\n').encode('ascii')
def file_sha():return sha(pathlib.Path(__file__).read_bytes())
def control():
    t=pathlib.Path(os.environ['RUNNER_TEMP']);need(t.is_absolute() and t.resolve(strict=True)==t,'TEMP_CANONICAL')
    for p in (t,*t.parents):J.plain(p,True)
    return t/(RUN+'_'+os.environ['GITHUB_RUN_ID'])
def write_once(p,obj):
    b=raw(obj);need(len(b)<=1048576,'JOURNAL_TOO_LARGE')
    with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
    need(p.read_bytes()==b,'JOURNAL_READBACK');return sha(b)
def read_record(p):
    s=J.plain(p,False);need(s.st_nlink==1 and 0<s.st_size<=1048576,'JOURNAL_FILE_TYPE')
    b=p.read_bytes();need(len(b)==s.st_size,'JOURNAL_LENGTH');r=json.loads(b)
    need(type(r) is dict and raw(r)==b,'JOURNAL_CANONICAL');return r,sha(b)

def read_claim(c):
    x,h=read_record(c/'CLAIM.json')
    need(set(x)=={'run','parent','source','backing','identifier','root_id','file_id','baseline','letter'} and x['run']==RUN and x['source']==file_sha(),'CLAIM_IDENTITY')
    need(x['parent']==os.getppid() or x['parent']==os.getpid(),'CLAIM_PARENT')
    b=pathlib.Path(canonical_backing(x['backing']));need(b.parent.parent==c,'CLAIM_BACKING_SCOPE')
    u=uuid.UUID(x['identifier']);need(u.version==4 and str(u)==x['identifier'],'CLAIM_UUID')
    need(J.free_letter(x['baseline'])==x['letter'],'CLAIM_LETTER');return x,h,b,u

def observe_exact(n,pins,root,rh,rid,backing,fh,fid,base,device,identifier,legacy,snapshot=None,h=None):
    pins.verify_path(root,rh,rid,True);pins.verify_path(backing,fh,fid,False)
    _,o=J.invoke('observe',str(backing),device)
    if snapshot is not None:need(o==snapshot,'READY_STORAGE_CHANGED')
    obs=J.make_observation(base,o,str(backing),device,str(fid))
    d=next((x for x in obs.disks if x.number==obs.target_number),None)
    need(d is not None and not d.boot and not d.system and not d.readonly and not d.offline and d.bus=='File Backed Virtual' and d.style=='GPT','READY_DISK_SHAPE')
    need(obs.baseline_other_mappings_unchanged and set(x for x in obs.disks if x.number!=obs.target_number)==set(J.disk(x) for x in base['disks']) and len(obs.disks)==len(base['disks'])+1,'READY_BASELINE')
    need(obs.target_number not in {x['number'] for x in base['disks']} and d.device_path not in {x['path'] for x in base['disks']},'READY_PREEXISTING')
    # Do not accept the writer's snapshot as a standalone authority. Independently
    # apply the same existing GPT / partition / NTFS / free-root conditions.
    letter=J.free_letter(base)
    g=G.Guard(fresh_path=str(backing),backing_file_identity=str(fid),baseline_disks=tuple(J.disk(x) for x in base['disks']),baseline_letters=J.letter_set(base),chosen_letter=letter)
    disk=g._disk(obs,'GPT');part,_=g._data_partition(obs,disk,letter);volume=g._volume(obs,disk,part,letter)
    need(obs.occupied_letters==g.base_letters|{letter} and volume.root_is_plain is True,'READY_VOLUME_ROOT')
    if h is not None:need(n.sample(h,True)==(legacy,identifier) and n.physical_path(h).casefold()==device.casefold(),'RECOVERY_HANDLE_REBOUND')
    pins.verify_path(root,rh,rid,True);pins.verify_path(backing,fh,fid,False);return o

def writer():
    permit();c=control();claim,claim_sha,backing,identifier=read_claim(c);root=backing.parent
    n=Native();pins=J.RetirePins(n);vh=None;checks={};uncertain=False;deadline=time.monotonic()+100
    try:
        rh,rid=pins.open(root,True);fh,fid=pins.open(backing,False)
        need(list(rid)==claim['root_id'] and list(fid)==claim['file_id'],'WRITER_FILE_CUSTODY')
        base=claim['baseline'];letter=claim['letter'];ids=J.DualIdentity(identifier)
        guard=G.Guard(fresh_path=str(backing),backing_file_identity=str(fid),baseline_disks=tuple(J.disk(d) for d in base['disks']),baseline_letters=J.letter_set(base),chosen_letter=letter)
        def verify(loaded):
            pins.verify_path(root,rh,rid,True);pins.verify_path(backing,fh,fid,False);ids.check(n.sample(vh,loaded))
        invoke=J.invoke;stage_check=J.stage_check;make_observation=J.make_observation;plain=J.plain
        stage='attach';vh=n.open_writable_owned(str(backing));verify(False);need(invoke('observe')[1]==base,'BEFORE_ATTACH_BASELINE')
        attach_attempted=True;n.attach_writable_owned(vh);verify(True);device=n.physical_path(vh);checks['native_attachment_bound']=True
        def observe_bound():
            verify(True);need(n.physical_path(vh).casefold()==device.casefold(),'DEVICE_REBOUND')
            raw,o=invoke('observe',str(backing),device)
            verify(True);need(n.physical_path(vh).casefold()==device.casefold(),'DEVICE_REBOUND')
            return raw,make_observation(base,o,str(backing),device,str(fid))
        # Exact pre-init contract is unchanged. Only the proven GPT transition
        # may update the legacy comparison value, after independent mapping.
        stage='initialize';need(time.monotonic()<deadline,'HOSTED_OPERATION_BUDGET')
        raw,o=observe_bound();stage_check(guard,stage,o);verify(True)
        need(n.physical_path(vh).casefold()==device.casefold() and time.monotonic()<deadline,'PRE_INIT_BOUND_OR_BUDGET')
        uncertain=True;invoke(stage,str(backing),device,letter,raw);uncertain=False;checks['initialize_returned']=True
        stage='partition'
        def transition_sample():
            pins.verify_path(root,rh,rid,True);pins.verify_path(backing,fh,fid,False)
            need(n.physical_path(vh).casefold()==device.casefold(),'DEVICE_REBOUND')
            result=n.sample(vh,True)
            pins.verify_path(root,rh,rid,True);pins.verify_path(backing,fh,fid,False)
            need(n.physical_path(vh).casefold()==device.casefold(),'DEVICE_REBOUND')
            return result
        first=transition_sample();raw,observed=invoke('observe',str(backing),device)
        o=make_observation(base,observed,str(backing),device,str(fid));stage_check(guard,stage,o)
        second=transition_sample();ids.confirm_initialize(first,second,guard,initialize_returned=checks.get('initialize_returned'))
        verify(True);need(n.physical_path(vh).casefold()==device.casefold() and time.monotonic()<deadline,'PARTITION_BOUND_OR_BUDGET')
        checks['dual_id_transition_bound']=True
        uncertain=True;invoke(stage,str(backing),device,letter,raw);uncertain=False;checks['partition_returned']=True
        for stage in ('format','assign'):
            need(time.monotonic()<deadline,'HOSTED_OPERATION_BUDGET')
            raw,o=observe_bound();stage_check(guard,stage,o)
            need(time.monotonic()<deadline,'HOSTED_OPERATION_BUDGET')
            if stage=='assign':need(letter not in o.occupied_letters,'LETTER_OCCUPIED')
            uncertain=True;invoke(stage,str(backing),device,letter,raw);uncertain=False;checks[stage+'_returned']=True
        stage='marker';need(time.monotonic()<deadline,'HOSTED_OPERATION_BUDGET');_,o=observe_bound();stage_check(guard,stage,o)
        drive=pathlib.Path(letter+':\\');plain(drive,True);marker=drive/'synthetic-marker.bin';payload=b'hosted native writable VHD only\n'
        # The exact volume mapping was just checked. No existing file is opened for write.
        with marker.open('xb') as f:
            import msvcrt
            created_id=pins.identity(P(msvcrt.get_osfhandle(f.fileno())),False)
            f.write(payload);f.flush();os.fsync(f.fileno())
        mh,mid=pins.open(marker,False);need(mid==created_id,'MARKER_REBOUND')
        need(marker.read_bytes()==payload,'MARKER_MISMATCH');_,o=observe_bound()
        # Recheck full disk/partition/volume binding without advancing guard.
        d=guard._disk(o,'GPT');p,_=guard._data_partition(o,d,letter);v=guard._volume(o,d,p,letter)
        need(o.occupied_letters==guard.base_letters|{letter} and v.root_is_plain is True,'MARKER_DELETE_MAPPING_CHANGED')
        pins.delete_verified(marker,mh,mid,False);checks['marker_read_write_delete']=True
        _,o=observe_bound();guard.before_detach(o,children_stopped=True,marker_closed=True)
        # Full prior sequence finished, including marker delete. No outstanding
        # mutating PowerShell call and no subsequent storage write in this role.
        verify(True);_,snapshot=J.invoke('observe',str(backing),device);verify(True)
        need(J.make_observation(base,snapshot,str(backing),device,str(fid))==o,'READY_OBSERVATION_CHANGED')
        need(guard.phase=='DETACH_CHECKED' and not uncertain,'WRITER_NOT_QUIESCENT')
        ready={'run':RUN,'claim_sha':claim_sha,'writer_pid':os.getpid(),'device':device,'legacy_id':str(ids.legacy),'virtual_disk_id':str(ids.created),'snapshot':snapshot,'checks':checks}
        digest=write_once(c/'READY.json',ready)
        print(json.dumps({'role':'writer','pid':os.getpid(),'ready_sha':digest}),flush=True)
        sys.stdin.buffer.read(1)
    finally:
        if vh is not None:n.close(vh)
        pins.close_all()
    raise Hold('WRITER_PIPE_ENDED')

def validate_ready(r,claim,claim_sha,pid):
    need(set(r)=={'run','claim_sha','writer_pid','device','legacy_id','virtual_disk_id','snapshot','checks'} and r['run']==RUN and r['claim_sha']==claim_sha and r['writer_pid']==pid and r['virtual_disk_id']==claim['identifier'],'READY_BINDING')
    required={'native_attachment_bound','initialize_returned','dual_id_transition_bound','partition_returned','format_returned','assign_returned','marker_read_write_delete'}
    need(set(r['checks'])==required and all(x is True for x in r['checks'].values()),'WRITER_NOT_QUIESCENT')
    legacy=uuid.UUID(r['legacy_id']);need(legacy.int!=0 and str(legacy)==r['legacy_id'],'LEGACY_ID');physical_number(r['device'])
    return legacy

def consumer():
    # This is deliberately not an AppContainer. It only holds an exact volume
    # root handle so the parent can test order with a second living role.
    permit();c=control();claim,claim_sha,backing,identifier=read_claim(c);ready,digest=read_record(c/'READY.json')
    legacy=validate_ready(ready,claim,claim_sha,ready['writer_pid']);n=Native();pins=J.RetirePins(n)
    try:
        rh,rid=pins.open(backing.parent,True);fh,fid=pins.open(backing,False)
        need(list(rid)==claim['root_id'] and list(fid)==claim['file_id'],'CONSUMER_CUSTODY')
        observe_exact(n,pins,backing.parent,rh,rid,backing,fh,fid,claim['baseline'],ready['device'],identifier,legacy,ready['snapshot'])
        drive=pathlib.Path(claim['letter']+':\\');J.plain(drive,True);dh,did=pins.open(drive,True)
        print(json.dumps({'role':'consumer','pid':os.getpid(),'ready_sha':digest}),flush=True)
        sys.stdin.buffer.read(1)
    finally:pins.close_all()
    raise Hold('CONSUMER_PIPE_ENDED')

def spawn(role):
    env={k:os.environ[k] for k in ('SystemRoot','WINDIR','TEMP','TMP','USERPROFILE','LOCALAPPDATA','APPDATA','ProgramFiles','ProgramData','SystemDrive','COMPUTERNAME','USERNAME','USERDOMAIN','HOMEDRIVE','HOMEPATH','PSModulePath','RUNNER_TEMP','GITHUB_ACTIONS','RUNNER_ENVIRONMENT','RUNNER_OS','GITHUB_RUN_ATTEMPT','GITHUB_EVENT_NAME','GITHUB_RUN_ID') if k in os.environ}
    env['PATH']=str(pathlib.Path(os.environ['SystemRoot'])/'System32')
    return subprocess.Popen([sys.executable,'-I','-B',str(pathlib.Path(__file__).resolve()),'--'+role],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,close_fds=True,creationflags=0x8)
def ready_pipe(proc,role,timeout):
    q=queue.Queue(1)
    def reader():
        try:q.put(proc.stdout.readline(1024))
        except Exception:q.put(b'')
    threading.Thread(target=reader,daemon=True).start()
    try:b=q.get(timeout=timeout)
    except queue.Empty:raise Hold('ROLE_READY_TIMEOUT_'+role) from None
    need(b.endswith(b'\n') and len(b)<1024,'ROLE_READY_BOUNDED');o=json.loads(b)
    need(set(o)=={'role','pid','ready_sha'} and o['role']==role and o['pid']==proc.pid and proc.poll() is None,'ROLE_READY_IDENTITY');return o['ready_sha']
def stop(proc):
    need(proc is not None and proc.poll() is None,'ROLE_NOT_LIVE_BEFORE_STOP');proc.kill();proc.wait(timeout=8);need(proc.returncode==1,'ROLE_STOP_UNCONFIRMED')

# Exact native ABI layouts reused from the local fixed launcher. No AppContainer,
# token borrowing, inherited Job handle, child writes to volume, or OS policy change.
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
    p=c/ACTIVE_MARKER;need(not os.path.lexists(str(p)+'.pending'),'ACTIVE_MARKER_NOT_PUBLISHED');st=J.plain(p,False);expected=marker_bytes(nonce,pid)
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
        need(limits.basic.flags==0x2000 and state.total==1 and state.active==1 and member.value==1 and self.wait(self.pi.process,0)==258 and process_facts(self.k,self.pi.process)==self.identity,'ACTIVE_JOB_STATE_CHANGED')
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
            native_checked(native_api(self.k,'CreateProcessW',[C.c_wchar_p,C.c_wchar_p,P,P,B,D,P,C.c_wchar_p,C.POINTER(StartupEx),C.POINTER(PI)])(sys.executable,cmd,None,None,False,0x00080000|0x400|4|0x08000000,env,str(self.c),C.byref(si),C.byref(self.pi)),'ACTIVE_CREATE_SUSPENDED')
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

def management_run():
    permit();c=control();n=Native();pins=J.RetirePins(n);h=writer_proc=consumer_proc=active_job=None
    checks={};failure=cleanup=None;stage='preflight';root=backing=None;gate=None
    try:
        _,base=J.invoke('observe');need(not base['images'] and not base['target_volumes'] and bool(base['disks']),'BASELINE_SCHEMA')
        letter=J.free_letter(base);c.mkdir(exist_ok=False);ch,cid=pins.open(c,True)
        root=c/('synthetic-vhd-'+uuid.uuid4().hex);root.mkdir(exist_ok=False);rh,rid=pins.open(root,True)
        backing=root/'empty.vhdx';identifier=uuid.uuid4();h=n.create_empty(str(backing),identifier);fh,fid=pins.open(backing,False)
        need(n.sample(h,False)==(identifier,identifier),'FRESH_ID');n.close(h);h=None
        h=n.open_recovery(str(backing));need(n.sample(h,False)==(identifier,identifier),'RECOVERY_PREFLIGHT');n.close(h);h=None
        need(J.invoke('observe')[1]==base,'BEFORE_ATTACH_BASELINE');checks['fresh_and_recovery_bound']=True
        record={'run':RUN,'parent':os.getpid(),'source':file_sha(),'backing':str(backing),'identifier':str(identifier),'root_id':list(rid),'file_id':list(fid),'baseline':base,'letter':letter}
        claim_sha=write_once(c/'CLAIM.json',record);cp,ci=pins.open(c/'CLAIM.json',False);checks['pre_attach_journal']=True
        stage='writer';writer_proc=spawn('writer');ready_sha=ready_pipe(writer_proc,'writer',105)
        ready,rs=read_record(c/'READY.json');need(rs==ready_sha,'READY_SHA');rp,ri=pins.open(c/'READY.json',False)
        legacy=validate_ready(ready,record,claim_sha,writer_proc.pid);device=ready['device'];snapshot=ready['snapshot']
        def bound(h=None):
            pins.verify_path(c,ch,cid,True);pins.verify_path(c/'CLAIM.json',cp,ci,False);pins.verify_path(c/'READY.json',rp,ri,False)
            need(read_record(c/'CLAIM.json')==(record,claim_sha) and read_record(c/'READY.json')==(ready,ready_sha),'JOURNAL_CHANGED')
            return observe_exact(n,pins,root,rh,rid,backing,fh,fid,base,device,identifier,legacy,snapshot,h)
        bound();checks['writable_lifecycle_and_exact_mapping']=True
        binding=R.RecoveryBinding(RUN,claim_sha,ready_sha,fid,str(identifier),str(legacy),device,sha(raw(snapshot)));gate=R.RecoveryGate(binding)
        stage='consumer';consumer_proc=spawn('consumer');need(ready_pipe(consumer_proc,'consumer',22)==ready_sha,'CONSUMER_READY_SHA');bound()
        stage='writer_death';stop(writer_proc);bound()
        gate.step('writer_stopped',binding,writer_handle_signaled=writer_proc.poll()==1,consumer_handle_live=consumer_proc.poll() is None,attached_exact=True);checks['retained_after_writer_death']=True
        stage='consumer_death';stop(consumer_proc);bound()
        gate.step('consumer_stopped',binding,writer_handle_signaled=writer_proc.poll()==1,consumer_handle_signaled=consumer_proc.poll()==1,attached_exact=True,no_mutation_inflight=True);checks['retained_after_both_roles_stopped']=True
        # New distinct boundary: the previously verified storage roles stop; a fixed idle child remains active in a Job.
        stage='active_child';active_job=ActiveJob(c);active=active_job.start();bound();active_job.active()
        stage='last_management_ready'
        loss={'run':RUN,'management_pid':os.getpid(),'source':file_sha(),
              'claim_sha':claim_sha,'ready_sha':ready_sha,'control_id':list(cid),
              'claim_id':list(ci),'ready_id':list(ri),
              'writer_pid':writer_proc.pid,'consumer_pid':consumer_proc.pid,
              'writer_exit':writer_proc.returncode,'consumer_exit':consumer_proc.returncode,
              'prior_synthetic_roles_stopped':True,'recovery_authorized':False,'active_child':active}
        digest=write_once(c/'LOSS_BOUND.json',loss);active_job.active()
        print(json.dumps({'role':'management','pid':os.getpid(),'ready_sha':digest}),flush=True)
        sys.stdin.buffer.read(1)
        raise Hold('MANAGEMENT_PIPE_ENDED_WITHOUT_FAULT_INJECTION')
    except Exception as e:failure=stage+':'+(str(e) if isinstance(e,(Hold,G.Hold,R.Hold)) else type(e).__name__)
    finally:
        # Ambiguous failure is not a second recovery authorization. On hosted
        # failure, stop only exact known processes and retain permanent backing
        # and journal for disposable runner teardown. Never detach by guess.
        if active_job is not None:
            try:active_job.close_on_hold()
            except Exception:cleanup='ACTIVE_JOB_CLEANUP_HOLD'
        for proc in (consumer_proc,writer_proc):
            if proc is not None:
                try:
                    if proc.poll() is None:proc.kill();proc.wait(timeout=8)
                    need(proc.poll() is not None,'ROLE_STOP_UNCONFIRMED')
                    for f in (proc.stdin,proc.stdout):
                        if f is not None:f.close()
                except Exception:cleanup=cleanup or 'ROLE_CLEANUP_HOLD'
        try:
            if h is not None:n.close(h)
            pins.close_all()
        except Exception:cleanup=cleanup or 'HANDLE_CLEANUP_HOLD'
    return dict(status='HOLD',classification='MANAGEMENT_DID_NOT_REACH_INJECTED_DEATH',checks=checks,failure=failure,cleanup_failure=cleanup,backing_may_remain=True,run=RUN)


def validate_loss(loss, pid, expected_source):
    keys={'run','management_pid','source','claim_sha','ready_sha','control_id','claim_id','ready_id','writer_pid','consumer_pid','writer_exit','consumer_exit','prior_synthetic_roles_stopped','recovery_authorized','active_child'}
    need(type(loss) is dict and set(loss)==keys,'LOSS_SCHEMA')
    need(loss['run']==RUN and loss['source']==expected_source and type(loss['management_pid']) is int and loss['management_pid']==pid,'LOSS_BINDING')
    need(all(type(loss[k]) is int and loss[k]>0 for k in ('writer_pid','consumer_pid')) and len({pid,loss['writer_pid'],loss['consumer_pid']})==3,'ROLE_IDENTITY')
    need(all(type(loss[k]) is int and loss[k]==1 for k in ('writer_exit','consumer_exit')) and loss['prior_synthetic_roles_stopped'] is True and loss['recovery_authorized'] is False,'LOSS_ROLE_SCOPE')
    for k in ('claim_sha','ready_sha'):
        v=loss[k];need(type(v) is str and len(v)==64 and all(ch in '0123456789abcdef' for ch in v),'LOSS_SHA')
    for k in ('control_id','claim_id','ready_id'):
        v=loss[k];need(type(v) is list and len(v)==3 and all(type(x) is int and 0<=x<=0xffffffff for x in v),'LOSS_FILE_ID')
    active=loss['active_child'];need(type(active) is dict and set(active)=={'identity','nonce','marker_sha256','kill_on_close','creation_time_job','no_inherited_handles','active_at_handoff'},'ACTIVE_SCHEMA')
    ident=active['identity'];need(type(ident) is dict and set(ident)=={'pid','creation_filetime'} and all(type(x) is int and x>0 for x in ident.values()) and ident['pid'] not in (pid,loss['writer_pid'],loss['consumer_pid']),'ACTIVE_ID')
    need(type(active['nonce']) is str and len(active['nonce'])==32 and all(ch in '0123456789abcdef' for ch in active['nonce']),'ACTIVE_NONCE')
    need(active['marker_sha256']==sha(marker_bytes(active['nonce'],ident['pid'])) and all(active[k] is True for k in ('kill_on_close','creation_time_job','no_inherited_handles','active_at_handoff')),'ACTIVE_EVIDENCE')
    return True


def observe_after_loss(c,loss,loss_sha):
    # First open a new query context AFTER the original supervisor is dead.
    # Never interpret the journal as stop/cleanup authority; no detach/delete.
    n=Native();pins=J.RetirePins(n);h=None
    try:
        ch,cid=pins.open(c,True);cp,ci=pins.open(c/'CLAIM.json',False);rp,ri=pins.open(c/'READY.json',False);lp,li=pins.open(c/'LOSS_BOUND.json',False)
        need(list(cid)==loss['control_id'] and list(ci)==loss['claim_id'] and list(ri)==loss['ready_id'],'POST_LOSS_FILE_ID')
        need(read_record(c/'LOSS_BOUND.json')==(loss,loss_sha),'LOSS_CHANGED')
        claim,cs=read_record(c/'CLAIM.json');ready,rs=read_record(c/'READY.json')
        need(cs==loss['claim_sha'] and rs==loss['ready_sha'],'POST_LOSS_JOURNAL_SHA')
        need(set(claim)=={'run','parent','source','backing','identifier','root_id','file_id','baseline','letter'} and claim['run']==RUN and claim['source']==file_sha() and claim['parent']==loss['management_pid'],'POST_LOSS_CLAIM')
        backing=pathlib.Path(canonical_backing(claim['backing']));root=backing.parent;need(root.parent==c,'POST_LOSS_SCOPE')
        identifier=uuid.UUID(claim['identifier']);need(identifier.version==4 and str(identifier)==claim['identifier'],'POST_LOSS_UUID')
        need(J.free_letter(claim['baseline'])==claim['letter'],'POST_LOSS_LETTER')
        legacy=validate_ready(ready,claim,cs,loss['writer_pid']);device=ready['device'];snapshot=ready['snapshot'];base=claim['baseline']
        rh,rid=pins.open(root,True);fh,fid=pins.open(backing,False);need(list(rid)==claim['root_id'] and list(fid)==claim['file_id'],'POST_LOSS_BACKING_ID')
        # Observe attachment via Storage BEFORE opening a virtual disk handle.
        observe_exact(n,pins,root,rh,rid,backing,fh,fid,base,device,identifier,legacy,snapshot)
        # Microsoft OpenVirtualDisk requires DETACH access for a permanent
        # attachment even for this reopen. Use existing exact query seam;
        # do not call DetachVirtualDisk. Closing cannot detach permanent VHD.
        h=n.open_recovery(str(backing));observe_exact(n,pins,root,rh,rid,backing,fh,fid,base,device,identifier,legacy,snapshot,h)
        n.close(h);h=None
        observe_exact(n,pins,root,rh,rid,backing,fh,fid,base,device,identifier,legacy,snapshot)
        for path,handle,identity,is_dir in ((c,ch,cid,True),(c/'CLAIM.json',cp,ci,False),(c/'READY.json',rp,ri,False),(c/'LOSS_BOUND.json',lp,li,False)):
            pins.verify_path(path,handle,identity,is_dir)
        need(read_record(c/'CLAIM.json')==(claim,cs) and read_record(c/'READY.json')==(ready,rs) and read_record(c/'LOSS_BOUND.json')==(loss,loss_sha),'POST_LOSS_JOURNAL_CHANGED')
        return True
    finally:
        try:
            if h is not None:n.close(h)
        finally:pins.close_all()


def run_loss():
    permit();c=control();need(not os.path.lexists(c),'EXISTING_CONTROL_NO_REPLAY')
    proc=witness=None;checks={};failure=cleanup=None;stage='spawn';dead=False;child_exit=None
    try:
        proc=spawn('management');stage='ready';digest=ready_pipe(proc,'management',155)
        loss,seen=read_record(c/'LOSS_BOUND.json');need(seen==digest,'LOSS_PIPE_SHA');validate_loss(loss,proc.pid,file_sha());checks['last_management_ready_bound']=True
        stage='active_child_witness';witness=ChildWitness(c,loss['active_child']);need(witness.live() is True and proc.poll() is None,'ACTIVE_BEFORE_LOSS');checks['child_live_before_management_loss']=True
        stage='inject_last_management_loss';started=time.monotonic();stop(proc);need(proc.poll()==1,'LAST_MANAGEMENT_DEATH_UNCONFIRMED');dead=True;checks['last_management_process_signaled']=True
        stage='child_stop_after_loss';child_exit=witness.stopped();need(time.monotonic()-started<20,'ACTIVE_STOP_TIME_BOUND');checks['child_signaled_after_last_management_loss']=True
        stage='independent_post_loss_observe';need(observe_after_loss(c,loss,digest) is True,'POST_LOSS_OBSERVATION_FAILED');checks['retained_after_last_management_loss']=True
    except Exception as e:failure=stage+':'+(str(e) if isinstance(e,(Hold,G.Hold,R.Hold)) else type(e).__name__)
    finally:
        if witness is not None:
            try:witness.close()
            except Exception:cleanup='CHILD_WITNESS_CLOSE_HOLD'
        if proc is not None:
            try:
                # On ambiguity stop only the exact management process. No
                # guessed role termination, no storage recovery or deletion.
                if proc.poll() is None:proc.kill();proc.wait(timeout=8)
                for f in (proc.stdin,proc.stdout):
                    if f is not None:f.close()
            except Exception:cleanup=cleanup or 'MANAGEMENT_STOP_OR_PIPE_HOLD'
    ok=failure is None and cleanup is None and dead and all(checks.get(k) is True for k in ('last_management_ready_bound','child_live_before_management_loss','last_management_process_signaled','child_signaled_after_last_management_loss','retained_after_last_management_loss'))
    return dict(status='PASS' if ok else 'HOLD',classification='HOSTED_ACTIVE_CHILD_JOB_CLOSE_AND_VOLUME_RETENTION_ONLY_NOT_RECOVERY',checks=checks,failure=failure,cleanup_failure=cleanup,backing_may_remain=True,automatic_recovery_authorized=False,detach_attempted=False,delete_attempted=False,core_changed=False,appcontainer_started=False,git_started=False,native_pc_proven=False,active_child_loss_proven=ok,child_exit_code=child_exit,continuous_attachment_observed=False,reboot_recovery_proven=False,storage_interruption_recovery_proven=False,run=RUN)

if __name__=='__main__':
    try:
        if sys.argv[1:]==['--writer']:writer()
        elif sys.argv[1:]==['--consumer']:consumer()
        elif sys.argv[1:]==['--management']:
            r=management_run();print('PROBE_RESULT '+json.dumps(r,sort_keys=True),flush=True);sys.exit(3)
        else:
            need(not sys.argv[1:],'ARGUMENTS_FORBIDDEN');r=run_loss();print('PROBE_RESULT '+json.dumps(r,sort_keys=True),flush=True);sys.exit(0 if r['status']=='PASS' else 3)
    except Exception as e:
        print('PROBE_RESULT '+json.dumps({'status':'HOLD','failure':str(e) if isinstance(e,(Hold,G.Hold,R.Hold)) else type(e).__name__,'run':RUN},sort_keys=True),flush=True);sys.exit(3)
