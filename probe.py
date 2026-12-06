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

"""Hosted-only synthetic two-role Job custody + permanent VHD retention.
Fresh blank 128MiB VHD, GPT initialize; no data partition, format, letter,
AppContainer, WFP, Git, AIKA, local PC, recovery, detach, or delete.
Worker holds original Job, manager retains query/terminate duplicate; worker
stops first, child remains live, manager stops, witness observes child signal
and VHD mapping. Distinct topology, NOT a rerun of single-owner HOLD.
No conclusion about active disk I/O, causal exit code, reboot or local isolation.
"""
import ctypes as C
import hashlib,json,os,pathlib,queue,subprocess,sys,threading,time,uuid,re
import write_components as J
import volume_guard as G
import recovery_gate as R
from virtdisk_backend import P,D,Open,Attach,StorageType,GUID,MICROSOFT,Hold,need,canonical_backing,physical_number
APPROVED=True
RUN='R03_VHD_SHARED_JOB_LAST_HANDLE_RETENTION_20261207_1'
class Native(J.WriteNative):
    def __init__(self):
        super().__init__()
    def attach_writable_owned(self,h):
        p=Attach(1,0);self.status(self._attach(self.valid_handle(h),None,0x2|0x4,0,C.byref(p),None),'ATTACH_WRITABLE_PERMANENT_NO_LETTER')
    def open_recovery(self,backing):
        st=StorageType(3,GUID.of(MICROSOFT));p=Open();p.version=1;h=P()
        self.status(self._open(C.byref(st),canonical_backing(backing),0x40000|0x80000,0,C.byref(p),C.byref(h)),'OPEN_RECOVERY')
        return self.valid_handle(h)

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

def read_claim(c,expected_parent=None):
    x,h=read_record(c/'CLAIM.json')
    need(set(x)=={'run','parent','source','backing','identifier','root_id','file_id','baseline','letter'} and x['run']==RUN and x['source']==file_sha(),'CLAIM_IDENTITY')
    need(x['parent'] in ((os.getppid(),os.getpid()) if expected_parent is None else (expected_parent,)),'CLAIM_PARENT')
    b=pathlib.Path(canonical_backing(x['backing']));need(b.parent.parent==c,'CLAIM_BACKING_SCOPE')
    u=uuid.UUID(x['identifier']);need(u.version==4 and str(u)==x['identifier'],'CLAIM_UUID')
    need(J.free_letter(x['baseline'])==x['letter'],'CLAIM_LETTER');return x,h,b,u

def spawn(role):
    env={k:os.environ[k] for k in ('SystemRoot','WINDIR','TEMP','TMP','USERPROFILE','LOCALAPPDATA','APPDATA','ProgramFiles','ProgramData','SystemDrive','COMPUTERNAME','USERNAME','USERDOMAIN','HOMEDRIVE','HOMEPATH','PSModulePath','RUNNER_TEMP','GITHUB_ACTIONS','RUNNER_ENVIRONMENT','RUNNER_OS','GITHUB_RUN_ATTEMPT','GITHUB_EVENT_NAME','GITHUB_RUN_ID') if k in os.environ}
    env['PATH']=str(pathlib.Path(os.environ['SystemRoot'])/'System32')
    return subprocess.Popen([sys.executable,'-I','-B',str(pathlib.Path(__file__).resolve()),'--'+role],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,close_fds=True,creationflags=0x8)
def stop(proc):
    need(proc is not None and proc.poll() is None,'ROLE_NOT_LIVE_BEFORE_STOP');proc.kill();proc.wait(timeout=8);need(proc.returncode==1,'ROLE_STOP_UNCONFIRMED')

def ready_pipe(proc,timeout,role='writer'):
    q=queue.Queue(1)
    def reader():
        try:q.put(proc.stdout.readline(4096))
        except Exception:q.put(b'')
    threading.Thread(target=reader,daemon=True).start()
    try:b=q.get(timeout=timeout)
    except queue.Empty:raise Hold('ROLE_READY_TIMEOUT') from None
    need(b.endswith(b'\n') and len(b)<4096,'ROLE_READY_BOUNDED')
    try:o=json.loads(b)
    except (ValueError,UnicodeError):raise Hold('ROLE_FRAME_INVALID') from None
    need(type(o) is dict and o.get('role')==role and o.get('pid')==proc.pid and o.get('run')==RUN,'ROLE_FRAME_BINDING')
    if o.get('kind')=='HOLD':
        code=o.get('code');need(type(code) is str and code.isascii() and len(code)<160,'ROLE_HOLD_SCHEMA');raise Hold('WRITER_HOLD_'+code)
    fields={'role','pid','run','kind','ready_sha'}|({'handoff_id'} if role=='manager' else set())
    need(set(o)==fields and o['kind']=='READY' and proc.poll() is None,'ROLE_READY_IDENTITY')
    if role=='manager':need(valid_file_id(o['handoff_id']),'HANDOFF_FRAME_FILE_ID');return o
    return o['ready_sha']

def verify_returned(claim,claim_sha,intent,intent_sha,returned,writer_pid):
    need(type(intent) is dict and set(intent)=={'run','claim_sha','writer_pid','device','pre_snapshot','created_id','recovery_authorized'},'INIT_INTENT_SCHEMA')
    need(intent['run']==RUN and intent['claim_sha']==claim_sha and intent['writer_pid']==writer_pid and intent['created_id']==claim['identifier'] and intent['recovery_authorized'] is False,'INIT_INTENT_BINDING')
    physical_number(intent['device'])
    need(returned=={'run':RUN,'intent_sha256':intent_sha,'mutation_returned':True,'independent_readback':False,'recovery_authorized':False} and all(returned[k] is v for k,v in [('mutation_returned',True),('independent_readback',False),('recovery_authorized',False)]),'INIT_RETURN_BINDING')
    return True

def guard_for(claim):
    b=claim['baseline'];return G.Guard(fresh_path=claim['backing'],backing_file_identity=str(tuple(claim['file_id'])),baseline_disks=tuple(J.disk(d) for d in b['disks']),baseline_letters=J.letter_set(b),chosen_letter=claim['letter'])

def writer():
    stage='permit';pins=None;h=None
    try:
        permit();c=control();claim,claim_sha,backing,identifier=read_claim(c);root=backing.parent
        n=Native();pins=J.RetirePins(n);rh,rid=pins.open(root,True);fh,fid=pins.open(backing,False)
        need(list(rid)==claim['root_id'] and list(fid)==claim['file_id'],'WRITER_FILE_CUSTODY');base=claim['baseline']
        def bound(loaded):
            pins.verify_path(root,rh,rid,True);pins.verify_path(backing,fh,fid,False);need(n.sample(h,loaded)==(identifier,identifier),'PRE_INIT_NATIVE_ID')
        stage='attach';h=n.open_writable_owned(str(backing));bound(False);need(J.invoke('observe')[1]==base,'BEFORE_ATTACH_BASELINE');n.attach_writable_owned(h);bound(True);device=n.physical_path(h)
        stage='before_initialize';raw_pre,pre=J.invoke('observe',str(backing),device);bound(True);need(n.physical_path(h).casefold()==device.casefold(),'DEVICE_REBOUND')
        guard=guard_for(claim);guard.before_initialize(J.make_observation(base,pre,str(backing),device,str(fid)))
        intent={'run':RUN,'claim_sha':claim_sha,'writer_pid':os.getpid(),'device':device,'pre_snapshot':pre,'created_id':str(identifier),'recovery_authorized':False}
        i=write_once(c/'INIT_INTENT.json',intent);stage='initialize';_,reply=J.invoke('initialize',str(backing),device,claim['letter'],raw_pre);need(type(reply) is dict and reply=={'mutation_returned':True} and reply['mutation_returned'] is True,'INIT_REPLY')
        # Fault boundary: do NOT observe GPT or sample legacy identity here.
        stage='returned';r=write_once(c/'INIT_RETURNED.json',{'run':RUN,'intent_sha256':i,'mutation_returned':True,'independent_readback':False,'recovery_authorized':False})
        print(json.dumps({'role':'writer','pid':os.getpid(),'run':RUN,'kind':'READY','ready_sha':r}),flush=True)
        sys.stdin.buffer.read(1);raise Hold('WRITER_PIPE_ENDED')
    except Exception as e:
        code=str(e) if isinstance(e,(Hold,G.Hold)) and str(e).isascii() and str(e).replace('_','').isalnum() else type(e).__name__
        print(json.dumps({'role':'writer','pid':os.getpid(),'run':RUN,'kind':'HOLD','code':stage+'_'+code[:100]}),flush=True)
    finally:
        if pins is not None:
            try:
                if h is not None:n.close(h)
            finally:pins.close_all()
    return 3

def observe_unconfirmed(n,pins,claim,intent,backing,rh,rid,fh,fid):
    # Only native readback, not a transition of the old run or cleanup permit.
    base=claim['baseline'];device=intent['device'];identifier=uuid.UUID(claim['identifier']);guard=guard_for(claim)
    guard.before_initialize(J.make_observation(base,intent['pre_snapshot'],str(backing),device,str(fid)))
    def pinned():
        pins.verify_path(backing.parent,rh,rid,True);pins.verify_path(backing,fh,fid,False)
    pinned();_,a=J.invoke('observe',str(backing),device);pinned()
    # The pre-init receipt is only comparison evidence. Current GPT shape and
    # baseline are independently queried. No legacy-ID transition is accepted
    # as authority: record stable observed value, with created ID still fixed.
    guard.before_partition(J.make_observation(base,a,str(backing),device,str(fid)))
    h=n.open_recovery(str(backing))
    try:
        pinned();first=n.sample(h,True);need(first[1]==identifier and first[0].int!=0 and n.physical_path(h).casefold()==device.casefold(),'POST_LOSS_NATIVE_ID')
        _,b=J.invoke('observe',str(backing),device);pinned();second=n.sample(h,True)
        need(a==b and first==second and n.physical_path(h).casefold()==device.casefold(),'POST_LOSS_CHANGED')
    finally:n.close(h)
    _,after=J.invoke('observe',str(backing),device);pinned();need(after==a,'AFTER_QUERY_CLOSE_CHANGED')
    return {'observed_style':'GPT','observed_snapshot_sha256':sha(raw(a)),'virtual_disk_id_exact':True,'legacy_id_stable':True,'legacy_id_changed_from_create':first[0]!=identifier,'original_confirmation_present':False,'recovery_authorized':False},a,first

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
        value=D();native_checked(self.code(self.h,C.byref(value)),'WITNESS_CHILD_EXIT_CODE');return int(value.value)
    def close(self):
        if self.h.value:native_checked(self.close_handle(self.h),'WITNESS_CLOSE');self.h=P()


def validate_active(a,pid):
    need(type(a) is dict and set(a)=={'identity','nonce','marker_sha256','kill_on_close','creation_time_job','no_inherited_handles','active_at_handoff'},'ACTIVE_SCHEMA')
    i=a['identity'];need(type(i) is dict and set(i)=={'pid','creation_filetime'} and all(type(x) is int and x>0 for x in i.values()) and i['pid']!=pid,'ACTIVE_ID')
    need(type(a['nonce']) is str and re.fullmatch('[0-9a-f]{32}',a['nonce']) is not None,'ACTIVE_NONCE')
    need(a['marker_sha256']==sha(marker_bytes(a['nonce'],i['pid'])) and all(a[k] is True for k in ('kill_on_close','creation_time_job','no_inherited_handles','active_at_handoff')),'ACTIVE_EVIDENCE')

# Live retained process identity is not inferred from an old receipt or PID.
import ctypes.wintypes as W
def process_api():
    k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True)
    specs={'GetCurrentProcess':([],P),'GetProcessId':([P],D),'GetProcessTimes':([P]+[C.POINTER(W.FILETIME)]*4,C.c_int32),'OpenProcess':([D,C.c_int32,D],P),'WaitForSingleObject':([P,D],D),'GetExitCodeProcess':([P,C.POINTER(D)],C.c_int32),'CloseHandle':([P],C.c_int32)}
    for name,(args,rest) in specs.items():f=getattr(k,name);f.argtypes=args;f.restype=rest
    return k

def process_identity(k,h):
    pid=k.GetProcessId(h);t=[W.FILETIME() for _ in range(4)];need(pid>0 and k.GetProcessTimes(h,*[C.byref(x) for x in t]),'PROCESS_IDENTITY_QUERY')
    created=(int(t[0].dwHighDateTime)<<32)|int(t[0].dwLowDateTime);need(created>0,'PROCESS_CREATION_TIME');return {'pid':int(pid),'creation_filetime':created}

def valid_identity(o):return type(o) is dict and set(o)=={'pid','creation_filetime'} and all(type(v) is int and v>0 for v in o.values())
def valid_file_id(o):return type(o) is list and len(o)==3 and all(type(v) is int and 0<=v<=0xffffffff for v in o)
def valid_sha(o):return type(o) is str and len(o)==64 and all(ch in '0123456789abcdef' for ch in o)


def validate_offer(o,worker):
    need(type(o) is dict and set(o)=={'run','source','worker','active','job_handle'},'JOB_OFFER_SCHEMA')
    need(o['run']==RUN and o['source']==file_sha() and o['worker']==worker and valid_identity(worker),'JOB_OFFER_ID')
    need(type(o['job_handle']) is int and 4<=o['job_handle']<=0x7fffffffffffffff and o['job_handle']%4==0,'JOB_HANDLE_VALUE')
    validate_active(o['active'],worker['pid']);return True

def jobworker():
    job=None;stage='permit';err=None
    try:
        permit();c=control();claim,_,_,_=read_claim(c);need(claim['parent']==os.getppid(),'JOB_WORKER_PARENT')
        stage='active_job';job=ActiveJob(c);active=job.start();job.active()
        k=process_api();me=process_identity(k,P(k.GetCurrentProcess()))
        offer={'run':RUN,'source':file_sha(),'worker':me,'active':active,'job_handle':job.job.value};validate_offer(offer,me)
        stage='offer';h=write_once(c/'ACTIVE_JOB_OFFER.json',offer)
        print(json.dumps({'role':'jobworker','pid':os.getpid(),'run':RUN,'kind':'READY','ready_sha':h}),flush=True)
        sys.stdin.buffer.read(1);raise Hold('JOB_WORKER_PIPE_ENDED')
    except Exception as e:err=stage+'_'+(str(e) if isinstance(e,Hold) and str(e).isascii() and str(e).replace('_','').isalnum() else type(e).__name__)
    finally:
        if job is not None:
            try:job.close_on_hold()
            except Exception:err='JOB_WORKER_CLEANUP_HOLD'
    print(json.dumps({'role':'jobworker','pid':os.getpid(),'run':RUN,'kind':'HOLD','code':str(err)[:120]}),flush=True);return 3

class SharedJob:
    def __init__(self,c,k,worker,offer):
        self.k=k;self.h=P();self.child=None
        try:
            need(worker.poll() is None and process_identity(k,P(int(worker._handle)))==offer['worker'],'JOB_WORKER_ID')
            f=native_api(k,'DuplicateHandle',[P,P,P,C.POINTER(P),D,B,D]);native_checked(f(P(int(worker._handle)),P(offer['job_handle']),P(k.GetCurrentProcess()),C.byref(self.h),0x000c,False,0),'JOB_DUPLICATE_RESTRICTED')
            flags=D();native_checked(native_api(k,'GetHandleInformation',[P,C.POINTER(D)])(self.h,C.byref(flags)),'DUP_JOB_FLAGS');need(flags.value&1==0,'DUP_JOB_INHERITABLE')
            self.child=ChildWitness(c,offer['active']);self.live()
        except BaseException:self.close();raise
    def live(self):
        need(self.child.live(),'SHARED_CHILD_NOT_LIVE');limits=Extended();state=Accounting();member=B()
        q=native_api(self.k,'QueryInformationJobObject',[P,C.c_int,P,D,P]);native_checked(q(self.h,9,C.byref(limits),C.sizeof(limits),None),'SHARED_JOB_LIMITS');native_checked(q(self.h,1,C.byref(state),C.sizeof(state),None),'SHARED_JOB_ACCOUNTING')
        native_checked(native_api(self.k,'IsProcessInJob',[P,P,C.POINTER(B)])(self.child.h,self.h,C.byref(member)),'SHARED_JOB_MEMBERSHIP');need(limits.basic.flags==0x2000 and state.total==1 and state.active==1 and member.value==1,'SHARED_JOB_STATE');return True
    def close(self):
        if self.h.value:native_checked(self.k.CloseHandle(self.h),'SHARED_JOB_CLOSE');self.h=P()
        if self.child is not None:self.child.close();self.child=None

def validate_shared_handoff(o,mid):
    need(type(o) is dict and set(o)=={'run','source','manager','writer','writer_exit','receipt_hashes','file_ids','writer_stopped','no_publication','recovery_authorized','job_worker','active','job_offer_sha256','job_offer_id','marker_id','first_owner_loss_child_live','preloss_snapshot_sha256','preloss_ids'},'HANDOFF_SCHEMA')
    need(o['run']==RUN and o['source']==file_sha() and o['manager']==mid and valid_identity(mid) and valid_identity(o['writer']) and valid_identity(o['job_worker']),'HANDOFF_ROLES')
    need(valid_sha(o['preloss_snapshot_sha256']) and type(o['preloss_ids']) is list and len(o['preloss_ids'])==2 and all(type(x) is str and str(uuid.UUID(x))==x and uuid.UUID(x).int!=0 for x in o['preloss_ids']),'PRELOSS_OBSERVATION');validate_active(o['active'],o['job_worker']['pid']);need(len({mid['pid'],o['writer']['pid'],o['job_worker']['pid'],o['active']['identity']['pid'],os.getpid()})==5,'ROLE_ALIAS')
    need(type(o['writer_exit']) is int and o['writer_exit']==1 and o['writer_stopped'] is True and o['no_publication'] is True and o['recovery_authorized'] is False and o['first_owner_loss_child_live'] is True,'HANDOFF_STATE')
    need(type(o['receipt_hashes']) is dict and set(o['receipt_hashes'])=={'CLAIM.json','INIT_INTENT.json','INIT_RETURNED.json'} and all(valid_sha(v) for v in o['receipt_hashes'].values()) and valid_sha(o['job_offer_sha256']),'HANDOFF_HASHES')
    need(type(o['file_ids']) is dict and set(o['file_ids'])=={'control','root','backing','CLAIM.json','INIT_INTENT.json','INIT_RETURNED.json'} and all(valid_file_id(v) for v in [*o['file_ids'].values(),o['job_offer_id'],o['marker_id']]) and len({tuple(v) for v in [*o['file_ids'].values(),o['job_offer_id'],o['marker_id']]})==8,'HANDOFF_FILE_IDS');return True
def manager():
    permit();c=control();need(not os.path.lexists(c),'EXISTING_CONTROL_NO_REPLAY');n=Native();pins=J.RetirePins(n);h=proc=worker=job=None;checks={};failure=cleanup=None;stage='baseline'
    try:
        _,base=J.invoke('observe');need(not base['images'] and not base['target_volumes'] and bool(base['disks']),'BASELINE_SCHEMA');letter=J.free_letter(base)
        c.mkdir(exist_ok=False);ch,cid=pins.open(c,True);root=c/('synthetic-vhd-'+uuid.uuid4().hex);root.mkdir(exist_ok=False);rh,rid=pins.open(root,True)
        backing=root/'empty.vhdx';identifier=uuid.uuid4();h=n.create_empty(str(backing),identifier);fh,fid=pins.open(backing,False);need(n.sample(h,False)==(identifier,identifier),'FRESH_ID');n.close(h);h=None
        h=n.open_recovery(str(backing));need(n.sample(h,False)==(identifier,identifier),'RECOVERY_PREFLIGHT');n.close(h);h=None
        need(J.invoke('observe')[1]==base,'BEFORE_ATTACH_BASELINE');checks['fresh_owned_backing_bound']=True
        claim={'run':RUN,'parent':os.getpid(),'source':file_sha(),'backing':str(backing),'identifier':str(identifier),'root_id':list(rid),'file_id':list(fid),'baseline':base,'letter':letter}
        cs=write_once(c/'CLAIM.json',claim);cp,ci=pins.open(c/'CLAIM.json',False)
        stage='writer_return';proc=spawn('writer');rs=ready_pipe(proc,65)
        intent,isz=read_record(c/'INIT_INTENT.json');returned,rsha=read_record(c/'INIT_RETURNED.json');need(rsha==rs,'RETURN_FRAME_SHA');verify_returned(claim,cs,intent,isz,returned,proc.pid)
        ip,ii=pins.open(c/'INIT_INTENT.json',False);rp,ri=pins.open(c/'INIT_RETURNED.json',False)
        def receipts(extra=frozenset()):
            for path,h1,id1,dr in ((c,ch,cid,True),(c/'CLAIM.json',cp,ci,False),(c/'INIT_INTENT.json',ip,ii,False),(c/'INIT_RETURNED.json',rp,ri,False)):pins.verify_path(path,h1,id1,dr)
            need(read_record(c/'CLAIM.json')==(claim,cs) and read_record(c/'INIT_INTENT.json')==(intent,isz) and read_record(c/'INIT_RETURNED.json')==(returned,rsha),'RECEIPTS_CHANGED')
            need(set(x.name for x in c.iterdir())=={'CLAIM.json','INIT_INTENT.json','INIT_RETURNED.json',root.name}|set(extra),'UNEXPECTED_NEXT_STAGE')
        receipts();checks['returned_without_confirmation_bound']=True
        stage='writer_loss';stop(proc);checks['writer_signaled']=True
        stage='shared_job';receipts();k=process_api();wid=process_identity(k,P(int(proc._handle)));mid=process_identity(k,P(k.GetCurrentProcess()))
        worker=spawn('jobworker');worker_id=process_identity(k,P(int(worker._handle)));offer_sha=ready_pipe(worker,20,'jobworker')
        offer,osz=read_record(c/'ACTIVE_JOB_OFFER.json');need(offer_sha==osz,'JOB_OFFER_SHA');validate_offer(offer,worker_id)
        op,oi=pins.open(c/'ACTIVE_JOB_OFFER.json',False);mp,mi=pins.open(c/ACTIVE_MARKER,False)
        extras={'ACTIVE_JOB_OFFER.json',ACTIVE_MARKER};receipts(extras)
        job=SharedJob(c,k,worker,offer);job.live();need(worker.poll() is None,'JOB_WORKER_NOT_LIVE')
        # First handle owner is deliberately lost. The retained duplicate must
        # keep the Job alive; the witness has never held a Job handle.
        stage='first_owner_loss';stop(worker);need(process_identity(k,P(int(worker._handle)))==worker_id,'JOB_WORKER_ID_CHANGED');job.live()
        need(read_record(c/'ACTIVE_JOB_OFFER.json')==(offer,osz),'JOB_OFFER_CHANGED');pins.verify_path(c/'ACTIVE_JOB_OFFER.json',op,oi,False);pins.verify_path(c/ACTIVE_MARKER,mp,mi,False)
        stage='preloss_readback';pre,_,preids=observe_unconfirmed(n,pins,claim,intent,backing,rh,rid,fh,fid);job.live();receipts(extras)
        stage='handoff';receipts(extras)
        need(wid['pid']==proc.pid and mid['pid']==os.getpid() and proc.poll()==1,'MANAGER_ROLE_IDENTITIES')
        payload={'run':RUN,'source':file_sha(),'manager':mid,'writer':wid,'writer_exit':1,
                 'receipt_hashes':{'CLAIM.json':cs,'INIT_INTENT.json':isz,'INIT_RETURNED.json':rsha},
                 'file_ids':{'control':list(cid),'root':list(rid),'backing':list(fid),'CLAIM.json':list(ci),'INIT_INTENT.json':list(ii),'INIT_RETURNED.json':list(ri)},
                 'writer_stopped':True,'no_publication':True,'recovery_authorized':False,
                 'job_worker':worker_id,'active':offer['active'],'job_offer_sha256':osz,'job_offer_id':list(oi),'marker_id':list(mi),'first_owner_loss_child_live':True,'preloss_snapshot_sha256':pre['observed_snapshot_sha256'],'preloss_ids':[str(x) for x in preids]}
        path=c/'FRESH_HANDOFF.json';hs=write_once(path,payload);hp,hi=pins.open(path,False)
        receipts(extras|{'FRESH_HANDOFF.json'});job.live();pins.verify_path(path,hp,hi,False);need(read_record(path)==(payload,hs),'MANAGER_HANDOFF_CHANGED')
        print(json.dumps({'role':'manager','pid':os.getpid(),'run':RUN,'kind':'READY','ready_sha':hs,'handoff_id':list(hi)}),flush=True)
        sys.stdin.buffer.read(1);raise Hold('MANAGER_PIPE_ENDED')
    except Exception as e:failure=stage+':'+(str(e) if isinstance(e,(Hold,G.Hold)) else type(e).__name__)
    finally:
        try:
            if worker is not None:
                if worker.poll() is None:stop(worker)
                for f in (worker.stdin,worker.stdout):
                    if f is not None:f.close()
            if job is not None:job.close()
            if proc is not None:
                if proc.poll() is None:proc.kill();proc.wait(timeout=8)
                for f in (proc.stdin,proc.stdout):
                    if f is not None:f.close()
            if h is not None:n.close(h)
        except Exception:cleanup='EXACT_WRITER_OR_HANDLE_STOP_HOLD'
        finally:
            try:pins.close_all()
            except Exception:cleanup=cleanup or 'PINS_CLOSE_HOLD'
    print(json.dumps({'role':'manager','pid':os.getpid(),'run':RUN,'kind':'HOLD','code':str(failure or cleanup or 'MANAGER_UNEXPECTED_END')[:120]}),flush=True)
    return 3

class DeadRoles:
    # Only query/synchronize rights for the exact writer; manager's Popen
    # handle remains open in the witness. No Job, storage, or file handle.
    def __init__(self,k,manager,mid,writer):
        self.k=k;self.manager=manager;self.mid=mid;self.writer=writer;self.pid=writer['pid'];self.h=P()
        try:
            self.h=P(k.OpenProcess(0x00101000,False,self.pid));need(self.h.value not in (None,0,P(-1).value),'WRITER_OPEN_QUERY');self.writer_stopped();need(manager.poll() is None,'MANAGER_NOT_LIVE')
        except BaseException:self.close();raise
    def writer_stopped(self):
        need(process_identity(self.k,self.h)==self.writer and self.k.WaitForSingleObject(self.h,0)==0,'EXACT_WRITER_STOP')
        code=D();need(self.k.GetExitCodeProcess(self.h,C.byref(code)) and code.value==1,'WRITER_EXIT_NOT_BOUND');return True
    def poll(self):
        self.writer_stopped();h=P(int(self.manager._handle));need(process_identity(self.k,h)==self.mid and self.manager.poll()==1 and self.k.WaitForSingleObject(h,0)==0,'EXACT_MANAGER_STOP');return 1
    def close(self):
        if self.h.value:need(self.k.CloseHandle(self.h),'WRITER_QUERY_CLOSE');self.h=P()

def fresh_custody(pins,paths,ids):
    need(set(paths)==set(ids),'REOPEN_SCOPE');held={}
    for name,(path,dir) in paths.items():
        h,i=pins.open(path,dir);need(list(i)==ids[name],'REOPEN_ID_'+name);held[name]=(path,h,i,dir)
    return held

def verify_held(pins,held):
    for path,h,i,dir in held.values():pins.verify_path(path,h,i,dir)


def run():
    permit();c=control();need(not os.path.lexists(c),'EXISTING_CONTROL_NO_REPLAY');proc=roles=pins=child=first=None;checks={};failure=cleanup=None;facts=None;child_exit=None;started=time.monotonic();stage='manager_spawn'
    try:
        k=process_api();proc=spawn('manager');mid=process_identity(k,P(int(proc._handle)));need(mid['pid']==proc.pid,'MANAGER_PID')
        stage='handoff';frame=ready_pipe(proc,85,'manager');payload,hs=read_record(c/'FRESH_HANDOFF.json');need(frame['ready_sha']==hs,'HANDOFF_SHA');validate_shared_handoff(payload,mid);need(frame['handoff_id'] not in [*payload['file_ids'].values(),payload['job_offer_id'],payload['marker_id']],'HANDOFF_FILE_ALIAS')
        # Before killing manager the witness has only the manager and writer
        # process handles. Receipt reads are closed; it never opens a pin/VHD.
        roles=DeadRoles(k,proc,mid,payload['writer']);first=P(k.OpenProcess(0x00101000,False,payload['job_worker']['pid']));need(first.value not in (None,0,P(-1).value),'FIRST_OWNER_QUERY')
        need(process_identity(k,first)==payload['job_worker'] and k.WaitForSingleObject(first,0)==0,'FIRST_OWNER_STOP');code=D();need(k.GetExitCodeProcess(first,C.byref(code)) and code.value==1,'FIRST_OWNER_EXIT')
        child=ChildWitness(c,payload['active']);need(child.live() and proc.poll() is None,'CHILD_LIVE_AFTER_FIRST_OWNER_LOSS');checks['first_owner_stopped_child_live']=True
        stage='manager_loss';stop(proc);roles.poll();checks['all_storage_managers_signaled']=True
        stage='child_signal';child_exit=child.stopped();need(time.monotonic()-started<110,'CHILD_SIGNAL_TIME_BOUND');need(child_exit!=ACTIVE_EXIT,'CHILD_NATURAL_EXIT');checks['same_child_signaled_after_last_owner_loss']=True
        stage='fresh_reopen';n=Native();pins=J.RetirePins(n);claim,cs,backing,_=read_claim(c,expected_parent=mid['pid']);root=backing.parent
        intent,isz=read_record(c/'INIT_INTENT.json');returned,rsha=read_record(c/'INIT_RETURNED.json');need(payload['receipt_hashes']=={'CLAIM.json':cs,'INIT_INTENT.json':isz,'INIT_RETURNED.json':rsha},'PRELOSS_HASHES_CHANGED');verify_returned(claim,cs,intent,isz,returned,roles.pid)
        need(claim['root_id']==payload['file_ids']['root'] and claim['file_id']==payload['file_ids']['backing'],'PRELOSS_CLAIM_FILE_IDS')
        paths={'control':(c,True),'root':(root,True),'backing':(backing,False),**{name:(c/name,False) for name in payload['receipt_hashes']},'FRESH_HANDOFF.json':(c/'FRESH_HANDOFF.json',False),'ACTIVE_JOB_OFFER.json':(c/'ACTIVE_JOB_OFFER.json',False),ACTIVE_MARKER:(c/ACTIVE_MARKER,False)}
        held=fresh_custody(pins,paths,{**payload['file_ids'],'FRESH_HANDOFF.json':frame['handoff_id'],'ACTIVE_JOB_OFFER.json':payload['job_offer_id'],ACTIVE_MARKER:payload['marker_id']});_,rh,rid,_=held['root'];_,fh,fid,_=held['backing']
        def receipts(extra=frozenset()):
            roles.poll();verify_held(pins,held)
            need(read_record(c/'FRESH_HANDOFF.json')==(payload,hs) and read_record(c/'CLAIM.json')==(claim,cs) and read_record(c/'INIT_INTENT.json')==(intent,isz) and read_record(c/'INIT_RETURNED.json')==(returned,rsha),'FRESH_RECEIPTS_CHANGED')
            offer,digest=read_record(c/'ACTIVE_JOB_OFFER.json');validate_offer(offer,payload['job_worker']);need(digest==payload['job_offer_sha256'] and offer['active']==payload['active'],'FRESH_OFFER_CHANGED');need(marker_check(c,payload['active']['nonce'],payload['active']['identity']['pid'])==payload['active']['marker_sha256'],'FRESH_CHILD_MARKER_CHANGED');need(set(x.name for x in c.iterdir())=={'CLAIM.json','INIT_INTENT.json','INIT_RETURNED.json','FRESH_HANDOFF.json','ACTIVE_JOB_OFFER.json',ACTIVE_MARKER,root.name}|set(extra),'FRESH_UNEXPECTED_STAGE')
        receipts();checks['fresh_file_custody_and_receipts_bound']=True
        stage='readback';facts,snapshot,ids=observe_unconfirmed(n,pins,claim,intent,backing,rh,rid,fh,fid);receipts();need(facts['observed_snapshot_sha256']==payload['preloss_snapshot_sha256'] and [str(x) for x in ids]==payload['preloss_ids'],'POSTLOSS_MAPPING_CHANGED');checks['independent_unconfirmed_state_observed']=True
    except Exception as e:failure=stage+':'+(str(e) if isinstance(e,(Hold,G.Hold)) else type(e).__name__)
    finally:
        if child is not None:
            try:child.close()
            except Exception:cleanup='CHILD_QUERY_CLOSE_HOLD'
        if first is not None and first.value:
            try:need(k.CloseHandle(first),'FIRST_OWNER_QUERY_CLOSE')
            except Exception:cleanup=cleanup or 'FIRST_OWNER_QUERY_CLOSE_HOLD'
        if pins is not None:
            try:pins.close_all()
            except Exception:cleanup='FRESH_PINS_CLOSE_HOLD'
        if roles is not None:
            try:roles.close()
            except Exception:cleanup=cleanup or 'WRITER_QUERY_CLOSE_HOLD'
        if proc is not None:
            try:
                if proc.poll() is None:
                    # Do not force unknown child/provider state on ambiguity.
                    # Close the private command pipe; manager's own bounded
                    # cleanup handles its exact writer. Retain disk, no detach.
                    proc.stdin.close();proc.wait(timeout=12)
                for f in (proc.stdin,proc.stdout):
                    if f is not None and not f.closed:f.close()
            except Exception:cleanup=cleanup or 'MANAGER_EXIT_UNCONFIRMED_RETAIN'
    ok=failure is None and cleanup is None and set(checks)=={'first_owner_stopped_child_live','all_storage_managers_signaled','same_child_signaled_after_last_owner_loss','fresh_file_custody_and_receipts_bound','independent_unconfirmed_state_observed'} and all(checks.values())
    return dict(status='PASS' if ok else 'HOLD',classification='HOSTED_SHARED_JOB_AND_VHD_RETENTION_OBSERVATION_ONLY',run=RUN,checks=checks,observation=facts,child_exit_code=child_exit,failure=failure,cleanup_failure=cleanup,backing_may_remain=True,recovery_authorized=False,automatic_replay=False,detach_attempted=False,delete_attempted=False,partition_format_assign_attempted=False,active_disk_io_proven=False,termination_causality_proven=False,continuous_attachment_observed=False,inflight_interruption_proven=False,reboot_recovery_proven=False,core_changed=False,native_pc_proven=False)

if __name__=='__main__':
    try:
        if sys.argv[1:]==['--writer']:sys.exit(writer())
        if sys.argv[1:]==['--jobworker']:sys.exit(jobworker())
        if sys.argv[1:]==['--manager']:sys.exit(manager())
        need(not sys.argv[1:],'ARGUMENTS_FORBIDDEN');r=run();print('PROBE_RESULT '+json.dumps(r,sort_keys=True),flush=True);sys.exit(0 if r['status']=='PASS' else 3)
    except Exception as e:
        code=str(e) if isinstance(e,(Hold,G.Hold)) and str(e).isascii() and str(e).replace('_','').isalnum() else type(e).__name__
        if sys.argv[1:] in (['--manager'],['--writer'],['--jobworker']):print(json.dumps({'role':sys.argv[1][2:],'pid':os.getpid(),'run':RUN,'kind':'HOLD','code':'entry_'+code[:100]}),flush=True)
        else:print('PROBE_RESULT '+json.dumps({'status':'HOLD','failure':code,'run':RUN},sort_keys=True),flush=True)
        sys.exit(3)
