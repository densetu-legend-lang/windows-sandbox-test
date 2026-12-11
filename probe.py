"""Independent synthetic Windows runner probe. No application or local-user data.
Tests in-memory P/Invoke bindings in OS Windows PowerShell, exclusive creation,
initial protected ACL/owner readback, identity-bound nonrecursive retirement.
Never runs on the user's PC. No UAC, service/task, network or policy modification.
"""
import base64, ctypes as C, hashlib, json, os, pathlib, subprocess, sys, tempfile
RUN='HOSTED_PROTECTED_SCRATCH_NATIVE_PRIMITIVES_20261211'
PS=r'''
$ErrorActionPreference='Stop'
$PSModuleAutoLoadingPreference='None'
function Need([bool]$v,[string]$why){ if(-not $v){throw $why} }
$M=[Runtime.InteropServices.Marshal]
$Z=[IntPtr]::Zero
$Bad=[IntPtr]::new(-1)
$system=[Environment]::SystemDirectory
Need ([IntPtr]::Size -eq 8 -and $PSVersionTable.PSEdition -eq 'Desktop') 'HOST'
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
try { $principal=[Security.Principal.WindowsPrincipal]::new($id); Need ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'ADMIN_TOKEN_REQUIRED' } finally {$id.Dispose()}
$an=[Reflection.AssemblyName]::new('SyntheticNativePrimitives')
$ab=[AppDomain]::CurrentDomain.DefineDynamicAssembly($an,[Reflection.Emit.AssemblyBuilderAccess]::Run)
$tb=$ab.DefineDynamicModule('InMemory').DefineType('NativePrimitives',[Reflection.TypeAttributes]'Public, Abstract, Sealed')
function Bind([string]$n,[string]$dll,[type]$ret,[type[]]$types){
 $b=$tb.DefinePInvokeMethod($n,[IO.Path]::Combine($system,$dll),[Reflection.MethodAttributes]'Public, Static, PinvokeImpl',[Reflection.CallingConventions]::Standard,$ret,$types,[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Unicode)
 $b.SetImplementationFlags($b.GetMethodImplementationFlags() -bor [Reflection.MethodImplAttributes]::PreserveSig)
}
Bind 'CreateDirectoryW' 'kernel32.dll' ([bool]) @([string],[IntPtr])
Bind 'CreateFileW' 'kernel32.dll' ([IntPtr]) @([string],[uint32],[uint32],[IntPtr],[uint32],[uint32],[IntPtr])
Bind 'CloseHandle' 'kernel32.dll' ([bool]) @([IntPtr])
Bind 'GetFileInformationByHandleEx' 'kernel32.dll' ([bool]) @([IntPtr],[int],[IntPtr],[uint32])
Bind 'SetFileInformationByHandle' 'kernel32.dll' ([bool]) @([IntPtr],[int],[IntPtr],[uint32])
Bind 'WriteFile' 'kernel32.dll' ([bool]) @([IntPtr],[IntPtr],[uint32],[IntPtr],[IntPtr])
Bind 'ReadFile' 'kernel32.dll' ([bool]) @([IntPtr],[IntPtr],[uint32],[IntPtr],[IntPtr])
Bind 'SetFilePointerEx' 'kernel32.dll' ([bool]) @([IntPtr],[int64],[IntPtr],[uint32])
Bind 'FlushFileBuffers' 'kernel32.dll' ([bool]) @([IntPtr])
Bind 'GetSecurityInfo' 'advapi32.dll' ([uint32]) @([IntPtr],[int],[uint32],[IntPtr],[IntPtr],[IntPtr],[IntPtr],[IntPtr])
Bind 'GetSecurityDescriptorLength' 'advapi32.dll' ([uint32]) @([IntPtr])
Bind 'LocalFree' 'kernel32.dll' ([IntPtr]) @([IntPtr])
$N=$tb.CreateType()
function Valid([IntPtr]$h){return ($h -ne $Z -and $h -ne $Bad)}
function Close([IntPtr]$h){Need ($N::CloseHandle($h)) 'HANDLE_CLOSE'}
function Descriptor([bool]$dir){
 $s='O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)'
 if($dir){$s='O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'}
 return [Security.AccessControl.RawSecurityDescriptor]::new($s)
}
function SecurityAttributes([bool]$dir){
 $d=Descriptor $dir; $bytes=[byte[]]::new($d.BinaryLength); $d.GetBinaryForm($bytes,0)
 $sd=$M::AllocHGlobal($bytes.Length); $sa=$M::AllocHGlobal(24)
 $M::Copy($bytes,0,$sd,$bytes.Length)
 $M::Copy([byte[]]::new(24),0,$sa,24)
 $M::WriteInt32($sa,0,24);$M::WriteIntPtr($sa,8,$sd)
 return @{sa=$sa;sd=$sd}
}
function FreeAttributes($s){$M::FreeHGlobal($s.sa);$M::FreeHGlobal($s.sd)}
function CheckAcl([IntPtr]$h,[bool]$dir){
 $ptr=$M::AllocHGlobal(8);$sd=$Z
 try{
  $M::WriteIntPtr($ptr,$Z)
  Need ($N::GetSecurityInfo($h,1,7,$Z,$Z,$Z,$Z,$ptr) -eq 0) 'SECURITY_INFO'
  $sd=$M::ReadIntPtr($ptr);Need ($sd -ne $Z) 'SECURITY_DESCRIPTOR'
  $len=$N::GetSecurityDescriptorLength($sd);Need ($len -gt 0 -and $len -lt 65536) 'SECURITY_LENGTH'
  $b=[byte[]]::new($len);$M::Copy($sd,$b,0,$len)
  $a=[Security.AccessControl.RawSecurityDescriptor]::new($b,0);$w=Descriptor $dir
  Need ($a.Owner.Value -eq $w.Owner.Value -and $a.Group.Value -eq $w.Group.Value) 'OWNER_GROUP'
  Need (($a.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -ne 0) 'ACL_PROTECTED'
  Need ($a.DiscretionaryAcl.Count -eq 3) 'ACE_COUNT'
  for($i=0;$i -lt 3;$i++){
   $x=$a.DiscretionaryAcl[$i];$y=$w.DiscretionaryAcl[$i]
   Need ($x.AceType -eq $y.AceType -and $x.AceFlags -eq $y.AceFlags -and $x.AccessMask -eq $y.AccessMask -and $x.SecurityIdentifier.Value -eq $y.SecurityIdentifier.Value) 'ACL_EXACT'
  }
 }finally{if($sd -ne $Z){Need ($N::LocalFree($sd) -eq $Z) 'SECURITY_FREE'};$M::FreeHGlobal($ptr)}
}
function Facts([IntPtr]$h,[bool]$dir){
 $buf=$M::AllocHGlobal(24)
 try{
  Need ($N::GetFileInformationByHandleEx($h,9,$buf,8)) 'ATTRIBUTE_INFO'
  $attr=$M::ReadInt32($buf,0);Need (($attr -band 1024) -eq 0 -and $M::ReadInt32($buf,4) -eq 0 -and (($attr -band 16) -ne 0) -eq $dir) 'PLAIN_TYPE'
  Need ($N::GetFileInformationByHandleEx($h,18,$buf,24)) 'ID_INFO'
  $b=[byte[]]::new(24);$M::Copy($buf,$b,0,24);$identity=[BitConverter]::ToString($b)
  Need ($N::GetFileInformationByHandleEx($h,1,$buf,24)) 'STANDARD_INFO'
  Need ($M::ReadByte($buf,20) -eq 0 -and ($M::ReadByte($buf,21) -ne 0) -eq $dir) 'PENDING_OR_TYPE'
  return @{id=$identity;size=$M::ReadInt64($buf,8);links=$M::ReadInt32($buf,16)}
 }finally{$M::FreeHGlobal($buf)}
}
function OpenExisting([string]$p,[bool]$dir,[uint32]$access){
 $flags=[uint32]0x00200000;if($dir){$flags=[uint32]0x02200000}
 $h=$N::CreateFileW($p,$access,3,$Z,3,$flags,$Z);Need (Valid $h) 'OPEN_EXISTING';return $h
}
function ExactRetire([string]$p,[bool]$dir,[string]$identity,[int64]$size){
 $h=OpenExisting $p $dir 196736
 try{
  $f=Facts $h $dir;Need ($f.id -ceq $identity) 'RETIRE_IDENTITY';CheckAcl $h $dir
  if($dir){Need ([IO.Directory]::GetFileSystemEntries($p).Length -eq 0) 'RETIRE_NONEMPTY'}else{Need ($f.size -eq $size -and $f.links -eq 1) 'RETIRE_FILE_FACTS'}
  $flag=$M::AllocHGlobal(1);try{$M::WriteByte($flag,1);Need ($N::SetFileInformationByHandle($h,4,$flag,1)) 'DISPOSITION'}finally{$M::FreeHGlobal($flag)}
 }finally{Close $h}
 Need (-not [IO.Directory]::Exists($p) -and -not [IO.File]::Exists($p)) 'RETIRE_ABSENCE'
}
$parent=$env:SYNTH_PARENT
Need ([IO.Directory]::Exists($parent) -and [IO.Path]::IsPathRooted($parent)) 'PARENT'
$root=[IO.Path]::Combine($parent,'fresh');$file=[IO.Path]::Combine($root,'synthetic.bin')
Need (-not [IO.Directory]::Exists($root) -and -not [IO.File]::Exists($root)) 'FRESH_REQUIRED'
$parentAcl=[IO.Directory]::GetAccessControl($parent).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]"Access, Owner, Group")
$s=SecurityAttributes $true
try {Need ($N::CreateDirectoryW($root,$s.sa)) 'CREATE_DIRECTORY';Need (-not $N::CreateDirectoryW($root,$s.sa)) 'DUPLICATE_CREATE'}finally{FreeAttributes $s}
$h=OpenExisting $root $true 131200
try {CheckAcl $h $true;$rootFacts=Facts $h $true}finally{Close $h}
[Console]::WriteLine('CREATE_DIRECTORY_AND_ACL_OK')
$s=SecurityAttributes $false
try{$h=$N::CreateFileW($file,[uint32]3221225472,1,$s.sa,1,0x00200080,$Z);Need (Valid $h) 'CREATE_FILE_EXCLUSIVE'}finally{FreeAttributes $s}
try{
 CheckAcl $h $false;$a=Facts $h $false;Need ($a.links -eq 1 -and $a.size -eq 0) 'FRESH_FILE_FACTS'
 $raw=[Text.Encoding]::ASCII.GetBytes('synthetic native bytes');$buf=$M::AllocHGlobal($raw.Length);$count=$M::AllocHGlobal(8)
 try{
  $M::Copy($raw,0,$buf,$raw.Length);Need ($N::WriteFile($h,$buf,$raw.Length,$count,$Z) -and $M::ReadInt32($count) -eq $raw.Length) 'WRITE_EXACT'
  Need ($N::FlushFileBuffers($h)) 'FLUSH';Need ($N::SetFilePointerEx($h,0,$count,0)) 'SEEK';Need ($N::ReadFile($h,$buf,$raw.Length,$count,$Z) -and $M::ReadInt32($count) -eq $raw.Length) 'READ_EXACT'
  $got=[byte[]]::new($raw.Length);$M::Copy($buf,$got,0,$raw.Length);Need ([Convert]::ToBase64String($got) -ceq [Convert]::ToBase64String($raw)) 'CONTENT'
 }finally{$M::FreeHGlobal($count);$M::FreeHGlobal($buf)}
 $f=Facts $h $false;Need ($f.id -ceq $a.id -and $f.links -eq 1 -and $f.size -eq $raw.Length) 'FILE_ID_STABLE'
}finally{Close $h}
[Console]::WriteLine('CREATE_FILE_ACL_CONTENT_OK')
$wrongRejected=$false;try{ExactRetire $file $false 'not-the-identity' $f.size}catch{if($_.Exception.Message -eq 'RETIRE_IDENTITY'){$wrongRejected=$true}else{throw}}
Need ($wrongRejected -and [IO.File]::Exists($file)) 'WRONG_ID_REFUSAL'
$nonemptyRejected=$false;try{ExactRetire $root $true $rootFacts.id 0}catch{if($_.Exception.Message -eq 'RETIRE_NONEMPTY'){$nonemptyRejected=$true}else{throw}}
Need ($nonemptyRejected -and [IO.File]::Exists($file)) 'NONEMPTY_REFUSAL'
[Console]::WriteLine('WRONG_ID_AND_NONEMPTY_REFUSAL_OK')
ExactRetire $file $false $f.id $f.size;ExactRetire $root $true $rootFacts.id 0
Need ([IO.Directory]::GetAccessControl($parent).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]"Access, Owner, Group") -ceq $parentAcl) 'PARENT_ACL_CHANGED'
[Console]::WriteLine('EXACT_NONRECURSIVE_RETIRE_OK')
[Console]::WriteLine('PS_NATIVE_PRIMITIVES_OK')
'''
def need(ok,why):
    if not ok:raise RuntimeError(why)
def main():
    need(os.name=='nt' and all(os.environ.get(k)==v for k,v in {'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'Windows','GITHUB_RUN_ATTEMPT':'1','GITHUB_EVENT_NAME':'push'}.items()),'HOSTED_FIRST_PUSH_ONLY')
    k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True);f=k.GetSystemDirectoryW;f.argtypes=[C.c_wchar_p,C.c_uint32];f.restype=C.c_uint32
    b=C.create_unicode_buffer(32768);n=f(b,len(b));need(0<n<len(b),'SYSTEM_DIR')
    system=pathlib.Path(b.value);ps=system/'WindowsPowerShell'/'v1.0'/'powershell.exe';need(ps.is_file(),'SYSTEM_POWERSHELL')
    parent=pathlib.Path(tempfile.mkdtemp(prefix='protected-primitive-')).resolve(strict=True)
    env={'SystemRoot':str(system.parent),'WINDIR':str(system.parent),'PATH':str(system),'TEMP':str(parent),'TMP':str(parent),'SYNTH_PARENT':str(parent),'PSModulePath':str(ps.parent/'Modules')}
    cmd=[str(ps),'-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',base64.b64encode(PS.encode('utf-16le')).decode('ascii')]
    result=subprocess.run(cmd,env=env,cwd=parent,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
    print('NATIVE_PS_STDOUT '+result.stdout.decode(errors='replace')[:4000],flush=True)
    print('NATIVE_PS_STDERR '+result.stderr.decode(errors='replace')[:4000],flush=True)
    need(result.returncode==0 and b'PS_NATIVE_PRIMITIVES_OK' in result.stdout,'NATIVE_POWERSHELL_RESULT')
    need(not list(parent.iterdir()),'RESIDUAL');parent.rmdir();need(not parent.exists(),'PARENT_RETIRE')
    return {'run':RUN,'status':'PASS','classification':'HOSTED_SYNTHETIC_NATIVE_POWERSHELL_PRIMITIVES_ONLY','ps_source_sha256':hashlib.sha256(PS.encode()).hexdigest(),'source_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),'scratch_removed':True,'python':sys.version.split()[0],'core_changed':False,'candidate_executed':False,'normal_token_denial_proven':False,'production_authority':False}
if __name__=='__main__':
    try:out=main()
    except Exception as e:out={'run':RUN,'status':'HOLD','failure':type(e).__name__+':'+str(e)[:250],'core_changed':False,'candidate_executed':False}
    print('PROBE_RESULT '+json.dumps(out,sort_keys=True),flush=True);sys.exit(0 if out['status']=='PASS' else 3)
