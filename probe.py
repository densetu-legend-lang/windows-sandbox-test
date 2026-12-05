"""One hosted-only 128 MiB fresh VHDX writable lifecycle experiment.
No existing disk writes, existing ACL edits, credentials, app data, Git or AppContainer.
All mutation cmdlets use an independently re-read owned object, never an arbitrary RAW disk.
"""
import hashlib,json,os,pathlib,platform,subprocess,sys
PS=r'''
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$WarningPreference='SilentlyContinue'
$checks=[ordered]@{}
$phase='preflight'; $failure=$null; $cleanupFailure=$null
$root=$null; $path=$null; $rootPin=$null; $filePin=$null
$made=$false; $attachedAttempt=$false; $bound=$false; $detached=$false; $owned=$false
$initialized=$false; $partitioned=$false; $formatted=$false; $assigned=$false
$diskNumber=-1; $diskPath=''; $diskId=''; $partId=''; $volId=''; $letter=''; $marker=$null
$msrType='{e3c9e316-0b5c-4db8-817d-f92df00215ae}'
$dataType='{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}'
function Need([bool]$ok,[string]$tag) { if(-not $ok){throw $tag} }
function Eq([string]$a,[string]$b){ [string]::Equals($a,$b,[StringComparison]::OrdinalIgnoreCase) }
function EqPath([string]$a,[string]$b){ Eq ([IO.Path]::GetFullPath($a)) ([IO.Path]::GetFullPath($b)) }
function Json($x){ ConvertTo-Json -InputObject @($x) -Depth 8 -Compress }
function DiskRows($ds){
    @($ds|Sort-Object Number|ForEach-Object{
        [ordered]@{n=[int]$_.Number;path=[string]$_.Path;id=[string]$_.UniqueId;size=[uint64]$_.Size;bus=[string]$_.BusType;style=[string]$_.PartitionStyle;boot=[bool]$_.IsBoot;system=[bool]$_.IsSystem;offline=[bool]$_.IsOffline;ro=[bool]$_.IsReadOnly}
    })
}
function PartRows($ps){
    @($ps|Sort-Object DiskNumber,PartitionNumber|ForEach-Object{
        [ordered]@{d=[int]$_.DiskNumber;n=[int]$_.PartitionNumber;id=[string]$_.Guid;off=[uint64]$_.Offset;size=[uint64]$_.Size;type=[string]$_.GptType;letter=[string]$_.DriveLetter;paths=@($_.AccessPaths|Sort-Object)}
    })
}
function VolRows($vs){
    @($vs|Sort-Object UniqueId|ForEach-Object{
        [ordered]@{id=[string]$_.UniqueId;fs=[string]$_.FileSystem;letter=[string]$_.DriveLetter;path=[string]$_.Path;size=[uint64]$_.Size}
    })
}
function Letters {
    @([IO.DriveInfo]::GetDrives()|ForEach-Object{$_.Name.Substring(0,1).ToUpperInvariant()}|Sort-Object -Unique)
}
function NoLetter($x){ [string]::IsNullOrWhiteSpace([string]$x) -or [string]$x -eq [string][char]0 }
function BaseCheck([int]$exclude,[string]$extraVolume,[string]$extraLetter){
    $ds=@(Storage\Get-Disk)
    Need ((Json (DiskRows @($ds|Where-Object Number -ne $exclude))) -ceq $baseD) 'BASELINE_DISKS_CHANGED'
    Need ((Json (PartRows @(Storage\Get-Partition|Where-Object DiskNumber -ne $exclude))) -ceq $baseP) 'BASELINE_PARTITIONS_CHANGED'
    Need ((Json (VolRows @(Storage\Get-Volume|Where-Object { -not ($extraVolume -and (Eq ([string]$_.UniqueId) $extraVolume)) }))) -ceq $baseV) 'BASELINE_VOLUMES_CHANGED'
    $want=@($baseLetters+@($extraLetter|Where-Object{$_})|Sort-Object -Unique)
    Need ((Json (Letters)) -ceq (Json $want)) 'BASELINE_LETTERS_CHANGED'
}
function Pins {
    Need ($rootPin -and $filePin) 'NO_CUSTODY'
    Need (([FreshPin]::Identity($rootPin,$true)) -ceq $rootId -and ([FreshPin]::Identity($filePin,$false)) -ceq $backingId) 'CUSTODY_CHANGED'
    $i=Get-Item -LiteralPath $path -Force
    Need (-not $i.PSIsContainer -and -not ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'BACKING_PATH_TYPE'
}
function ExactDisk([string]$style,[string]$extraVolume,[string]$extraLetter){
    Pins
    $v=Hyper-V\Get-VHD -Path $path
    Need ((EqPath $v.Path $path) -and $v.Attached -and [uint64]$v.Size -eq 128MB -and [string]$v.VhdType -eq 'Dynamic' -and $null -ne $v.DiskNumber) 'VHD_MAPPING'
    $n=[int]$v.DiskNumber
    Need ($n -notin $baseNumbers) 'PREEXISTING_DISK_NUMBER'
    $ds=@(Storage\Get-Disk)
    Need ($ds.Count -eq $baseNumbers.Count+1) 'DISK_SET_CHANGED'
    $hit=@($ds|Where-Object Number -eq $n)
    Need ($hit.Count -eq 1) 'TARGET_NOT_UNIQUE'
    $d=$hit[0]
    $reverse=Hyper-V\Get-VHD -DiskNumber $n
    Need ((EqPath $reverse.Path $path) -and $reverse.Attached -and [int]$reverse.DiskNumber -eq $n) 'REVERSE_MAPPING'
    Need (-not [string]::IsNullOrWhiteSpace([string]$d.Path) -and $d.Path -notin $basePaths -and [string]$d.BusType -eq 'File Backed Virtual' -and [uint64]$d.Size -eq 128MB -and -not $d.IsBoot -and -not $d.IsSystem -and -not $d.IsOffline -and -not $d.IsReadOnly) 'DISK_IDENTITY'
    if($bound){Need ($n -eq $diskNumber -and (Eq ([string]$d.Path) $diskPath)) 'DISK_REBOUND'}
    if($style){Need ([string]$d.PartitionStyle -eq $style) 'PARTITION_STYLE'}
    if($diskId){Need ((Eq ([string]$d.UniqueId) $diskId) -and $diskId -notin $baseIds) 'DISK_ID_CHANGED'}
    BaseCheck $n $extraVolume $extraLetter
    return $d
}
function Parts($d){ @(Storage\Get-Partition|Where-Object DiskNumber -eq $d.Number) }
function TargetPart($d,[string]$expectedLetter){
    $ps=@(Parts $d)
    $ms=@($ps|Where-Object{Eq ([string]$_.GptType) $msrType})
    $dp=@($ps|Where-Object{Eq ([string]$_.GptType) $dataType})
    Need ($ms.Count -le 1 -and $dp.Count -eq 1 -and $ps.Count -eq $ms.Count+1) 'PARTITION_SET'
    foreach($m in $ms){Need ($m.Size -gt 0 -and $m.Size -le 16MB -and (NoLetter $m.DriveLetter) -and @($m.AccessPaths|Where-Object{$_}).Count -eq 0) 'MSR_UNEXPECTED'}
    $p=$dp[0]
    Need ($p.PartitionNumber -gt 0 -and $p.Offset -gt 0 -and $p.Size -ge 32MB -and $p.Offset+$p.Size -le $d.Size -and -not [string]::IsNullOrWhiteSpace([string]$p.Guid)) 'DATA_PARTITION_SHAPE'
    foreach($m in $ms){Need ($p.Offset+$p.Size -le $m.Offset -or $m.Offset+$m.Size -le $p.Offset) 'PARTITION_OVERLAP'}
    $key=([string]$p.DiskNumber+':'+$p.PartitionNumber+':'+$p.Guid+':'+$p.Offset+':'+$p.Size)
    if($partId){Need ($key -ceq $partId) 'PARTITION_REBOUND'}
    if($expectedLetter){Need ([string]$p.DriveLetter -eq $expectedLetter) 'PARTITION_LETTER'}else{Need (NoLetter $p.DriveLetter) 'UNEXPECTED_LETTER'}
    foreach($a in @($p.AccessPaths|Where-Object{$_})){
        Need ($a -match '^\\\\\?\\Volume\{[0-9A-Fa-f-]{36}\}\\$' -or ($expectedLetter -and $a -eq ($expectedLetter+':\'))) 'UNEXPECTED_ACCESS_PATH'
    }
    return $p
}
function TargetVol($p,[string]$fs,[string]$expectedLetter){
    $vv=@(Storage\Get-Volume -Partition $p)
    Need ($vv.Count -eq 1) 'VOLUME_NOT_UNIQUE'
    $v=$vv[0]
    Need (-not [string]::IsNullOrWhiteSpace([string]$v.UniqueId) -and [string]$v.UniqueId -notin $baseVolIds) 'VOLUME_ID'
    if($fs){Need ([string]$v.FileSystem -eq $fs) 'VOLUME_FS'}
    if($volId){Need (Eq ([string]$v.UniqueId) $volId) 'VOLUME_REBOUND'}
    if($expectedLetter){Need ([string]$v.DriveLetter -eq $expectedLetter) 'VOLUME_LETTER'}else{Need (NoLetter $v.DriveLetter) 'VOLUME_UNEXPECTED_LETTER'}
    return $v
}
try {
    Need ($env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted' -and $env:RUNNER_OS -eq 'Windows') 'HOSTED_REQUIRED'
    Need (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'ADMIN_REQUIRED'
    foreach($n in @('New-VHD','Mount-VHD','Get-VHD','Dismount-VHD')){Need ([bool](Get-Command $n -Module Hyper-V -ErrorAction SilentlyContinue)) 'HYPERV_UNAVAILABLE'}
    foreach($n in @('Get-Disk','Get-Partition','Get-Volume','Initialize-Disk','New-Partition','Format-Volume','Set-Partition')){Need ([bool](Get-Command $n -Module Storage -ErrorAction SilentlyContinue)) 'STORAGE_UNAVAILABLE'}
    Need ((Get-Command Format-Volume -Module Storage).Parameters.ContainsKey('Partition') -and (Get-Command Initialize-Disk -Module Storage).Parameters.ContainsKey('InputObject') -and (Get-Command New-Partition -Module Storage).Parameters.ContainsKey('InputObject') -and (Get-Command Set-Partition -Module Storage).Parameters.ContainsKey('InputObject')) 'OBJECT_PARAMETERS_UNAVAILABLE'
    Need (-not (Get-Service -Name ClusSvc -ErrorAction SilentlyContinue|Where-Object Status -eq Running)) 'CLUSTER_RUNNING'
    $checks.hosted_preflight=$true
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class FreshPin {
 [StructLayout(LayoutKind.Sequential)] struct Info {
  public uint attr; public uint c1,c2,a1,a2,w1,w2,serial,sh,sl,links,ih,il;
 }
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
 static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr sa,uint mode,uint flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info i);
 public static SafeFileHandle Open(string p) {
  var h=CreateFileW(p,0,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
  if(h.IsInvalid){h.Dispose();throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());}
  return h;
 }
 public static string Identity(SafeFileHandle h,bool dir) {
  Info i;
  if(!GetFileInformationByHandle(h,out i))throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
  if((i.attr&0x400)!=0 || ((i.attr&16)!=0)!=dir || (!dir && i.links!=1))throw new InvalidOperationException("PIN_TYPE");
  return i.serial.ToString("x8")+":"+i.ih.ToString("x8")+i.il.ToString("x8");
 }
}
"@
    $baseDisks=@(Storage\Get-Disk)
    $baseNumbers=@($baseDisks|ForEach-Object{[int]$_.Number});$basePaths=@($baseDisks|ForEach-Object{[string]$_.Path});$baseIds=@($baseDisks|ForEach-Object{[string]$_.UniqueId})
    Need ($baseNumbers.Count -gt 0 -and @($baseNumbers|Sort-Object -Unique).Count -eq $baseNumbers.Count -and @($basePaths|Sort-Object -Unique).Count -eq $basePaths.Count -and @($basePaths|Where-Object{[string]::IsNullOrWhiteSpace($_)}).Count -eq 0) 'BASELINE_IDENTITY'
    $baseD=Json (DiskRows $baseDisks);$baseP=Json (PartRows @(Storage\Get-Partition))
    $bv=@(Storage\Get-Volume);$baseV=Json (VolRows $bv);$baseVolIds=@($bv|ForEach-Object{[string]$_.UniqueId})
    $baseLetters=@(Letters)
    $occupied=@($baseLetters+@(Storage\Get-Partition|ForEach-Object{[string]$_.DriveLetter})+@($bv|ForEach-Object{[string]$_.DriveLetter})+@(Get-PSDrive -PSProvider FileSystem|ForEach-Object{$_.Name}))
    $letter=@('Z','Y','X','W','V','U','T','S','R','Q','P','O','N','M','L','K','J','I','H','G','F','E','D'|Where-Object{$_ -notin $occupied})[0]
    Need ($letter -match '^[D-Z]$') 'NO_FREE_LETTER'
    $temp=Get-Item -LiteralPath $env:RUNNER_TEMP -Force
    Need ($temp.PSIsContainer -and -not ($temp.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'TEMP_TYPE'
    $root=Join-Path $temp.FullName ('synthetic-vhd-'+[Guid]::NewGuid().ToString('N'))
    Need (-not (Test-Path -LiteralPath $root)) 'ROOT_EXISTS'
    New-Item -ItemType Directory -Path $root|Out-Null;$owned=$true
    $rootPin=[FreshPin]::Open($root);$rootId=[FreshPin]::Identity($rootPin,$true)
    $path=Join-Path $root 'empty.vhdx'
    Need (-not (Test-Path -LiteralPath $path)) 'VHD_EXISTS'
    $phase='create'
    $v=Hyper-V\New-VHD -Path $path -Dynamic -SizeBytes 128MB;$made=$true
    Need (EqPath $v.Path $path) 'CREATED_PATH'
    $filePin=[FreshPin]::Open($path);$backingId=[FreshPin]::Identity($filePin,$false)
    $v=Hyper-V\Get-VHD -Path $path
    Need ((EqPath $v.Path $path) -and -not $v.Attached -and [uint64]$v.Size -eq 128MB -and [string]$v.VhdType -eq 'Dynamic') 'FRESH_VHD_SHAPE'
    BaseCheck -1 '' ''
    $checks.backing_pinned=$true
    $phase='attach';$attachedAttempt=$true
    Hyper-V\Mount-VHD -Path $path -NoDriveLetter|Out-Null
    $d=ExactDisk 'RAW' '' ''
    Need (@(Parts $d).Count -eq 0) 'RAW_NOT_EMPTY'
    $diskNumber=[int]$d.Number;$diskPath=[string]$d.Path;$bound=$true
    $checks.raw_target_bound=$true
    $phase='initialize'
    Storage\Initialize-Disk -InputObject $d -PartitionStyle GPT -Confirm:$false|Out-Null;$initialized=$true
    $d=ExactDisk 'GPT' '' ''
    Need (-not [string]::IsNullOrWhiteSpace([string]$d.UniqueId) -and $d.UniqueId -notin $baseIds) 'GPT_ID'
    $diskId=[string]$d.UniqueId
    $ms=@(Parts $d)
    Need ($ms.Count -le 1) 'GPT_UNEXPECTED'
    foreach($m in $ms){Need ((Eq ([string]$m.GptType) $msrType) -and $m.Size -gt 0 -and $m.Size -le 16MB -and (NoLetter $m.DriveLetter) -and @($m.AccessPaths|Where-Object{$_}).Count -eq 0) 'GPT_UNEXPECTED_MSR'}
    $checks.gpt_readback=$true
    $phase='partition'
    Storage\New-Partition -InputObject $d -UseMaximumSize -GptType $dataType|Out-Null;$partitioned=$true
    # A new unformatted volume may already be enumerated. Bind it to this partition first.
    $p0=TargetPart $d ''
    $raw=@(Storage\Get-Volume -Partition $p0 -ErrorAction SilentlyContinue)
    Need ($raw.Count -le 1) 'RAW_VOLUME_AMBIGUOUS'
    $rawId=''
    if($raw.Count -eq 1){
       Need ((NoLetter $raw[0].DriveLetter) -and [string]$raw[0].FileSystem -in @('','RAW','Unknown') -and -not [string]::IsNullOrWhiteSpace([string]$raw[0].UniqueId) -and [string]$raw[0].UniqueId -notin $baseVolIds) 'RAW_VOLUME_SHAPE'
       $rawId=[string]$raw[0].UniqueId
    }
    $d=ExactDisk 'GPT' $rawId ''
    $p=TargetPart $d ''
    $partId=([string]$p.DiskNumber+':'+$p.PartitionNumber+':'+$p.Guid+':'+$p.Offset+':'+$p.Size)
    Need ($p.Guid -eq $p0.Guid -and $p.Offset -eq $p0.Offset -and $p.Size -eq $p0.Size) 'PARTITION_CHANGED'
    $checks.partition_bound=$true
    $phase='format'
    Storage\Format-Volume -Partition $p -FileSystem NTFS -NewFileSystemLabel 'SYNTHETIC' -Confirm:$false|Out-Null;$formatted=$true
    $p=TargetPart $d ''; $v=TargetVol $p 'NTFS' ''; $volId=[string]$v.UniqueId
    $d=ExactDisk 'GPT' $volId ''; $p=TargetPart $d ''; $v=TargetVol $p 'NTFS' ''
    Need ($letter -notin (Letters) -and -not (Get-PSDrive -Name $letter -ErrorAction SilentlyContinue)) 'LETTER_OCCUPIED'
    $checks.ntfs_readback=$true
    $phase='assign'
    Storage\Set-Partition -InputObject $p -NewDriveLetter ([char]$letter) -Confirm:$false|Out-Null;$assigned=$true
    $d=ExactDisk 'GPT' $volId $letter;$p=TargetPart $d $letter;$v=TargetVol $p 'NTFS' $letter
    $reverse=@(Storage\Get-Partition -DriveLetter $letter)
    Need ($reverse.Count -eq 1 -and $reverse[0].DiskNumber -eq $diskNumber -and $reverse[0].Guid -eq $p.Guid) 'LETTER_REVERSE_MAPPING'
    $volRoot=$letter+':\'
    $ri=Get-Item -LiteralPath $volRoot -Force
    Need ($ri.PSIsContainer -and -not ($ri.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'VOLUME_ROOT_TYPE'
    $checks.mount_mapping=$true
    $phase='marker'
    $marker=Join-Path $volRoot 'synthetic-marker.bin'
    $bytes=[Text.Encoding]::ASCII.GetBytes('synthetic hosted VHD only')
    $f=[IO.File]::Open($marker,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
    Need ([Convert]::ToBase64String([IO.File]::ReadAllBytes($marker)) -ceq [Convert]::ToBase64String($bytes)) 'MARKER_MISMATCH'
    $d=ExactDisk 'GPT' $volId $letter;$p=TargetPart $d $letter;$v=TargetVol $p 'NTFS' $letter
    [IO.File]::Delete($marker)
    Need (-not (Test-Path -LiteralPath $marker)) 'MARKER_REMAINS'
    $checks.marker_write_read_delete=$true
} catch {
    $failure=$phase+':'+$_.Exception.GetType().Name
    if($_.Exception.Message -match '^[A-Z_]+$'){$failure+=':'+$_.Exception.Message}
} finally {
    try {
       if($made -and $filePin -and $rootPin){
          Pins
          $v=Hyper-V\Get-VHD -Path $path
          Need (EqPath $v.Path $path) 'RETIRE_PATH'
          if($v.Attached){
             # Never mutate a disk after failure. Detach only the exact owned VHD.
             Need $bound 'UNBOUND_ATTACHMENT_RETAIN'
             $n=[int]$v.DiskNumber
             Need ($n -eq $diskNumber -and $n -notin $baseNumbers) 'RETIRE_NUMBER'
             $d=Storage\Get-Disk -Number $n
             $rv=Hyper-V\Get-VHD -DiskNumber $n
             Need ((EqPath $rv.Path $path) -and (Eq ([string]$d.Path) $diskPath) -and [string]$d.BusType -eq 'File Backed Virtual' -and $d.Size -eq 128MB -and -not $d.IsBoot -and -not $d.IsSystem) 'RETIRE_IDENTITY'
             Need ((Json (DiskRows @(Storage\Get-Disk|Where-Object Number -ne $n))) -ceq $baseD -and (Json (PartRows @(Storage\Get-Partition|Where-Object DiskNumber -ne $n))) -ceq $baseP) 'RETIRE_BASELINE'
             Hyper-V\Dismount-VHD -Path $path -ErrorAction Stop
          }
          $v=Hyper-V\Get-VHD -Path $path
          Need ((EqPath $v.Path $path) -and -not $v.Attached) 'DETACH_READBACK'
          $detached=$true
          BaseCheck -1 '' ''
          $checks.detached_baseline_restored=$true
          Pins
          $filePin.Dispose();$filePin=$null
          Remove-Item -LiteralPath $path -ErrorAction Stop
       }
       if($owned){
          Need (@(Get-ChildItem -LiteralPath $root -Force).Count -eq 0) 'SCRATCH_RETAIN'
          if($rootPin){$rootPin.Dispose();$rootPin=$null}
          Remove-Item -LiteralPath $root -ErrorAction Stop
          $checks.scratch_removed=(-not(Test-Path -LiteralPath $root))
       }
    }catch{
       $cleanupFailure=$_.Exception.GetType().Name
       if($_.Exception.Message -match '^[A-Z_]+$'){$cleanupFailure+=':'+$_.Exception.Message}
    }finally{
       if($filePin){$filePin.Dispose()}
       if($rootPin){$rootPin.Dispose()}
    }
}
[ordered]@{status=$(if($null -eq $failure -and $null -eq $cleanupFailure -and $checks.marker_write_read_delete -and $checks.detached_baseline_restored -and $checks.scratch_removed){'PASS'}else{'HOLD'});checks=$checks;failure=$failure;cleanup_failure=$cleanupFailure;attached_attempted=$attachedAttempt;initialized=$initialized;partitioned=$partitioned;formatted=$formatted;assigned=$assigned;appcontainer_tested=$false;git_started=$false;scope='HOSTED_WRITABLE_STORAGE_ONLY'}|ConvertTo-Json -Depth 8 -Compress
'''
def main():
    if os.name!="nt" or os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted":
        return {"status":"HOLD","failure":"HOSTED_WINDOWS_REQUIRED"}
    ps=pathlib.Path(os.environ["SystemRoot"])/"System32"/"WindowsPowerShell"/"v1.0"/"powershell.exe"
    r=subprocess.run([str(ps),"-NoProfile","-NonInteractive","-Command",PS],stdin=subprocess.DEVNULL,capture_output=True,timeout=125)
    try:row=json.loads(r.stdout.decode("utf-8-sig"))
    except (UnicodeError,ValueError):return {"status":"HOLD","failure":"INVALID_POWERSHELL_RESULT","exit":r.returncode,"stdout_bytes":len(r.stdout),"stderr_bytes":len(r.stderr)}
    if r.returncode:row.update(status="HOLD",powershell_exit=r.returncode)
    return row
if __name__=="__main__":
    try:row=main()
    except Exception as exc:row={"status":"HOLD","failure":type(exc).__name__,"cleanup_unconfirmed":True}
    print("PROBE_RESULT "+json.dumps({"schema":"synthetic.windows.owned_writable_vhd.v1","scope":"HOSTED_STORAGE_CAPABILITY_NOT_ISOLATION","os":platform.version(),"sha256":hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),"checks":{"fresh_writable_vhd":row}},sort_keys=True),flush=True)
    sys.exit(0 if row["status"]=="PASS" else 3)
