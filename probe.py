"""Disposable hosted Windows VHD attach/detach capability only.
No initialization, partitioning, formatting, ACL changes, application, Git, or network.
Only an exclusively created scratch VHDX may be attached, read-only and without a drive letter.
"""
import hashlib,json,os,pathlib,platform,subprocess,sys
PS=r'''
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$checks=[ordered]@{}
$owned=$false; $made=$false; $attachAttempted=$false; $detached=$false
$root=$null; $path=$null; $phase='preflight'; $failure=$null; $cleanupFailure=$null
function Need([bool]$condition,[string]$label) {
    if (-not $condition) { throw $label }
}
function Full([string]$p) { [IO.Path]::GetFullPath($p) }
function EqPath([string]$a,[string]$b) {
    return [string]::Equals((Full $a),(Full $b),[StringComparison]::OrdinalIgnoreCase)
}
try {
    Need ($env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted' -and $env:RUNNER_OS -eq 'Windows') 'HOSTED_RUNNER_REQUIRED'
    $admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    Need $admin 'ADMIN_REQUIRED_NO_CHANGE'
    $checks.hosted_admin=$true
    $needed=@('New-VHD','Mount-VHD','Get-VHD','Dismount-VHD')
    $missing=@($needed | Where-Object { -not (Get-Command -Name $_ -Module Hyper-V -ErrorAction SilentlyContinue) })
    $checks.hyperv_commands_present=($missing.Count -eq 0)
    $checks.missing_hyperv_commands=$missing
    Need ($missing.Count -eq 0) 'HYPERV_CMDLETS_UNAVAILABLE_NO_DISK_OPERATION'
    Need ([bool](Get-Command -Name Get-Disk -Module Storage -ErrorAction SilentlyContinue)) 'STORAGE_QUERY_UNAVAILABLE'
    $before=@(Storage\Get-Disk | ForEach-Object { [int]$_.Number })
    Need ($before.Count -gt 0) 'BASELINE_DISKS_EMPTY'
    $temp=Get-Item -LiteralPath $env:RUNNER_TEMP -Force
    Need ($temp.PSIsContainer -and -not ($temp.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'RUNNER_TEMP_NOT_PLAIN_DIRECTORY'
    $root=Join-Path $temp.FullName ('synthetic-vhd-'+[Guid]::NewGuid().ToString('N'))
    Need (-not (Test-Path -LiteralPath $root)) 'FRESH_DIRECTORY_REQUIRED'
    New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
    $owned=$true
    $path=Join-Path $root 'empty.vhdx'
    Need (-not (Test-Path -LiteralPath $path)) 'FRESH_FILE_REQUIRED'
    $phase='create'
    $v=Hyper-V\New-VHD -Path $path -Dynamic -SizeBytes 64MB -ErrorAction Stop
    $made=$true
    Need (EqPath $v.Path $path) 'CREATED_PATH_MISMATCH'
    $item=Get-Item -LiteralPath $path -Force
    Need (-not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'VHD_FILE_NOT_PLAIN'
    $v=Hyper-V\Get-VHD -Path $path
    Need ((EqPath $v.Path $path) -and -not $v.Attached -and [uint64]$v.Size -eq 64MB -and [string]$v.VhdType -eq 'Dynamic') 'FRESH_VHD_READBACK'
    $checks.fresh_vhd=$true
    $phase='attach_readonly'
    $attachAttempted=$true
    Hyper-V\Mount-VHD -Path $path -ReadOnly -NoDriveLetter -ErrorAction Stop | Out-Null
    $v=Hyper-V\Get-VHD -Path $path
    Need ((EqPath $v.Path $path) -and $v.Attached -and $null -ne $v.DiskNumber) 'ATTACH_PATH_READBACK'
    $num=[int]$v.DiskNumber
    Need ($num -notin $before) 'DISK_NUMBER_PREEXISTING'
    $disk=Storage\Get-Disk -Number $num
    Need (@($disk).Count -eq 1) 'DISK_NOT_UNIQUE'
    $reverse=Hyper-V\Get-VHD -DiskNumber $num
    Need ((EqPath $reverse.Path $path) -and $reverse.Attached -and [int]$reverse.DiskNumber -eq $num) 'REVERSE_MAPPING_MISMATCH'
    $checks.exact_forward_reverse_mapping=$true
    $checks.bus_type=[string]$disk.BusType
    Need (-not $disk.IsBoot -and -not $disk.IsSystem -and $disk.IsReadOnly -and [string]$disk.PartitionStyle -eq 'RAW' -and [uint64]$disk.Size -eq 64MB -and [string]$disk.BusType -eq 'File Backed Virtual') 'DISK_IDENTITY_OR_READONLY_UNCONFIRMED'
    $checks.fresh_raw_readonly_virtual_disk=$true
    $checks.no_partition_initialization_or_format=$true
} catch {
    $failure=$phase+':'+$_.Exception.GetType().Name+':'+$_.Exception.Message
    # Only publish fixed labels and exception types; omit paths/host data.
    if ($_.Exception.Message -notmatch '^[A-Z_]+$') { $failure=$phase+':'+$_.Exception.GetType().Name }
} finally {
    try {
        if ($made -and $attachAttempted) {
            $v=Hyper-V\Get-VHD -Path $path
            Need (EqPath $v.Path $path) 'DETACH_PATH_UNCONFIRMED'
            if ($v.Attached) {
                Hyper-V\Dismount-VHD -Path $path -ErrorAction Stop
            }
            $v=Hyper-V\Get-VHD -Path $path
            Need ((EqPath $v.Path $path) -and -not $v.Attached) 'DETACH_READBACK'
            $detached=$true
            $checks.detach_readback=$true
        } elseif ($made) {
            $v=Hyper-V\Get-VHD -Path $path
            Need ((EqPath $v.Path $path) -and -not $v.Attached) 'UNATTACHED_READBACK'
            $detached=$true
        }
        if ($owned) {
            if ($made -and $detached) {
                $item=Get-Item -LiteralPath $path -Force
                Need (-not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'CLEANUP_FILE_IDENTITY'
                Remove-Item -LiteralPath $path -ErrorAction Stop
            }
            Need (@(Get-ChildItem -LiteralPath $root -Force).Count -eq 0) 'SCRATCH_NOT_EMPTY_RETAIN'
            Remove-Item -LiteralPath $root -ErrorAction Stop
            $checks.scratch_removed=(-not (Test-Path -LiteralPath $root))
        }
    } catch { $cleanupFailure=$_.Exception.GetType().Name }
}
[ordered]@{status=$(if ($null -eq $failure -and $null -eq $cleanupFailure -and $checks.detach_readback -and $checks.scratch_removed) {'PASS'} else {'HOLD'});checks=$checks;failure=$failure;cleanup_failure=$cleanupFailure;attach_attempted=$attachAttempted;disk_initialization_attempted=$false;format_attempted=$false;appcontainer_tested=$false;git_started=$false} | ConvertTo-Json -Depth 8 -Compress
'''
def main():
    if os.name!="nt" or os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted":
        return {"status":"HOLD","failure":"HOSTED_WINDOWS_REQUIRED"}
    ps=pathlib.Path(os.environ["SystemRoot"])/"System32"/"WindowsPowerShell"/"v1.0"/"powershell.exe"
    # No external process except the fixed local PowerShell operation.
    r=subprocess.run([str(ps),"-NoProfile","-NonInteractive","-Command",PS],stdin=subprocess.DEVNULL,capture_output=True,timeout=95)
    try:
        data=json.loads(r.stdout.decode("utf-8-sig"))
    except (UnicodeError,ValueError):
        return {"status":"HOLD","failure":"INVALID_POWERSHELL_RESULT","exit":r.returncode,"stdout_bytes":len(r.stdout),"stderr_bytes":len(r.stderr)}
    if r.returncode!=0:data.update(status="HOLD",powershell_exit=r.returncode)
    return data
if __name__=="__main__":
    try:row=main()
    except Exception as exc:row={"status":"HOLD","failure":type(exc).__name__}
    print("PROBE_RESULT "+json.dumps({"schema":"synthetic.windows.vhd_readonly_lifecycle.v1","scope":"CAPABILITY_ONLY_NOT_ISOLATION","os":platform.version(),"sha256":hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),"checks":{"fresh_vhd_readonly_lifecycle":row}},sort_keys=True),flush=True)
    sys.exit(0 if row["status"]=="PASS" else 3)
