"""Synthetic ordinary Windows directory inheritance observation only; no ACL edits."""
import os,sys,tempfile,pathlib,subprocess,json
RUN='R03_HOSTED_INSTALLED_PYTHON_DIRECTORY_INHERITANCE_20261208'
def need(ok,name):
    if not ok:raise RuntimeError(name)
def acl(p):
    cmd="$ErrorActionPreference='Stop';$a=Get-Acl -LiteralPath $env:R03_SYNTHETIC_PATH; [ordered]@{protected=$a.AreAccessRulesProtected;inherited=@($a.Access | Where-Object IsInherited).Count;explicit=@($a.Access | Where-Object { -not $_.IsInherited }).Count}|ConvertTo-Json -Compress"
    # Child environment is limited to system essentials and synthetic path.
    env={k:os.environ[k] for k in ('SystemRoot','WINDIR','PATH','TEMP','TMP') if k in os.environ}
    env['R03_SYNTHETIC_PATH']=str(p)
    shell=pathlib.Path(os.environ['SystemRoot'])/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    r=subprocess.run([str(shell),'-NoProfile','-NonInteractive','-Command',cmd],env=env,capture_output=True,timeout=20)
    need(r.returncode==0 and len(r.stdout)<4096,'acl_read')
    return json.loads(r.stdout)
def main():
    need(os.name=='nt' and sys.version_info>=(3,13),'WINDOWS_PYTHON_313_PLUS_REQUIRED')
    need(all(os.environ.get(k)==v for k,v in {'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'Windows','GITHUB_RUN_ATTEMPT':'1','GITHUB_EVENT_NAME':'push'}.items()),'HOSTED_FIRST_PUSH_ONLY')
    with tempfile.TemporaryDirectory(prefix='r03-synthetic-inherit-') as d:
        root=pathlib.Path(d);parent=acl(root)
        rows={}
        for name,mode in [('explicit_700',0o700),('default_inheritance',0o777)]:
            p=root/name;p.mkdir(mode=mode,exist_ok=False)
            try:
                rows[name]=acl(p)
                f=p/'synthetic.bin'
                with f.open('xb') as o:o.write(b'R03_SYNTHETIC')
                need(f.read_bytes()==b'R03_SYNTHETIC','readback')
                f.unlink();need(not list(p.iterdir()),'empty')
            finally:p.rmdir()
        with tempfile.TemporaryDirectory(dir=root,prefix='standard-') as p:
            rows['standard_tempfile']=acl(pathlib.Path(p))
        need(not list(root.iterdir()),'residue')
        need(parent['protected'] and parent['explicit']>0,'parent_acl')
        need(rows['explicit_700']['protected'] and rows['explicit_700']['inherited']==0,'mode700_behavior')
        need(rows['standard_tempfile']['protected'] and rows['standard_tempfile']['inherited']==0,'tempfile_behavior')
        need(not rows['default_inheritance']['protected'] and rows['default_inheritance']['inherited']>0,'default_inheritance_behavior')
    return {'run':RUN,'status':'PASS','python':sys.version.split()[0],'checks':rows,'parent':parent,'classification':'HOSTED_ORDINARY_WINDOWS_INHERITANCE_NOT_APPCONTAINER','acl_mutated':False,'candidate_executed':False,'core_changed':False}
# Select an existing hosted tool-cache interpreter only. Never install or download.
if os.name=='nt' and sys.version_info<(3,13) and os.environ.get('R03_HOSTED_REEXEC')!='1':
    if not all(os.environ.get(k)==v for k,v in {'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'Windows','GITHUB_RUN_ATTEMPT':'1','GITHUB_EVENT_NAME':'push'}.items()):
        sys.exit(3)
    root=pathlib.Path(os.environ['RUNNER_TOOL_CACHE'])/'Python'
    candidates=[]
    if root.is_dir():
        for p in root.iterdir():
            parts=p.name.split('.')
            if len(parts)==3 and all(x.isdigit() for x in parts) and int(parts[0])==3 and int(parts[1]) in (13,14):
                exe=p/'x64'/'python.exe'
                if exe.is_file():candidates.append((tuple(map(int,parts)),exe))
    if candidates:
        exe=max(candidates)[1]
        env=dict(os.environ,R03_HOSTED_REEXEC='1')
        sys.exit(subprocess.run([str(exe),'-I','-B','-S',str(pathlib.Path(__file__).resolve())],env=env,timeout=100).returncode)
try:out=main()
except Exception as e:out={'run':RUN,'status':'HOLD','failure':type(e).__name__+':'+str(e)[:200],'core_changed':False}
print('PROBE_RESULT '+json.dumps(out,sort_keys=True),flush=True)
sys.exit(0 if out['status']=='PASS' else 3)
