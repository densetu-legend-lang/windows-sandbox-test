"""Synthetic Windows environment rebind regression only; no AppContainer, project, provider, disk or policy operations."""
import json,os,pathlib,sys,tempfile,subprocess
RUN="R03_HOSTED_SCRATCH_ENV_NO_FALLBACK_20261208_1"
KEYS=('TEMP','TMP','HOME','USERPROFILE','LOCALAPPDATA','APPDATA')
def need(ok,label):
    if not ok:raise RuntimeError(label)
def bind_scratch_environment(scratch):
    need(pathlib.Path.cwd()==scratch and scratch.is_absolute(),'scratch_cwd')
    need(not any(k.upper().startswith(('OPENAI','ANTHROPIC','GITHUB','GIT_')) for k in os.environ),'ambient_env')
    need(any(os.environ.get(k) and pathlib.Path(os.environ[k])==scratch for k in ('TEMP','TMP')),'scratch_temp_before')
    need(tempfile.tempdir is None or pathlib.Path(tempfile.tempdir)==scratch,'scratch_temp_cache')
    changed=[k for k in KEYS if k not in os.environ or pathlib.Path(os.environ[k])!=scratch]
    for k in KEYS:os.environ[k]=str(scratch)
    tempfile.tempdir=str(scratch)
    need(all(pathlib.Path(os.environ[k])==scratch for k in KEYS),'scratch_environment')
    need(pathlib.Path(tempfile.gettempdir())==scratch,'scratch_temp_after')
    return changed
def child():
    s=pathlib.Path.cwd()
    before=dict(os.environ)
    if os.environ.get('SYNTHETIC_CACHE_OTHER'):tempfile.tempdir=str(s.parent/'other')
    before_cache=tempfile.tempdir
    try:
        changed=bind_scratch_environment(s)
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)
            need(p.parent==s,'temp_parent')
            (p/'synthetic.txt').write_text('synthetic',encoding='ascii')
        need(not list(s.iterdir()),'scratch_empty')
        need(all(before.get(k)==v for k,v in os.environ.items() if k not in KEYS),'non_scope_modified')
        print(json.dumps({'status':'PASS','changed':changed,'temp_in_scratch':True}),flush=True)
    except RuntimeError as e:
        need(dict(os.environ)==before and tempfile.tempdir==before_cache,'mutation_on_reject')
        print(json.dumps({'status':'HOLD','reason':str(e)}),flush=True)
def main():
    need(os.name=='nt' and all(os.environ.get(k)==v for k,v in {'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'Windows','GITHUB_RUN_ATTEMPT':'1','GITHUB_EVENT_NAME':'push'}.items()),'HOSTED_FIRST_PUSH_ONLY')
    with tempfile.TemporaryDirectory(prefix='synthetic-scratch-env-') as td:
        root=pathlib.Path(td);scratch=root/'scratch';scratch.mkdir();other=root/'other';other.mkdir()
        def probe(changes,missing=()):
            system=os.environ['SystemRoot']
            env={'SystemRoot':system,'WINDIR':system,'PATH':str(pathlib.Path(system)/'System32'),**{k:str(scratch) for k in KEYS}}
            env.update(changes)
            for k in missing:env.pop(k)
            p=subprocess.run([sys.executable,'-I','-B','-S',str(pathlib.Path(__file__).resolve()),'--child'],cwd=scratch,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=12)
            need(p.returncode==0 and len(p.stdout)<=4096 and not p.stderr,'child_protocol')
            return json.loads(p.stdout)
        cases=[]
        cases.append(('same',probe({}),{'status':'PASS','changed':[],'temp_in_scratch':True}))
        for k in KEYS[2:]:
            cases.append((k,probe({k:str(other)}),{'status':'PASS','changed':[k],'temp_in_scratch':True}))
        cases.append(('profile_four',probe({k:str(other) for k in KEYS[2:]}),{'status':'PASS','changed':list(KEYS[2:]),'temp_in_scratch':True}))
        cases.append(('missing_profile',probe({},('LOCALAPPDATA','APPDATA')),{'status':'PASS','changed':['LOCALAPPDATA','APPDATA'],'temp_in_scratch':True}))
        cases.append(('tmp_only',probe({'TMP':str(other)}),{'status':'PASS','changed':['TMP'],'temp_in_scratch':True}))
        cases.append(('temp_outside',probe({'TEMP':str(other),'TMP':str(other)}),{'status':'HOLD','reason':'scratch_temp_before'}))
        cases.append(('ambient_marker',probe({'GIT_SYNTHETIC':'1'}),{'status':'HOLD','reason':'ambient_env'}))
        cases.append(('cache_outside',probe({'SYNTHETIC_CACHE_OTHER':'1'}),{'status':'HOLD','reason':'scratch_temp_cache'}))
        # Child must reject before any mutation for invalid temp or ambient input.
        for label,got,want in cases:need(got==want,'case_'+label+':'+str(got))
        need(not list(other.iterdir()) and not list(scratch.iterdir()),'residue')
    return {'run':RUN,'status':'PASS','classification':'HOSTED_SYNTHETIC_ENV_NO_FALLBACK_NOT_APPCONTAINER','checks':{label:got for label,got,_ in cases},'appcontainer_started':False,'core_changed':False,'candidate_executed':False,'network_isolation_proven':False}
if __name__=='__main__':
    if sys.argv[1:]==['--child']:child()
    else:
        try:out=main()
        except Exception as e:out={'run':RUN,'status':'HOLD','failure':str(e)[:220],'core_changed':False}
        print('PROBE_RESULT '+json.dumps(out,sort_keys=True),flush=True)
        sys.exit(0 if out['status']=='PASS' else 3)
