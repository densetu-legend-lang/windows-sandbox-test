"""Hosted synthetic Windows only. No AppContainer, project source, provider, policy, or real data."""
import json,os,pathlib,sys,tempfile,subprocess,hashlib
RUN="R03_HOSTED_DUAL_TEMP_EXPLICIT_SCRATCH_20261208_1"
KEYS=('TEMP','TMP','HOME','USERPROFILE','LOCALAPPDATA','APPDATA')
def need(ok,label):
    if not ok:raise RuntimeError(label)
def bind_scratch_environment(scratch):
    # Caller has already checked the exact BOUND_RUN cwd, native root metadata,
    # restricted token access and read/write denial on non-scratch canaries.
    need(pathlib.Path.cwd()==scratch and scratch.is_absolute(),'scratch_cwd')
    need(not any(k.upper().startswith(('OPENAI','ANTHROPIC','GITHUB','GIT_')) for k in os.environ),'ambient_env')
    need(tempfile.tempdir is None or pathlib.Path(tempfile.tempdir)==scratch,'scratch_temp_cache')
    need(not list(scratch.iterdir()),'scratch_not_empty_before_bind')
    # Never trust or probe paths from incoming TEMP/TMP, even when both differ.
    changed=[k for k in KEYS if k not in os.environ or pathlib.Path(os.environ[k])!=scratch]
    for k in KEYS:os.environ[k]=str(scratch)
    tempfile.tempdir=str(scratch)
    need(all(pathlib.Path(os.environ[k])==scratch for k in KEYS),'scratch_environment')
    need(pathlib.Path(tempfile.gettempdir())==scratch,'scratch_temp_after')
    # Explicit dir argument: no fallback search. Confirm actual scratch use and retirement.
    with tempfile.TemporaryDirectory(dir=str(scratch),prefix='r03-env-proof-') as d:
        proof=pathlib.Path(d)
        need(proof.parent==scratch and proof.is_dir(),'scratch_positive_path')
        with (proof/'synthetic.bin').open('xb') as out:out.write(b'R03_SYNTHETIC_ENV_PROOF')
        need((proof/'synthetic.bin').read_bytes()==b'R03_SYNTHETIC_ENV_PROOF','scratch_positive_readback')
    need(not list(scratch.iterdir()),'scratch_positive_retire')
    return changed

def child():
    s=pathlib.Path.cwd()
    if os.environ.get('SYNTHETIC_CACHE_OTHER'):tempfile.tempdir=str(s.parent/'other')
    before=dict(os.environ);before_cache=tempfile.tempdir
    try:
        changed=bind_scratch_environment(s)
        need(not list(s.iterdir()),'residual')
        print(json.dumps({'status':'PASS','changed':changed}),flush=True)
    except RuntimeError as e:
        need(dict(os.environ)==before and tempfile.tempdir==before_cache,'mutation_on_reject')
        print(json.dumps({'status':'HOLD','reason':str(e)}),flush=True)
def main():
    need(os.name=='nt' and all(os.environ.get(k)==v for k,v in {'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'Windows','GITHUB_RUN_ATTEMPT':'1','GITHUB_EVENT_NAME':'push'}.items()),'HOSTED_FIRST_PUSH_ONLY')
    with tempfile.TemporaryDirectory(prefix='synthetic-env-dual-') as td:
        root=pathlib.Path(td);s=root/'scratch';s.mkdir();other=root/'other';other.mkdir()
        def probe(changes,missing=(),dirty=False):
            system=os.environ['SystemRoot'];env={'SystemRoot':system,'WINDIR':system,'PATH':str(pathlib.Path(system)/'System32'),**{k:str(s) for k in KEYS}}
            env.update(changes)
            for k in missing:env.pop(k)
            if dirty:(s/'existing.bin').write_bytes(b'keep')
            try:
                p=subprocess.run([sys.executable,'-I','-B','-S',str(pathlib.Path(__file__).resolve()),'--child'],cwd=s,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=12)
                need(p.returncode==0 and len(p.stdout)<=4096 and not p.stderr,'child_protocol')
                if dirty:need((s/'existing.bin').read_bytes()==b'keep','existing_changed')
                else:need(not list(s.iterdir()),'scratch_residue')
                need(not list(other.iterdir()),'other_changed')
                return json.loads(p.stdout)
            finally:
                if dirty:(s/'existing.bin').unlink()
        cases=[
            ('both_changed',probe({'TEMP':str(other),'TMP':str(other)}),{'status':'PASS','changed':['TEMP','TMP']}),
            ('both_missing',probe({},('TEMP','TMP')),{'status':'PASS','changed':['TEMP','TMP']}),
            ('all_changed',probe({k:str(other) for k in KEYS}),{'status':'PASS','changed':list(KEYS)}),
            ('all_missing',probe({},KEYS),{'status':'PASS','changed':list(KEYS)}),
            ('mixed',probe({'TEMP':str(other),'HOME':str(other)},('TMP','APPDATA')),{'status':'PASS','changed':['TEMP','TMP','HOME','APPDATA']}),
            ('nonempty',probe({},dirty=True),{'status':'HOLD','reason':'scratch_not_empty_before_bind'}),
            ('cache_outside_with_dual_mismatch',probe({'TEMP':str(other),'TMP':str(other),'SYNTHETIC_CACHE_OTHER':'1'}),{'status':'HOLD','reason':'scratch_temp_cache'}),
            ('ambient_with_dual_mismatch',probe({'TEMP':str(other),'TMP':str(other),'GIT_SYNTHETIC':'1'}),{'status':'HOLD','reason':'ambient_env'})]
        for label,got,want in cases:need(got==want,'case_'+label+':'+str(got))
    return {'run':RUN,'status':'PASS','classification':'HOSTED_EXPLICIT_SCRATCH_SYNTHETIC_NOT_APPCONTAINER','checks':{label:got for label,got,_ in cases},'appcontainer_started':False,'candidate_executed':False,'core_changed':False,'network_isolation_proven':False}
if __name__=='__main__':
    if sys.argv[1:]==['--child']:child()
    else:
        try:out=main()
        except Exception as e:out={'run':RUN,'status':'HOLD','failure':str(e)[:220],'core_changed':False}
        print('PROBE_RESULT '+json.dumps(out,sort_keys=True),flush=True)
        sys.exit(0 if out['status']=='PASS' else 3)
