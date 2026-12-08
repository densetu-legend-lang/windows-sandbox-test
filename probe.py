"""Synthetic local-only UDP helper validation; no policy or provider operations."""
import socket, pathlib, tempfile, subprocess, base64, zlib, hashlib, json, sys
RUN="R03_HOSTED_UDP_OUTBOUND_FIXED_HELPER_PAIR_20261208_1"
CASES=[[4,2560,"38522a4f0fd8bd3b8d173bf1b50a6b6096406d9651600631067287ad88d1d6ac","eNrtVW9oG2UYf+7azW62fTM1IlLspZwy/FDMRNlc5/LnMs+Z2dh27ZCBTZPLFmwu2eUCEQo1vd5slOBAvwlu4Ee/iGibrLikCm0HTtoqgg6s4BdnFafgTKbufN67i21W0Q3ET3vg3uff733+vM97d4eezQIDAM3QSB74d8ri0955th3e23bBVWSCF1wDx+NpLqUkjynhBBcJy3JS5UYkTsnIXFzmhN5+LpGMSt08QCgAED3JgvLhlXvr8S5DF9zOtlvFsLbRYT9YElPX0bfVdtc5PLTeRBMM5+qb6myz3iBCBwfQcwM9A+I64MapiPjhf/B3q1JWRf5Jk11Q8+Zh0BDdSjSshgGmGctgnk/Lppl54BbdopugwaF+Mfd9Cm+T4XwH75+oV8jkKbxkMW13V8YtahU2htRNOidNPJlpoTat1qXer5/PXL4UpdgG/69zqwaAupXi1n7EOBzRH0cU6tdOxbQsy4kFD6v+QmYc+WVtbt59MabVrih+90VvcQvQaBviebVvGTJhmJFXhELrG75Cx0HtoyUyE2JpAm9+2avNLcW8Wm27skIDkYllGkS7imkXUCq8gr0ZuRqDK5l434wUYq3Mhpl5j9vwFun7RDoxX/U2MvnqX/nKvkLPQW1hyUdm7vLYyZ40KhvyKVJMX8kMi/la4SWaaR9NpIT2fKEGxcIAn4qVWNZwqgRAr2SEF8f4FJsZRHaCzfSWaNazdPEWdwCdAcWJWtXICOdWX2uGsqetCS59g6dX6jX9zejfd/okAyW6EN9ibu4MCoZzrZ26/8C1dMhEfomimJ+PLQi8h0WpOhXlfVMC70eDMA7AzAu8CMVt0DC/eaHZA6JRwRocmZ9pAx4x/5O36DBjTrfTLoi+AwvCMD3USjGhYAE1BBrOt2zIVXRpYwgph+hh6i3mnRrjQyzRf6eWaYHve0zgfUT/wVb7UfUT/StU8XwGxon+qSUexv2LljiI4geWOMQQ/V1aPVYyzMLUGD8ydZSPoBa12zteb6+hv+H1/hCz97CIteP4BJ7DrTvrLe0126Zf24D7vOH8rA2g/Aztqcqo+8t9QLt84dHZ8lEnlLnP74S1u2dXFx04MB+Bte2z4713QPlrNBjOE7i1IBrMQq5mzsz/m3lQShsNod537vRsG5ThkVaEHrgees1wPmjhOgznTsu75QxusADl/ZiN+Kr5muH8rhXg45smeib1f7Djum/DEW5dftNl/ctSG2xvo22J+/vvyj0uiz/garTvtvUDNj9i85jNZZuP2fxlm7/u+n/j49izcTWkJCNSOo3aE5LqTyYSYTkajMvSEFqG+r3+USksZ1JgaQgJhtNqQFGSimXpV8OKavlH4nKU8shoMi2lk5HnJfrXPyapVJbDCQm1tCRH1SRF1QFPBfqeDgQf3tUdHR3FgLues8X/jv4E3uLYwg=="],[6,3072,"cf696bfb566c991e740f9429ae4ffa31a4f1795ff058fef038736ea1edc431c3","eNrtVl1MHFUUPjNQrAhcqq48SGSWTA08SNwa+xca9490iltZCxZrmsjCzpaN7C6ZnVWMjS3MLrCxmzShD/4GTPrgg7HGGFl+wiwx4SexCSXGWPuAvokYrQ8q60/Hc+/MplCMtk8mhpPMnHO++91z7j3nzs/R5/qAA4Bi2CxO+Hfpw6uiZrICPr77sj3L+S7b27rDcaFXiZ1SAhGhKxCNxlShUxaURFQIRwVvS6sQiQXlBhHA3wQQHOThvUcefr8Q7zrUwj18BUAJOrwFVloXLokr+LxJoVLQ8OjNTRRBR39hUkFt9TeZUC0ANN7GngF51XD7kkN+9z+MN6hyn4p6d7G1oJKtzcAQHQ1KMKAGAD7nTIDVp3RLz5ywLdtyB3K8vVXq/34MT5Nhy+L5k1I5knwDD1lI21+bcEhajg+hNJCaJOOT8Z0U0/K16u7UYuL6aoRyN43/OrtiAKgllLf2I8YRSOowstC/cT6k9fGClHHy6s9kvDJ9RZudc1wLaflfFI/jmiu7A2i0DfFc2rccGdjJ0cjL3kzZW+5MdbP26RIZ9/M0gSt9xaXNLoVcWr5UWaaByMBXNIj2G6ZdQivzGu7N6M9zeCcDM2yNft7MbLDMBxyGK0ufJ1KD+dbvIsnXoZBPd2cam7X5JTcZv99pJTti5DbkU6Kh1HIiLKXzmSGa6RBNpJw4cFV9RspcEMfoYiZ43rC9TABSuUTz2WkG8okTaL3LrJaJKtSTdA2u7C6gzXiF0IqtGwnvzMpIMejO8iJYvYh1mGhh40U4fmh0kIMJeiPuhf7ZMTQM23cVdPgPvE8cZcyraErpuXmv2EhfHqgF+oLxZXxio5SenaxnWR9k3D8r6BpJ6gdagPYcqfeKTrLLK/pCOM1ZhXHWh4Oie9greua8YjsnZdpEp5T+yZWtZvPfseZPmon2U5RWIckSIoBcwzZksWgZtNPI0v00X+oD1rhpxq4iqVEKfpIUB1Ef9IpukspYyJCJeBJnkP02PSeJBMXPmbhEUtNoORZD56X0gqTlCUleYlMvFGfYiiTuYFvxEfUblniVtnuq5ov7QD/bci+sPTC1slCJFXcTWCudOoOQ/jUChu1SOR4nyeDm+/Os6J7f2XY+LKfbUR+aGZ0qBx0eL0Nq8lbqDcPWbfKqDVvIHN0xhhNMgv4EZiPu9XTesNXhqCO3VqbTTuMZIGQkl8ypI1ZDOmhDemhDOqpg+LTYOXxS7MJuvMThbR8eOhyQ0thlZNSZDWgT97Em0f43ORYNWzmm0J+m5V/nSHKvYRj6MWBNSdejM6WftIEuYEVWS9D9bFv+r0KfncI/WOUt34ZnhZv2tN38l+ndgC0i9qXw99+VOrup99o345LlH7d0t6VftPSrlj5n6TctfdHSH9n/mzz43PSFVb8S65LjcfQOy6onFokEokFfOCq3I9Le6vL0yIFoohdMDym+QFxtUpSYYiKtakBRzfHOcDRIdVdPLC7HY10vyPQv8JSsUjsaiMjoxeVoUI0Bsxge61WZZ9GfbDr2VJPvsT0NwZ4eDL/necu8E/kLcTJPkg=="]]
def need(ok,label):
    if not ok:raise RuntimeError(label)
def check(family,size,sha,blob):
    raw=zlib.decompress(base64.b64decode(blob,validate=True))
    need(len(raw)==size and hashlib.sha256(raw).hexdigest()==sha,'helper_bytes')
    af=socket.AF_INET if family==4 else socket.AF_INET6
    ip='127.0.0.1' if family==4 else '::1'
    with tempfile.TemporaryDirectory(prefix='synthetic-udp-') as td:
        p=pathlib.Path(td)/'fixed.exe';p.write_bytes(raw)
        need(hashlib.sha256(p.read_bytes()).hexdigest()==sha,'readback')
        for args in ([],['0','1'],['1','1'],['1','2','3'],['::1','2']):
            x=subprocess.run([str(p),*args],timeout=5,capture_output=True)
            need(x.returncode==79,'invalid_args')
        with socket.socket(af,socket.SOCK_DGRAM) as recv,socket.socket(af,socket.SOCK_DGRAM) as reserve:
            for s in (recv,reserve):
                if family==6:s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
                s.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
                s.bind((ip,0));s.settimeout(2)
            dst=recv.getsockname()[1];src=reserve.getsockname()[1]
            x=subprocess.run([str(p),str(dst),str(src)],timeout=5,capture_output=True)
            need(x.returncode in (1010048,1010013),'occupied_source_'+str(x.returncode))
            collision_code=x.returncode
            recv.settimeout(.25)
            try:recv.recvfrom(64)
            except socket.timeout:pass
            else:raise RuntimeError('datagram_on_bind_failure')
            reserve.close();recv.settimeout(2)
            x=subprocess.run([str(p),str(dst),str(src)],timeout=5,capture_output=True)
            need(x.returncode==81,'sendto_'+str(x.returncode))
            data,addr=recv.recvfrom(64)
            need(data==b'U' and addr[0]==ip and addr[1]==src,'payload_or_tuple')
            recv.settimeout(.25)
            try:recv.recvfrom(64)
            except socket.timeout:pass
            else:raise RuntimeError('extra_datagram')
            for _ in range(2):
                with socket.socket(af,socket.SOCK_DGRAM) as c:
                    if family==6:c.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
                    c.bind((ip,0));need(c.sendto(b'AIKA_R03_CONTROL',(ip,dst))==16,'control_send')
                    recv.settimeout(2);v,a=recv.recvfrom(64)
                    need(v==b'AIKA_R03_CONTROL' and a==c.getsockname(),'control_tuple')
        need(hashlib.sha256(p.read_bytes()).hexdigest()==sha,'helper_changed')
    need(not pathlib.Path(td).exists(),'scratch_remains')
    return {'family':family,'helper_sha256':sha,'invalid_args_rejected':5,'occupied_source_denied':True,'occupied_source_exit':collision_code,'sendto_exit':81,'exact_payload_and_tuple':True,'no_extra_datagram':True,'parent_control_count':2,'scratch_removed':True}
out={'run':RUN,'classification':'HOSTED_UDP_HELPER_POSITIVE_CONTROLS_NOT_ISOLATION','policy_changed':False,'appcontainer_started':False,'network_isolation_proven':False,'candidate_executed':False,'core_changed':False,'actual_drop_observed':False,'results':[]}
try:
    for c in CASES:out['results'].append(check(*c))
    out['status']='PASS'
except Exception as e:out.update(status='HOLD',error_type=type(e).__name__,error=str(e)[:180])
print('PROBE_RESULT '+json.dumps(out,sort_keys=True),flush=True)
sys.exit(0 if out['status']=='PASS' else 3)
