"""Synthetic WFP evidence classifier and read-only layer lookup, no policy changes."""
import ctypes as C
import ipaddress, json, re, socket, sys, uuid, base64, zlib, hashlib, pathlib, tempfile, subprocess
RUN="R03_HOSTED_IPV6_FIXED_HELPER_AND_HEADER_CONTRACT_20261208_1"
LAYERS={
 "CONNECT_V4":("c38d57d1-05a7-4c33-904f-7fbceee60e82",4,0x3901),
 "CONNECT_V6":("4a72393b-319f-44bc-84c3-ba54dcb3b6b4",6,0x3901),
 "RECV_ACCEPT_V4":("e1cd9fe7-f4b5-4273-96c0-592e487b8650",4,0x3900),
 "RECV_ACCEPT_V6":("a3b42c97-9f04-4672-b87e-cee9c483257f",6,0x3900)}
REQ=0x1|0x2|0x4|0x8|0x10|0x20|0x100|0x400
def need(ok,label):
    if not ok:raise RuntimeError(label)
def uint(x,lo,hi):
    return type(x) is int and lo<=x<=hi
def hx(x,n):
    return type(x) is str and re.fullmatch("[0-9a-f]{"+str(n)+"}",x) is not None
def match(row,exp):
    # Normalized synthetic records only; caller must establish native field provenance.
    try:
        _,family,direction=LAYERS[exp["layer"]]
        v=0 if family==4 else 1
        ip=ipaddress.ip_address("127.0.0.1" if family==4 else "::1").packed.hex()
        exact={"event_type":3,"ip_version":v,
            "protocol":exp["protocol"],"direction":direction,
            "local_hex":ip,"remote_hex":ip,"loopback":True,
            "local_port":exp["local_port"],"remote_port":exp["remote_port"],
            "filter_id":exp["filter_id"],"layer_id":exp["layer_id"],
            "sid_hex":exp["sid_hex"],"app_sha256":exp["app_sha256"]}
        if type(row) is not dict or type(exp) is not dict:return False
        if type(exp["protocol"]) is not int or exp["protocol"] not in (6,17):return False
        if not all(uint(exp[x],1,65535) for x in ("local_port","remote_port","layer_id")):return False
        if exp["local_port"]==exp["remote_port"]:return False
        if not uint(exp["filter_id"],1,2**64-1):return False
        if not hx(exp["sid_hex"],80) or not hx(exp["app_sha256"],64):return False
        if not all(uint(exp[x],1,2**64-1) for x in ("start","end")):return False
        if not 0<exp["end"]-exp["start"]<=1200000000:return False
        if not uint(row.get("flags"),0,2**32-1) or row["flags"]&REQ!=REQ:return False
        if not uint(row.get("filetime"),exp["start"],exp["end"]):return False
        return all(type(row.get(k)) is type(val) and row[k]==val for k,val in exact.items())
    except (TypeError,KeyError,ValueError):return False
class GUID(C.Structure):
    _fields_=[("d1",C.c_uint32),("d2",C.c_uint16),("d3",C.c_uint16),("d4",C.c_uint8*8)]
P=C.c_void_p; U=C.c_uint32
class Display(C.Structure):
    _fields_=[("name",P),("description",P)]
class Layer(C.Structure):
    _fields_=[("key",GUID),("display",Display),("flags",U),("numFields",U),("fields",P),
              ("defaultSubLayerKey",GUID),("layerId",C.c_uint16)]
def live_ids():
    need(sys.platform=="win32" and C.sizeof(P)==8,"platform")
    need(C.sizeof(Layer)==72 and Layer.layerId.offset==64 and Layer.fields.offset==40,"abi")
    dll=C.WinDLL("fwpuclnt.dll",winmode=0x800)
    def bind(n,args,ret=U):
        f=getattr(dll,n);f.argtypes=args;f.restype=ret;return f
    op=bind("FwpmEngineOpen0",[P,U,P,P,C.POINTER(P)])
    cl=bind("FwpmEngineClose0",[P])
    get=bind("FwpmLayerGetByKey0",[P,C.POINTER(GUID),C.POINTER(P)])
    free=bind("FwpmFreeMemory0",[C.POINTER(P)],None)
    h=P();rc=op(None,10,None,None,C.byref(h))
    need(rc==0 and h.value,"engine_open_"+str(rc))
    out={}
    try:
        for name,(guid,_,__) in LAYERS.items():
            k=GUID.from_buffer_copy(uuid.UUID(guid).bytes_le);p=P()
            try:
                rc=get(h,C.byref(k),C.byref(p));need(rc==0 and p.value,"layer_get_"+name+"_"+str(rc))
                row=C.cast(p,C.POINTER(Layer)).contents
                need(bytes(row.key)==bytes(k) and 0<row.layerId<=65535,"layer_identity")
                out[name]=int(row.layerId)
            finally:
                if p.value:free(C.byref(p))
    finally:need(cl(h)==0,"engine_close")
    need(len(set(out.values()))==4,"layer_alias")
    return out
def matrix(ids):
    passed=0;rejected=0
    for i,(name,(_,fam,direction)) in enumerate(LAYERS.items()):
        for proto in (6,17):
            ip=ipaddress.ip_address("127.0.0.1" if fam==4 else "::1").packed.hex()
            v=int(fam==6)
            exp={"layer":name,"protocol":proto,"local_port":32001,"remote_port":32002,
                 "filter_id":1000+i,"layer_id":ids[name],"sid_hex":"ab"*40,"app_sha256":"cd"*32,
                 "start":1000000000,"end":1100000000}
            row={k:exp[k] for k in ("protocol","local_port","remote_port","filter_id","layer_id","sid_hex","app_sha256")}
            row.update(flags=REQ,event_type=3,ip_version=v,direction=direction,
                       local_hex=ip,remote_hex=ip,loopback=True,filetime=1000000001)
            need(match(row,exp),"positive_"+name);passed+=1
            bad={"flags":0,"event_type":6,"ip_version":1-v,
                 "direction":0x3900 if direction==0x3901 else 0x3901,"protocol":17 if proto==6 else 6,
                 "local_hex":"0"*len(ip),"remote_hex":"0"*len(ip),"loopback":False,
                 "local_port":32003,"remote_port":32004,"filter_id":2000,"layer_id":65535,
                 "sid_hex":"ef"*40,"app_sha256":"ef"*32,"filetime":exp["end"]+1}
            for field,val in bad.items():
                need(not match(dict(row,**{field:val}),exp),"false_accept_"+field);rejected+=1
            for field in row:
                x=dict(row);del x[field];need(not match(x,exp),"missing_"+field);rejected+=1
            for field in ("protocol","filter_id","layer_id","local_port","remote_port"):
                need(not match(dict(row,**{field:True}),exp),"type_"+field);rejected+=1
            for x in (dict(exp,end=exp["start"]),dict(exp,protocol=1),dict(exp,local_port=exp["remote_port"])):
                need(not match(row,x),"bad_expectation");rejected+=1
    return {"synthetic_positive":passed,"synthetic_negative":rejected}
def controls():
    # New loopback endpoints only; no external destination, no policy manipulation.
    result={}
    for family,ip in ((socket.AF_INET,"127.0.0.1"),(socket.AF_INET6,"::1")):
        for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
            label=("v4" if family==socket.AF_INET else "v6")+("_tcp" if kind==socket.SOCK_STREAM else "_udp")
            with socket.socket(family,kind) as server, socket.socket(family,kind) as client:
                server.settimeout(3);client.settimeout(3)
                if family==socket.AF_INET6:
                    server.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
                    client.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
                server.bind((ip,0));client.bind((ip,0))
                if kind==socket.SOCK_STREAM:
                    server.listen(1);client.connect(server.getsockname())
                    with server.accept()[0] as peer:
                        peer.settimeout(3);client.sendall(b"x");need(peer.recv(1)==b"x","tcp_control")
                else:
                    client.sendto(b"x",server.getsockname());data,addr=server.recvfrom(2)
                    need(data==b"x" and addr[0]==ip and addr[1]==client.getsockname()[1],"udp_control")
                result[label]=True
    return result

def fixed_helper():
    raw=zlib.decompress(base64.b64decode("eNrtVm9sU1UUv32U8a/bnchzERf3tjxDMMtCAZNBtth2XXhAYQtbHBAJK+0rLnbtfH2NMyG68Vpcg00w4J/EETAY9YMhGsF1c66dJBsoJGNBIkEB/SLNNM4P6krinuf+qdvAKMYvxnCS9px7zrnnd+455773tuzsRBaEkBXNJQf6e+qEX1HZQBE6tehCecriuVDe/FRbROrQwns1b7vk84ZCYV3ao0paNCS1hSR3Q5PUHvarVTJCjfUI+Q8IaNf8q+F8vElUgZYIRQgVzEqomP8gJUt+LTAXQnmOVs3smYdau/Ob8uzO9RwRlUoI1dzFmRH4laK7py/Bv+sv7FW62qkDPzOfJ1RwZzMgRGuV5vfqXoQeFZiC+iy+o2cOdI/u0T+gJ1qalO7vMzB1pjgG86fEMzh2FG5awKiuiNoVIyMEgKpwWYz6476FRGfkKvRH4ueik9lniO8c+6/D102E9ALiN/EjxJFwfDN4wXr6UMDoFCQl6RD0n3FfceKiMTxivxowcr9odfarzhS5BXPwnMZNC95vs5DI4+6k7Q1XsnSTcWYM9zUKBMCZuOg0hscCTiO3WBsngfD+aySIcQtgL4GUPAhnM7tzFvjH+z+lOTYKDNmkyOvspjNF7hUuA7ypBTjWi/J4aVeyZpMxOubCfcscHGyjmZmFp2mB+Hi0XUnkki8SpFoCpO1ad0XfoSSPyBm4qIF+QTDFlzFCCbdcGc9EN3UNUoMQ3QHSMJUa+ksAdYA85Jwp8hQwxXcwqdqUGXUPXT9sRWlH4TyUPQ8e/Q3UXgL22mMHLKif/GHX2e7h4yCY4nQRMReDuX8L9fwBFEpiZNQt1xAA4BJ5gHiSHrlGSQwPrKSoD1HflbANpiB+ixShJYNXumUHvs8tewKwzVECcaZ6/LKrxy3XjbjlFouSbJYdSuInZ6qU7v+giO3/ggGtJVpSiSMUEBTga4onuNdnoDX2gVe6keDFL9PmDVLvEhwfJcqPYvKrwNe7ZReOn+aa15imDsdPkBCD8nt0/uKvcHsvsys4/hVI9nMBXOYmRTirGDmMY59TtyPWozQ7xbK+2bpR/4YmkT1Fz3GlEIZHMed3NSxF3TlS4XTZ5fvRxFpTHOImhwvnTdfPFqOJB+Fc3HQD1tz0AgTAril67N5Ccmz94aFjHxeiNHrMBkAdbItllPnjumlTbGZ+paa4jQc8Dht4wMcBFgImcqa4DKz2zIQtTSYCZgXjw5lYRj8Mha+28IJXA/LA8wFrlynWFrKqfz3T21bS2yDpbWsJ6tkn7+l5UvZBY5+ljW2d1dibNoTSGxCNEKsygcTTNjbTtWtWkNq/RVoek8llsjDxfcREJXFKzgiMp8gabD3sVQ7lZ7ICkSRPkm3yJF+icezn7OOmmCTQHg794bRpPtdsitU2VhnpzQX5yqRXLELZQ9MkteXcegNuTr4RywtQVgMrbSss8m2FANmdoIciVCI2tqusNDMQeFoeuZLU0TTJTVlQTAry3RKSUFRJb2VDvMqK4w9AmIPslm+FoaTPFVq0FHHC9VPKOlYBEMFO6wNi9tpvJGl1CUs6A+fgye0+uRhlPwErvelpdtOnukdbif5d0J//N0ROm/8GK77t3bBdmpGXVrBvmY5ZujLQTUp//l7ZXs54oPy2b0a+PsD565y/zflJzgc5H+H8Euffcj7J+S3OF1b8t/ARqu9s0xu1sE+NRGC1QdXrwu3t3pDf0xZSW0DT0uSsC6reULQDsRW4eLwRvV7TwhrTNOleTWf2PW0hP+G+YDiiRsK+p1Xy1egLh0Kqj0h7VZ1oQ952dWYV7iAm1Bb26cE/9kTUINsC0myvvMPm+m1b6z1rVlf5g0FIYvVuLt6j/yP9DmGNp0c=",validate=True))
    digest=hashlib.sha256(raw).hexdigest()
    need(len(raw)==3584 and digest=="2e317309db0d61b558917b9d5ab66db2ec408f1e0795db7ecd26e161dcd38769","helper_sha")
    with tempfile.TemporaryDirectory(prefix="synthetic-ipv6-helper-") as td:
        p=pathlib.Path(td)/"probe.exe";p.write_bytes(raw)
        need(hashlib.sha256(p.read_bytes()).hexdigest()==digest,"helper_readback")
        for args in ([],["0","1"],["1","1"],["1","2","3"],["::1","2"]):
            x=subprocess.run([str(p),*args],timeout=5,capture_output=True)
            need(x.returncode==79,"invalid_argument")
        with socket.socket(socket.AF_INET6,socket.SOCK_STREAM) as listener, socket.socket(socket.AF_INET6,socket.SOCK_STREAM) as reserve:
            for sock in (listener,reserve):
                sock.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
                sock.bind(("::1",0));sock.settimeout(3)
            listener.listen(1);port=listener.getsockname()[1];src=reserve.getsockname()[1]
            reserve.close()
            x=subprocess.run([str(p),str(port),str(src)],timeout=5,capture_output=True)
            need(x.returncode==71,"helper_connect_"+str(x.returncode))
            with listener.accept()[0] as c:
                peer=c.getpeername()
                need(peer[0]=="::1" and peer[1]==src,"source_tuple")
        need(hashlib.sha256(p.read_bytes()).hexdigest()==digest,"helper_unchanged")
    need(not pathlib.Path(td).exists(),"helper_scratch_removed")
    return {"helper_sha256":digest,"invalid_args_rejected":5,"exact_ipv6_source_tuple":True,"child_exit":71,"scratch_removed":True}

if __name__=="__main__":
    out={"run":RUN,"classification":"HOSTED_FIXED_HELPER_AND_CORRECTED_HEADER_CONTRACT_NOT_ISOLATION",
         "policy_changed":False,"appcontainer_started":False,"actual_drop_observed":False,
         "network_isolation_proven":False,"core_changed":False,"candidate_executed":False}
    try:
        ids=live_ids();out["native_layer_ids"]=ids;out.update(matrix(ids))
        out["fixed_helper"]=fixed_helper();out["status"]="PASS"
    except Exception as e:out.update(status="HOLD",error_type=type(e).__name__,error=str(e)[:180])
    print("PROBE_RESULT "+json.dumps(out,sort_keys=True),flush=True)
    sys.exit(0 if out["status"]=="PASS" else 3)
