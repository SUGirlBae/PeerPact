"""Disposable same-host project recovery control; no live project, model, or SSH."""
import argparse,hashlib,json,pathlib,shutil,socket,sqlite3,subprocess,tempfile,time
from contextlib import closing
NODE=None
PROJECT_OPTION=None
EXPECTED="8b9023cf51fcff28c1371c45933d85d1a2a42cd309a5e03418e634e35e760c89"
PROJECT="shiro-local-recovery-control"
def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def reserve(n):
    sockets=[]
    try:
        for _ in range(n):
            s=socket.socket();s.bind(("127.0.0.1",0));sockets.append(s)
        return [s.getsockname()[1] for s in sockets]
    finally:
        for s in sockets:s.close()
def listening(p):
    with closing(socket.socket()) as s:
        s.settimeout(.1);return s.connect_ex(("127.0.0.1",p))==0
def cycle(i):
    lab=pathlib.Path(tempfile.mkdtemp(prefix="shiro-recovery-"))
    home=lab/"home";home.mkdir(mode=0o700)
    env={"HOME":str(home),"PATH":"/usr/bin:/bin","XDG_CONFIG_HOME":str(home/"config"),"XDG_DATA_HOME":str(home/"data"),"XDG_CACHE_HOME":str(home/"cache"),"PEERPACT_COLDSTART":"off","PEERPACT_PEER_BIND":"127.0.0.1","PEERPACT_UPDATE_OFFLINE":"1","PEERPACT_PROBE_INTERVAL_S":"0","NO_COLOR":"1"}
    ports=reserve(13);a,b,c=lab/"a",lab/"b",lab/"c";pa,pb,pc=ports[:4],ports[4:8],ports[8:12];ps=ports[12];scratch=lab/"scratch"
    children=[]; result={"case":i,"steps":{},"failure":None};step=result["steps"]
    def req(cond,label):
        if not cond: raise RuntimeError(label)
        step[label]=True
    def cmd(d,p,args):
        return [str(NODE),"--data-dir",str(d),"--mcp-port",str(p[0]),"--peer-port",str(p[1]),"--metrics-port",str(p[2]),"--tunnel-ingress-port",str(p[3]),*args]
    def call(d,p,args,ok=True):
        r=subprocess.run(cmd(d,p,["--json",*args]),cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
        try: j=json.loads(r.stdout)
        except ValueError: raise RuntimeError("invalid_cli_json")
        if ok and (r.returncode or j.get("ok") is False): raise RuntimeError("cli_fail_"+args[0])
        return r.returncode,j
    def start(d,p):
        child=subprocess.Popen(cmd(d,p,["serve"]),cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True);children.append(child)
        until=time.monotonic()+15
        while time.monotonic()<until:
            if child.poll() is not None: raise RuntimeError("daemon_exited")
            if listening(p[0]):
                call(d,p,["status"]);return child
            time.sleep(.05)
        raise RuntimeError("daemon_timeout")
    def stop(child):
        if child.poll() is None: child.terminate()
        try:child.wait(timeout=5)
        except subprocess.TimeoutExpired:child.kill();child.wait(timeout=5)
    def export(d,out):
        rc,j=call(scratch,[ps,*pc[1:]],["project-export","--project-id",PROJECT,"--state-dir",str(d),"--out",str(out)])
        req(rc==0 and j.get("ok") is True and j.get("project_id")==PROJECT and len(j["checksum_blake3"])==64,"export_"+out.stem)
        x=json.loads(out.read_bytes());req(x["checksum_blake3"]==j["checksum_blake3"] and x["payload"]["project_id"]==PROJECT,"bundle_"+out.stem)
        return x["payload"]
    def readrows(d):
        with sqlite3.connect(f"file:{d/'replica.db'}?mode=ro",uri=True) as db:
            return db.execute("SELECT msg_id,author_fp,project_id,body_json FROM messages WHERE project_id=? ORDER BY msg_id",(PROJECT,)).fetchall()
    def wait_marker(d,marker,author):
        until=time.monotonic()+12
        while time.monotonic()<until:
            rows=[x for x in readrows(d) if marker in x[3] and x[1]==author]
            if len(rows)==1:return rows[0]
            if len(rows)>1: raise RuntimeError("duplicate")
            time.sleep(.05)
        raise RuntimeError("recipient_timeout")
    def restore(d,p,src,ok=True):
        args=["project-restore","--state-dir",str(d),"--in",str(src)]
        if PROJECT_OPTION:args.extend([PROJECT_OPTION,PROJECT])
        return call(scratch,p,args,ok)
    try:
        ca=start(a,pa);cb=start(b,pb)
        _,o=call(a,pa,["auth","bound-open","--project-id",PROJECT,"--endpoint",f"127.0.0.1:{pa[1]}"]);o=o["data"]
        op=lab/"opening.json";op.write_text(o["content"])
        _,r=call(b,pb,["auth","bound-reply","--project-id",PROJECT,"--role","collaborator","--endpoint",f"127.0.0.1:{pb[1]}","--in",str(op)]);r=r["data"]
        rp=lab/"reply.json";rp.write_text(r["content"])
        _,im=call(a,pa,["auth","bound-import","--project-id",PROJECT,"--role","collaborator","--in",str(rp)])
        af=o["card"]["card"]["fingerprint"];bf=r["card"]["responder"]["fingerprint"]
        req(im["data"]["session_established"] is True and af!=bf,"bound_v2")
        marker=f"shiro-synthetic-recovery-{i}"
        call(b,pb,["message","send","--project-id",PROJECT,"--to",af,"--text",marker])
        row=wait_marker(a,marker,bf); req(row[2]==PROJECT,"recipient_one_row")
        live=lab/"live.json";pl=export(a,live)
        req(any(m["msg_id"]==row[0] and m["author_fp"]==bf for m in pl["messages"]),"live_contains_recipient_row")
        req(ca.poll() is None,"live_export_while_writer")
        rc,err=restore(a,[ps,*pc[1:]],live,False)
        req(rc==1 and err.get("ok") is False and err.get("error",{}).get("code")=="cli_error" and any(t in err["error"].get("message","").lower() for t in ("replica is in use","replica already open")),"live_restore_refused")
        req(ca.poll() is None and readrows(a).count(row)==1,"live_writer_unchanged")
        stop(cb);stop(ca)
        offline=lab/"offline.json";po=export(a,offline)
        req(any(m["msg_id"]==row[0] and m["author_fp"]==bf for m in po["messages"]),"offline_contains_recipient_row")
        rc,j=restore(a,[ps,*pc[1:]],offline)
        req(rc==0 and j.get("project_id")==PROJECT,"stopped_restore_same_replica")
        req(readrows(a).count(row)==1,"same_replica_one_row")
        rc,j=restore(c,[ps,*pc[1:]],offline)
        req(rc==0 and j.get("project_id")==PROJECT,"fresh_untimed_restore")
        req(readrows(c).count(row)==1,"fresh_untimed_one_row")
        fresh=lab/"fresh.json";pf=export(c,fresh)
        def identity_rows(p):return sorted((m["msg_id"],m["author_fp"],m["project_id"],m["body_json"]) for m in p["messages"])
        req(identity_rows(po)==identity_rows(pf),"fresh_reexport_message_equality")
        req(not po["project_memberships"] and not po["membership_watermarks"],"untimed_scope_only")
    except (RuntimeError,KeyError,TypeError,OSError,ValueError,sqlite3.Error,subprocess.TimeoutExpired) as e:
        result["failure"]=str(e) if isinstance(e,RuntimeError) else type(e).__name__
    finally:
        for child in reversed(children):stop(child)
        result["children_reaped"]=all(ch.poll() is not None for ch in children)
        result["ports_released"]=all(not listening(p) for p in ports)
        shutil.rmtree(lab);result["cleaned"]=not lab.exists()
    result["pass"]=result["failure"] is None and result["children_reaped"] and result["ports_released"] and result["cleaned"]
    return result
if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary",required=True,type=pathlib.Path)
    parser.add_argument("--output",required=True,type=pathlib.Path)
    parser.add_argument("--source-sha",default="eeb99f21b6096bf98f00ba4cb87204c045728168")
    parser.add_argument("--node-sha256",default=EXPECTED)
    parser.add_argument("--project-option",choices=("--project-id","--expected-project-id"))
    args=parser.parse_args()
    NODE=args.binary.resolve(strict=True);PROJECT_OPTION=args.project_option;EXPECTED=args.node_sha256
    if args.source_sha!="eeb99f21b6096bf98f00ba4cb87204c045728168" and not PROJECT_OPTION:raise SystemExit("candidate requires explicit expected-project option")
    assert NODE.is_file() and sha(NODE)==EXPECTED
    cases=[cycle(i) for i in range(1,4)]
    assert sha(NODE)==EXPECTED
    report={"source_sha":args.source_sha,"node_sha256":EXPECTED,"scope":"same-host legitimate bound V2 untimed local backup/recovery; no timed membership or concurrent writer snapshot assertion","cases":cases}
    with args.output.open("x",encoding="utf-8") as output:
        output.write(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))
    raise SystemExit(0 if all(c["pass"] for c in cases) else 1)
