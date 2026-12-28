"""Same-host three real release processes, G2 focused diagnostic, not full gate."""
import hashlib,json,pathlib,tempfile,subprocess,time,shutil,urllib.request,urllib.error,sqlite3,secrets,itertools,sys,socket
from writer_diagnostic import NODE,EXPECTED,ROOT,reserve,tcp
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha(NODE.read_bytes())==EXPECTED
MAIN=("A","B","C")
SIDES=MAIN+("D",)
PRIVATE=("A","D")
def reserve_16():
    sockets=[]
    try:
        for _ in range(16):
            s=socket.socket();s.bind(("127.0.0.1",0));sockets.append(s)
        return [s.getsockname()[1] for s in sockets]
    finally:
        for s in sockets:s.close()
def cycle(n):
    lab=pathlib.Path(tempfile.mkdtemp(prefix="mesh-diag-",dir=ROOT))
    home=lab/"home";home.mkdir(mode=0o700)
    env={"HOME":str(home),"PATH":"/usr/bin:/bin","XDG_CONFIG_HOME":str(home/"config"),
         "XDG_DATA_HOME":str(home/"data"),"XDG_CACHE_HOME":str(home/"cache"),
         "PEERPACT_COLDSTART":"off","PEERPACT_PEER_BIND":"127.0.0.1","PEERPACT_UPDATE_OFFLINE":"1",
         "PEERPACT_PROBE_INTERVAL_S":"0","PEERPACT_TUNNEL_AUTO_RESTORE":"0","PEERPACT_AUTO_MESH":"0",
         "PEERPACT_DIRECT_WAKE_ENABLED":"0","PEERPACT_AUTO_START":"0","PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE":"1"}
    project="womcloud-mesh-"+secrets.token_hex(6); other=project+"-private"
    processes=[];active={};ports=[];fp={};cases=[]
    result={"cycle":n,"phase":"start","checks":{},"messages":[],"failure":None}
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def require(ok,label):
        if not ok:raise RuntimeError(label)
        result["checks"][label]=True
    def until(check,label,seconds=30):
        deadline=time.monotonic()+seconds
        while time.monotonic()<deadline:
            if v:=check():return v
            time.sleep(.15)
        raise RuntimeError(label)
    def cmd(s,args):
        p=sideports[s]
        return [str(NODE),"--data-dir",str(lab/s),"--mcp-port",str(p[0]),"--peer-port",str(p[1]),"--metrics-port",str(p[2]),"--tunnel-ingress-port",str(p[3])]+args
    def cli(s,args):
        p=subprocess.run(cmd(s,["--json"]+args),env=env,cwd=lab,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
        try:v=json.loads(p.stdout)
        except ValueError:raise RuntimeError("cli_invalid_json")
        if p.returncode or v.get("ok") is False:
            # Record only subcommand, exit code and error class, not raw identity/endpoint.
            print("synthetic CLI diagnostic:",args[:2],p.returncode,v.get("error",{}).get("code"),file=sys.stderr)
            raise RuntimeError("cli_"+args[0]+"_"+args[1]+"_failed")
        return v["data"] if v.get("ok") is True else v
    def api(s,name,args):
        token=(lab/s/"control.token").read_text().strip()
        request=urllib.request.Request(f"http://127.0.0.1:{sideports[s][0]}/v1/tools/peerpact_"+name,data=json.dumps(args).encode(),headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
        try:
            with opener.open(request,timeout=25) as response:return json.loads(response.read(2*1024*1024))
        except urllib.error.HTTPError as e:
            try:return json.loads(e.read(2*1024*1024))
            except ValueError:raise RuntimeError("control_http_error")
    def tool(s,name,args):
        v=api(s,name,args)
        if v.get("ok") is not True:raise RuntimeError("tool_"+name+"_failed")
        return v["data"]
    def start(s):
        child=subprocess.Popen(cmd(s,["serve"]),env=env,cwd=lab,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        processes.append(child);active[s]=child
        def ready():
            if child.poll() is not None:raise RuntimeError("daemon_exit")
            return tcp(sideports[s][0])
        until(ready,"daemon_startup",15)
        status=tool(s,"status",{});id=status["device_fp"]
        if s in fp and fp[s]!=id:raise RuntimeError("identity_changed")
        fp[s]=id
    def stop(s):
        child=active.pop(s)
        if child.poll() is None:child.kill()
        child.wait(timeout=5)
        if any(tcp(p) for p in sideports[s]):raise RuntimeError("listener_remained")
    def sql(s,sql,args=()):
        with sqlite3.connect(f"file:{lab/s/'replica.db'}?mode=ro",uri=True) as c:
            c.execute("pragma query_only=on");return c.execute(sql,args).fetchall()
    def pair(a,b,p):
        opening=cli(a,["auth","bound-open","--project-id",p,"--endpoint",f"127.0.0.1:{sideports[a][1]}"])
        path=lab/"opening.json";path.write_text(opening["content"])
        reply=cli(b,["auth","bound-reply","--project-id",p,"--role","collaborator","--endpoint",f"127.0.0.1:{sideports[b][1]}","--in",str(path)])
        path.unlink();path=lab/"reply.json";path.write_text(reply["content"])
        established=cli(a,["auth","bound-import","--project-id",p,"--role","collaborator","--in",str(path)])
        path.unlink()
        if not established.get("session_established") or opening["card"]["card"]["fingerprint"]!=fp[a] or reply["card"]["responder"]["fingerprint"]!=fp[b]:raise RuntimeError("pair_failed")
    def pins(s,p,sides):
        rows=sql(s,"select fingerprint,pubkey,role,trust_state from peers where project_id=?",(p,))
        return len(rows)==len(sides) and {r[0] for r in rows}=={fp[a] for a in sides} and all(len(r[1])==32 and r[2:]==("collaborator","pinned") for r in rows)
    def board_rows(s,p,mid):
        data=tool(s,"board_read",{"project_id":p,"channel":"general","limit":100})
        return [m for m in data["messages"] if m["msg_id"]==mid]
    def db_count(s,p,mid):
        return sql(s,"select count(*) from messages where project_id=? and channel_id=? and kind='board' and msg_id=?",(p,p+":general",mid))[0][0]
    def verify(s,p,mid,src,text):
        rows=board_rows(s,p,mid)
        return len(rows)==1 and db_count(s,p,mid)==1 and rows[0]["author_fp"]==fp[src] and json.loads(rows[0]["body"])["text"]==text
    def post(src,dests,p,label,direct):
        text="synthetic-"+label+"-"+secrets.token_hex(4)
        args={"project_id":p,"channel":"general","text":text}
        if direct:args["to"]=fp[dests[0]]
        v=tool(src,"board_post",args);mid=v["msg_id"]
        targets=set([src,*dests]);start_time=time.monotonic()
        for s in targets:until(lambda s=s:verify(s,p,mid,src,text),"delivery_or_match_"+label)
        cases.append((p,mid,src,text,targets,label))
        result["messages"].append({"label":label,"id_sha256":sha(mid.encode()),"expected_receivers":len(dests),"receivers_verified":len(dests),"elapsed_ms":round((time.monotonic()-start_time)*1000)})
    def verify_all(label):
        for p,mid,src,text,targets,case in cases:
            for s in SIDES:
                if s in targets:
                    if not verify(s,p,mid,src,text):raise RuntimeError(label+"_"+case+"_expected_row")
                elif db_count(s,p,mid)!=0 or board_rows(s,p,mid):raise RuntimeError(label+"_"+case+"_unexpected_recipient")
                alt=other if p==project else project
                if db_count(s,alt,mid)!=0 or board_rows(s,alt,mid):raise RuntimeError(label+"_"+case+"_wrong_project")
        result["checks"][label]=True
    try:
        ports=reserve_16();sideports={s:ports[i*4:i*4+4] for i,s in enumerate(SIDES)}
        for s in SIDES:start(s)
        require(len(set(fp.values()))==4,"distinct_identities")
        result["phase"]="pair"
        for a,b in itertools.combinations(MAIN,2):
            pair(a,b,project);result["checks"]["pair_"+a+b]=True
        pair("A","D",other);result["checks"]["private_pair_AD"]=True
        for s in SIDES:
            require(pins(s,project,[x for x in MAIN if x!=s] if s in MAIN else []),"main_pin_"+s)
            require(pins(s,other,[x for x in PRIVATE if x!=s] if s in PRIVATE else []),"private_pin_"+s)
        until(lambda:all(sql(s,"select count(*) from outbox where acked_at is null")[0][0]==0 for s in SIDES),"pair_outbox_not_quiet")
        result["phase"]="p2p_only"
        for s in SIDES:stop(s)
        for s in SIDES:
            for p in ([project] if s in MAIN else [])+([other] if s in PRIVATE else []):
                actual=cli(s,["project-mode","--project-id",p,"--mode","p2p-only","--confirm"])
                require(actual["project_id"]==p and actual["deployment"]["mode"]=="p2p_only","p2p_mode_"+s+("_private" if p==other else "_main"))
        for s in SIDES:start(s)
        result["phase"]="mesh"
        for a,b in itertools.permutations(MAIN,2):post(a,[b],project,a+"_"+b,True)
        post("A",["B","C"],project,"main_broadcast",False)
        post("A",["D"],other,"private_broadcast",False)
        before=sql("B","select (select count(*) from messages),(select count(*) from outbox)")
        denied=api("B","board_post",{"project_id":other,"channel":"general","to":fp["A"],"text":"synthetic-wrong-project"})
        require(denied.get("ok") is False and sql("B","select (select count(*) from messages),(select count(*) from outbox)")==before,"wrong_project_target_denied_no_mutation")
        until(lambda:all(sql(s,"select count(*) from outbox where acked_at is null")[0][0]==0 for s in SIDES),"outbox_not_acked")
        verify_all("exact_scope_and_nonrecipients_after_ack")
        result["phase"]="restart"
        for s in SIDES:stop(s)
        for s in SIDES:start(s)
        verify_all("exact_scope_and_nonrecipients_after_restart")
        for s in SIDES:
            require(pins(s,project,[x for x in MAIN if x!=s] if s in MAIN else []),"restart_main_pin_"+s)
            require(pins(s,other,[x for x in PRIVATE if x!=s] if s in PRIVATE else []),"restart_private_pin_"+s)
            require(sql(s,"select (select count(*) from direct_wake_grants),(select count(*) from direct_wake_projections)")==[(0,0)],"no_direct_wake_"+s)
        result["phase"]="complete"
    except (RuntimeError,KeyError,TypeError,ValueError,OSError,sqlite3.Error,subprocess.TimeoutExpired) as e:
        result["failure"]=str(e) if isinstance(e,RuntimeError) else type(e).__name__
    finally:
        for child in reversed(processes):
            if child.poll() is None:child.kill()
            child.wait(timeout=5)
        result["children_remaining"]=sum(child.poll() is None for child in processes)
        result["ports_released"]=all(not tcp(p) for p in ports)
        shutil.rmtree(lab);result["lab_removed"]=not lab.exists()
    result["pass"]=result["phase"]=="complete" and result["failure"] is None and result["children_remaining"]==0 and result["ports_released"] and result["lab_removed"]
    return result
if __name__=="__main__":
    count=int(sys.argv[1]) if len(sys.argv)>1 else 1
    results=[cycle(n+1) for n in range(count)]
    report={"scope":"four real same-host local processes (three main mesh, one private member), exact release; no G2 full or cross-host/signature gate, no model","source_sha":"eeb99f21b6096bf98f00ba4cb87204c045728168","node_sha256":EXPECTED,"cases":results,"artifact_integrity_after":sha(NODE.read_bytes())==EXPECTED}
    print(json.dumps(report,indent=2))
    raise SystemExit(0 if report["artifact_integrity_after"] and all(x["pass"] for x in results) else 1)
