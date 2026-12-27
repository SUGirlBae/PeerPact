"""Independent short-code private relay first-probe control without QA05 gates."""
import hashlib,json,pathlib,tempfile,subprocess,time,shutil,urllib.request,urllib.error,threading,re,sqlite3,secrets
from writer_diagnostic import NODE,EXPECTED,ROOT,reserve,tcp
assert hashlib.sha256(NODE.read_bytes()).hexdigest()==EXPECTED
RELAY=NODE.with_name("peerpact-relay")
RELAY_HASH="b953ede7791375105b40de4bd4b00d80bd05d566d0041fb1de211b4c61392e36"
assert hashlib.sha256(RELAY.read_bytes()).hexdigest()==RELAY_HASH
ANSI=re.compile(rb"\x1b\[[0-9;]*m")
PREFIX=rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z +DEBUG +probe rate limited"
SIMPLE=re.compile(PREFIX+rb' +probe_stage="(workload_admission|local_peer_busy_pre_seal|receiver_quota)"')
DURABLE=re.compile(PREFIX+rb' after durable send attempt +probe_stage="recipient_or_transport_deferred" +attempt_before=(\d{1,10}) +attempt_after=(\d{1,10})')
def parse(raw):
    clean=ANSI.sub(b"",raw.rstrip(b"\r\n"))
    if m:=SIMPLE.fullmatch(clean):return {"stage":m[1].decode("ascii")}
    if m:=DURABLE.fullmatch(clean):
        a,b=map(int,m.groups())
        if max(a,b)<=0xffffffff:return {"stage":"recipient_or_transport_deferred","attempt_before":a,"attempt_after":b}
    return None
def cycle(i):
    lab=pathlib.Path(tempfile.mkdtemp(prefix="fresh-short-code-",dir=ROOT));home=lab/"home";home.mkdir(mode=0o700)
    env={"HOME":str(home),"PATH":"/usr/bin:/bin","XDG_CONFIG_HOME":str(home/"config"),"XDG_DATA_HOME":str(home/"data"),"XDG_CACHE_HOME":str(home/"cache"),"PEERPACT_COLDSTART":"off","PEERPACT_PEER_BIND":"127.0.0.1","PEERPACT_UPDATE_OFFLINE":"1","PEERPACT_PROBE_INTERVAL_S":"0","PEERPACT_LOG_LEVEL":"off,peerpact_node::tools=debug","NO_COLOR":"1"}
    result={"pair":i,"setup":False,"attempts":{},"signals":[],"trace_complete":True,"failure":None}
    project="womcloud-short-code-probe-fixture";children=[];threads=[];ended=set();ports=[];origin=time.monotonic_ns()
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def drain(side,f):
        try:
            # Bounded line reader; overlong lines are discarded without exposing bytes.
            while chunk:=f.readline(2049):
                if len(chunk)>2048 or not chunk.endswith(b"\n"):
                    result["trace_complete"]=False
                    while chunk and not chunk.endswith(b"\n"):chunk=f.readline(2049)
                    continue
                item=parse(chunk)
                if item is not None and len(result["signals"])<64:
                    result["signals"].append(dict(item,side=side,seen_us=(time.monotonic_ns()-origin)//1000))
                elif item is not None or b"probe_stage" in chunk:result["trace_complete"]=False
        finally:ended.add(side);f.close()
    def cmd(d,p,args):
        return [str(NODE),"--data-dir",str(d),"--mcp-port",str(p[0]),"--peer-port",str(p[1]),"--metrics-port",str(p[2]),"--tunnel-ingress-port",str(p[3])]+args
    def call(d,p,args):
        r=subprocess.run(cmd(d,p,["--json"]+args),cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
        try:data=json.loads(r.stdout)
        except ValueError:raise RuntimeError("invalid_cli_json")
        if r.returncode!=0 or data.get("ok") is not True:raise RuntimeError("cli_setup_failure")
        return data["data"]
    def start(side,d,p):
        child=subprocess.Popen(cmd(d,p,["serve"]),cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,start_new_session=True);children.append(child)
        t=threading.Thread(target=drain,args=(side,child.stderr),daemon=True);threads.append(t);t.start()
        start=time.monotonic()
        while time.monotonic()-start<15:
            if child.poll() is not None:raise RuntimeError("daemon_exit")
            if tcp(p[0]) and child.poll() is None:call(d,p,["status"]);return
            time.sleep(.05)
        raise RuntimeError("startup_timeout")
    def probe(side,d,p,fp):
        token=(d/"control.token").read_text().strip()
        req=urllib.request.Request(f"http://127.0.0.1:{p[0]}/v1/tools/peerpact_probe",data=json.dumps({"project_id":project,"to":fp,"timeout_ms":3500}).encode(),headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"},method="POST")
        t=time.monotonic_ns()
        try:
            with opener.open(req,timeout=10) as response:
                http=response.status;payload=json.loads(response.read(1048576))
        except urllib.error.HTTPError as e:http=e.code;payload={}
        except (OSError,ValueError):http=None;payload={}
        rows=[row for row in payload.get("data",{}).get("probes",[]) if row.get("project_id")==project and row.get("to")==fp]
        status=rows[0].get("status") if len(rows)==1 else None
        if type(status) is not int or not 100<=status<=599:status=None
        detail=rows[0].get("detail") if len(rows)==1 else None
        result["attempts"][side]={"http_envelope":http,"payload_status":status,"matching_rows":len(rows),"detail_class":detail if detail in ("timeout","rate_limited") else "other","ordinal":1,"elapsed_ms":(time.monotonic_ns()-t)//1000000}
    def api(d,p,path,args=None):
        token=(d/"control.token").read_text().strip()
        req=urllib.request.Request(f"http://127.0.0.1:{p[0]}"+path,
            data=json.dumps(args).encode() if args is not None else None,
            headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
        try:
            with opener.open(req,timeout=28) as response:
                return json.loads(response.read(1048576))
        except (OSError,ValueError):raise RuntimeError("control_setup_request_failed")
    def tool(d,p,name,args):
        result=api(d,p,"/v1/tools/peerpact_"+name,args)
        if result.get("ok") is not True:raise RuntimeError(name+"_setup_failed")
        return result["data"]
    def until(check,label,seconds=30):
        start=time.monotonic()
        while time.monotonic()-start<seconds:
            if check():return
            time.sleep(.15)
        raise RuntimeError(label)
    def relay_ready(d,p):
        r=api(d,p,"/v1/connection/report?project_id="+project)
        return any(x.get("project_id")==project and x.get("route")=="shared_relay" and x.get("mode") in ("ws","http_drain") and x.get("drain_requests",0)>0 and x.get("failures")==0 for x in r.get("data",{}).get("relays",[]))
    def host_completed(d,other):
        with sqlite3.connect(f"file:{d/'replica.db'}?mode=ro",uri=True) as conn:
            conn.execute("pragma query_only=on")
            rows=conn.execute("select count(*) from peers where project_id=? and fingerprint=? and trust_state in ('pending','pinned')",(project,other)).fetchone()
        return rows[0]==1
    def pin_check(d,other):
        with sqlite3.connect(f"file:{d/'replica.db'}?mode=ro",uri=True) as conn:
            rows=conn.execute("select fingerprint,pubkey,role,trust_state from peers where project_id=?",(project,)).fetchall()
        return len(rows)==1 and rows[0][0]==other and len(rows[0][1])==32 and rows[0][2:]==("collaborator","pinned")
    try:
        ports=reserve()[:9];a,b=lab/"a",lab/"b";pa,pb=ports[:4],ports[4:8];relay_port=ports[8]
        env["PEERPACT_RELAY_TOKEN"]=secrets.token_hex(32)
        env["PEERPACT_RELAY_URL"]=f"http://127.0.0.1:{relay_port}"
        relay=subprocess.Popen([str(RELAY),"server","--bind","127.0.0.1","--port",str(relay_port),"--state-dir",str(lab/"relay-state")],cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        children.append(relay)
        until(lambda:relay.poll() is None and tcp(relay_port),"relay_startup_failed",15)
        start("A",a,pa);start("B",b,pb)
        af=tool(a,pa,"status",{})["device_fp"];bf=tool(b,pb,"status",{})["device_fp"]
        if af==bf:raise RuntimeError("identity_collision")
        opening=tool(a,pa,"pair_create",{"project_id":project,"role":"collaborator"})
        if opening.get("host_fp")!=af:raise RuntimeError("pair_host_mismatch")
        until(lambda:relay_ready(a,pa),"relay_registration_failed")
        join=tool(b,pb,"pair_join",{"project_id":project,"host_fp":af,"code":opening["code"],"timeout_ms":15000})
        if join.get("fingerprint")!=af or join.get("proof_queued") is not True:raise RuntimeError("pair_join_failed")
        until(lambda:host_completed(a,bf),"host_pair_completion_failed",35)
        for d,p,fp,other_port in ((a,pa,bf,pb[1]),(b,pb,af,pa[1])):
            approved=tool(d,p,"pair_approve",{"project_id":project,"fingerprint":fp,"role":"collaborator"})
            if approved.get("approved") is not True or not pin_check(d,fp):raise RuntimeError("pin_setup_failed")
        for d,p,fp,other_port in ((a,pa,bf,pb[1]),(b,pb,af,pa[1])):
            routed=api(d,p,"/v1/peers/"+fp+"/route",{"endpoint":f"127.0.0.1:{other_port}"})
            if routed.get("ok") is not True:raise RuntimeError("direct_route_setup_failed")
        result["setup"]=True
        # Exactly one first probe per side, A then B; no artificial settling delay or retry.
        probe("A",a,pa,bf);probe("B",b,pb,af)
    except (RuntimeError,KeyError,TypeError,OSError,ValueError,sqlite3.Error,subprocess.TimeoutExpired) as e:
        result["failure"]=str(e) if isinstance(e,RuntimeError) else type(e).__name__
    finally:
        for child in reversed(children):
            if child.poll() is None:child.kill()
            child.wait(timeout=3)
        for t in threads:t.join(timeout=5)
        result["trace_complete"]=result["trace_complete"] and ended=={"A","B"} and all(not t.is_alive() for t in threads)
        result["remaining_children"]=sum(child.poll() is None for child in children)
        result["ports_released"]=all(not tcp(p) for p in ports)
        shutil.rmtree(lab);result["lab_removed"]=not lab.exists()
    result["pass"]=result["failure"] is None and result["setup"] and set(result["attempts"])=={"A","B"} and all(x["payload_status"]==200 and x["matching_rows"]==1 for x in result["attempts"].values()) and result["trace_complete"] and not result["signals"] and result["remaining_children"]==0 and result["ports_released"] and result["lab_removed"]
    return result
if __name__=="__main__":
    cases=[cycle(i) for i in range(1,11)]
    report={"scope":"same-host short-code via private relay then direct route first-probe control, without QA05 gates/quiet or official harness","source_sha":"eeb99f21b6096bf98f00ba4cb87204c045728168","node_sha256":EXPECTED,"relay_sha256":RELAY_HASH,"cases":cases}
    (ROOT/"fresh-short-code-probe-result.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({"pairs":len(cases),"pass":sum(c["pass"] for c in cases),"first_200":sum(p["payload_status"]==200 for c in cases for p in c["attempts"].values()),"attempts":sum(len(c["attempts"]) for c in cases),"trace_complete":sum(c["trace_complete"] for c in cases),"signals":sum(len(c["signals"]) for c in cases),"failures":[{"pair":c["pair"],"failure":c["failure"],"attempts":c["attempts"]} for c in cases if not c["pass"]]}))
    raise SystemExit(0 if all(c["pass"] for c in cases) else 1)
