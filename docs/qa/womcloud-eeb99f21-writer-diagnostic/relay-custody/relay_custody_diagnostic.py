"""Exact release G3 focused relay custody and reply correlation; loopback only, not QA05."""
import hashlib, json, pathlib, tempfile, subprocess, time, shutil, urllib.request, sqlite3, secrets
from writer_diagnostic import NODE, EXPECTED, ROOT, reserve, tcp

RELAY = NODE.with_name("peerpact-relay")
RELAY_HASH = "b953ede7791375105b40de4bd4b00d80bd05d566d0041fb1de211b4c61392e36"
ZIP_HASH = "480cf1fb4250eb7b17099eaa90e7fcab5541aca19043b2f13cf05491935801b0"
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(NODE.read_bytes()) == EXPECTED and sha(RELAY.read_bytes()) == RELAY_HASH

def cycle(index):
    lab = pathlib.Path(tempfile.mkdtemp(prefix="relay-custody-", dir=ROOT))
    home = lab / "home"; home.mkdir(mode=0o700)
    env = {"HOME":str(home),"PATH":"/usr/bin:/bin","XDG_CONFIG_HOME":str(home/"config"),
           "XDG_DATA_HOME":str(home/"data"),"XDG_CACHE_HOME":str(home/"cache"),
           "PEERPACT_COLDSTART":"off","PEERPACT_PEER_BIND":"127.0.0.1","PEERPACT_UPDATE_OFFLINE":"1",
           "PEERPACT_PROBE_INTERVAL_S":"0","PEERPACT_TUNNEL_AUTO_RESTORE":"0","PEERPACT_AUTO_MESH":"0",
           "PEERPACT_DIRECT_WAKE_ENABLED":"0","PEERPACT_AUTO_START":"0","PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE":"1",
           "PEERPACT_RELAY_TOKEN":secrets.token_hex(32)}
    result = {"cycle":index,"checks":{},"failure":None,"phase":"init"}
    children = []; ports = []; active = {}; fp = {}
    project = "womcloud-custody-" + secrets.token_hex(6)
    other = project + "-other"; relay_state = lab / "relay-state"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def must(ok,label):
        if not ok: raise RuntimeError(label)
        result["checks"][label] = True
    def until(fn,label,seconds=35):
        begin = time.monotonic()
        while time.monotonic()-begin < seconds:
            if val := fn(): return val
            time.sleep(.15)
        raise RuntimeError(label)
    def command(side,args):
        p=side_ports[side]
        return [str(NODE),"--data-dir",str(lab/side),"--mcp-port",str(p[0]),"--peer-port",str(p[1]),"--metrics-port",str(p[2]),"--tunnel-ingress-port",str(p[3])]+args
    def cli(side,args):
        p=subprocess.run(command(side,["--json"]+args),cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30)
        try: v=json.loads(p.stdout)
        except ValueError: raise RuntimeError("invalid_cli_json")
        if p.returncode or not isinstance(v,dict): raise RuntimeError("cli_"+args[0]+"_failed")
        # project-mode emits a raw policy object (not the MCP ok/data envelope).
        if v.get("ok") is False: raise RuntimeError("cli_"+args[0]+"_failed")
        data=v["data"] if v.get("ok") is True else v
        if data.get("project_id")!=project or not isinstance(data.get("deployment"),dict):raise RuntimeError("cli_policy_schema")
        return data
    def api(side,path,args=None):
        token=(lab/side/"control.token").read_text().strip()
        req=urllib.request.Request(f"http://127.0.0.1:{side_ports[side][0]}"+path,data=json.dumps(args).encode() if args is not None else None,headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
        with opener.open(req,timeout=28) as response: return json.loads(response.read(2*1024*1024))
    def tool(side,name,args):
        v=api(side,"/v1/tools/peerpact_"+name,args)
        if v.get("ok") is not True: raise RuntimeError("tool_"+name+"_failed")
        return v["data"]
    def spawn(side,cmd,port):
        child=subprocess.Popen(cmd,cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        children.append(child); active[side]=child
        def ready():
            if child.poll() is not None: raise RuntimeError(side+"_child_exit")
            return tcp(port)
        until(ready,side+"_startup_failed",15)
    def start(side):
        spawn(side,command(side,["serve"]),side_ports[side][0])
        status=tool(side,"status",{})
        if side in fp and fp[side]!=status["device_fp"]:raise RuntimeError("identity_changed")
        fp[side]=status["device_fp"]
    def stop(side):
        p=active.pop(side)
        if p.poll() is None:p.kill()
        p.wait(timeout=5)
        if any(tcp(x) for x in (side_ports[side] if side!="relay" else [relay_port])):raise RuntimeError("listener_remained")
    def relay_start():
        spawn("relay",[str(RELAY),"server","--bind","127.0.0.1","--port",str(relay_port),"--state-dir",str(relay_state)],relay_port)
    def sql(side,query,args=()):
        with sqlite3.connect(f"file:{lab/side/'replica.db'}?mode=ro",uri=True) as c:
            c.execute("pragma query_only=on");return c.execute(query,args).fetchall()
    def pending(side):
        return sql(side,"select count(*) from outbox where project_id=? and acked_at is null",(project,))[0][0]
    def quiet():
        until(lambda:not pending("A") and not pending("B"),"pending_pairing")
    def pinned(side,peer):
        return sql(side,"select fingerprint,role,trust_state from peers where project_id=?",(project,))==[(fp[peer],"collaborator","pinned")]
    def relay_ready(side):
        d=api(side,"/v1/connection/report?project_id="+project)["data"]
        return any(x.get("project_id")==project and x.get("route")=="shared_relay" and x.get("mode") in ("ws","http_drain") and x.get("drain_requests",0)>0 and x.get("failures")==0 for x in d.get("relays",[]))
    def board(side,proj=project):
        return tool(side,"board_read",{"project_id":proj,"channel":"general","limit":100})["messages"]
    def row(side,mid,proj=project):
        matches=[m for m in board(side,proj) if m["msg_id"]==mid]
        if len(matches)>1:raise RuntimeError("duplicate_board_id")
        return matches[0] if matches else None
    def db_rows(side,mid,proj=project):
        return sql(side,"select count(*) from messages where project_id=? and channel_id=? and kind='board' and msg_id=?",(proj,proj+":general",mid))[0][0]
    def outbox(side,peer):
        return {key:(sha(blob),acked) for key,blob,acked in sql(side,"select msg_id,frame_blob,acked_at from outbox where project_id=? and peer_fp=?",(project,fp[peer]))}
    def post(side,peer,text,parent=None):
        args={"project_id":project,"channel":"general","text":text,"to":fp[peer]}
        if parent is not None:args["ref_seq"]=parent["seq"]
        before=outbox(side,peer); data=tool(side,"board_post",args)
        mid=data["msg_id"]; after=outbox(side,peer); keys=set(after)-set(before)
        if len(keys)!=1 or db_rows(side,mid)!=1: raise RuntimeError("board_outbox_correlation")
        k=keys.pop()
        return mid,k,after[k][0]
    def disk_frames(digest,peer):
        # Read only an isolated synthetic snapshot. Relay itself verifies BLAKE3 when reopening;
        # this check compares exact bytes with the sender's sealed outbox using SHA256.
        magic,checksum,payload=(relay_state/"state.v1").read_bytes().split(b"\n",2)
        if magic!=b"PEERPACT-RELAY-STATE-V1" or len(checksum)!=64:raise RuntimeError("unexpected_relay_snapshot")
        state=json.loads(payload)
        return [f["delivery_seq"] for key,mailbox in state["mailboxes"] if key==[project,fp[peer]] for f in mailbox["frames"] if f["peer"]==fp["A"] and f["project_id"]==project and sha(bytes.fromhex(f["ciphertext"]))==digest]
    def validate(side,mid,parent,author,text):
        r=row(side,mid); pr=row(side,parent)
        return bool(r and pr and r["author_fp"]==fp[author] and json.loads(r["body"])["text"]==text 
                    and r["ref_seq"]==pr["seq"] and db_rows(side,mid)==1 and not db_rows(side,mid,other)
                    and row(side,mid,other) is None)
    try:
        ports=reserve()[:9];side_ports={"A":ports[:4],"B":ports[4:8]};relay_port=ports[8]
        relay_url=f"http://127.0.0.1:{relay_port}";env["PEERPACT_RELAY_URL"]=relay_url
        relay_start();start("A");start("B");result["phase"]="pair"
        seed=tool("B","board_post",{"project_id":project,"channel":"general","text":"synthetic seed"})["msg_id"]
        must(db_rows("B",seed)==1,"local_seed")
        opening=tool("A","pair_create",{"project_id":project,"role":"collaborator"})
        must(opening["host_fp"]==fp["A"] and fp["A"]!=fp["B"],"distinct_pair")
        until(lambda:relay_ready("A"),"relay_registration")
        joined=tool("B","pair_join",{"project_id":project,"host_fp":fp["A"],"code":opening["code"],"timeout_ms":15000})
        must(joined["fingerprint"]==fp["A"] and joined["proof_queued"],"join")
        until(lambda:sql("A","select count(*) from peers where project_id=? and fingerprint=? and trust_state in ('pending','pinned')",(project,fp["B"]))==[(1,)],"host_pair_completion")
        for side,peer in (("A","B"),("B","A")):
            approved=tool(side,"pair_approve",{"project_id":project,"fingerprint":fp[peer],"role":"collaborator"})
            must(approved["approved"] and pinned(side,peer),"pin_"+side)
        quiet();result["phase"]="server_only"
        for side in ("A","B"): stop(side)
        for side in ("A","B"):
            cli(side,["project-mode","--project-id",project,"--mode","server-only","--confirm","--server-base",relay_url])
            actual=cli(side,["project-mode","--project-id",project])
            must(actual["project_id"]==project and actual["deployment"]["mode"]=="server_only" and actual["deployment"]["server_base"].rstrip("/")==relay_url,"server_only_"+side)
        for side in ("A","B"):start(side);until(lambda:relay_ready(side),"relay_ready_"+side)
        quiet();result["phase"]="parent"
        parent,parent_key,parent_blob=post("B","A","synthetic original")
        pa=until(lambda:row("A",parent),"parent_not_delivered")
        pb=row("B",parent)
        must(pa["author_fp"]==fp["B"] and db_rows("A",parent)==1 and pb and pa["seq"]!=pb["seq"],"parent_received_distinct_seq")
        until(lambda:outbox("B","A")[parent_key][1] is not None,"parent_ack")
        quiet();stop("B");result["phase"]="offline_custody"
        text="synthetic offline reply"
        mid,key,digest=post("A","B",text,pa)
        until(lambda:outbox("A","B")[key][1] is not None,"transport_ack_absent")
        must(outbox("A","B")[key][0]==digest,"acked_same_frame")
        must(db_rows("B",mid)==0,"receiver_stopped_no_row")
        seqs=disk_frames(digest,"B")
        must(len(seqs)==1,"exact_relay_disk_frame_before_restart")
        result["message_id_sha256"]=sha(mid.encode());result["parent_id_sha256"]=sha(parent.encode());result["frame_sha256"]=digest
        stop("A");stop("relay"); relay_start();result["phase"]="relay_reopen"
        must("A" not in active and "B" not in active and db_rows("B",mid)==0,"both_nodes_stopped_during_relay_restart")
        must(disk_frames(digest,"B")==seqs,"same_frame_and_delivery_seq_after_relay_restart")
        start("B");result["phase"]="receiver_reopen"
        until(lambda:row("B",mid),"mailbox_delivery_timeout")
        must("A" not in active and validate("B",mid,parent,"A",text),"receiver_exact_id_author_project_parent_sender_off")
        until(lambda:disk_frames(digest,"B")==[],"relay_queue_not_drained")
        must(db_rows("B",mid)==1,"one_after_relay_drain")
        stop("B");start("B");must("A" not in active and validate("B",mid,parent,"A",text),"receiver_reopen_while_sender_off")
        start("A");must(validate("A",mid,parent,"A",text) and pinned("A","B") and pinned("B","A"),"sender_reopen_identity_and_pin")
        must(outbox("A","B")[key]==(digest,outbox("A","B")[key][1]) and outbox("A","B")[key][1] is not None,"sender_ack_persisted")
        stop("A");stop("B");start("A");start("B")
        must(validate("A",mid,parent,"A",text) and validate("B",mid,parent,"A",text),"both_reopen_one_row")
        must(all(sql(side,"select (select count(*) from direct_wake_grants),(select count(*) from direct_wake_projections)")==[(0,0)] for side in ("A","B")),"no_direct_wake")
        result["phase"]="complete"
    except (RuntimeError,KeyError,ValueError,OSError,TypeError,sqlite3.Error,subprocess.TimeoutExpired) as e:
        result["failure"]=str(e) if isinstance(e,RuntimeError) else type(e).__name__
    finally:
        for child in reversed(children):
            if child.poll() is None:child.kill()
            child.wait(timeout=5)
        result["children_remaining"]=sum(child.poll() is None for child in children)
        result["ports_released"]=all(not tcp(p) for p in ports)
        shutil.rmtree(lab);result["lab_removed"]=not lab.exists()
    result["pass"]=result["phase"]=="complete" and result["failure"] is None and result["children_remaining"]==0 and result["ports_released"] and result["lab_removed"]
    return result

if __name__=="__main__":
    import sys
    n=int(sys.argv[1]) if len(sys.argv)>1 else 1
    results=[cycle(i+1) for i in range(n)]
    report={"scope":"G3 local release diagnostic; two nodes and relay on one Linux host, no QA05 acceptance, cross-host or signed recipient receipt","source_sha":"eeb99f21b6096bf98f00ba4cb87204c045728168","node_sha256":EXPECTED,"relay_sha256":RELAY_HASH,"cases":results,"artifact_integrity_after":sha(NODE.read_bytes())==EXPECTED and sha(RELAY.read_bytes())==RELAY_HASH}
    print(json.dumps(report,indent=2))
    raise SystemExit(0 if report["artifact_integrity_after"] and all(x["pass"] for x in results) else 1)
