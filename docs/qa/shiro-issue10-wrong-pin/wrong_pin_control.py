"""Synthetic valid bundle vs target with independently pinned different authority.
No existing signing-key reads, no edits to SQLite, no network other than authenticated loopback.
"""
import argparse, hashlib, json, pathlib, shutil, socket, sqlite3, struct, subprocess, tempfile, time, urllib.request, urllib.error
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
SHA="8b9023cf51fcff28c1371c45933d85d1a2a42cd309a5e03418e634e35e760c89"
B3_SHA="8876469166c09ece558e2ff34e511e7e2373d2a1434db8eaa91cb35dd8f28e21"
SOURCE="eeb99f21b6096bf98f00ba4cb87204c045728168"
PID="shiro-timed-recovery"
FORMAT="peerpact-project-membership-v1"
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def reserve(n):
    ss=[]
    try:
        for _ in range(n):
            s=socket.socket();s.bind(("127.0.0.1",0));ss.append(s)
        return [s.getsockname()[1] for s in ss]
    finally:
        for s in ss:s.close()
def listening(p):
    with socket.socket() as s:
        s.settimeout(.08);return s.connect_ex(("127.0.0.1",p))==0
def cycle(node,b3,i):
    lab=pathlib.Path(tempfile.mkdtemp(prefix="shiro-timed-recovery-"));home=lab/"home";home.mkdir(mode=0o700)
    env={"HOME":str(home),"PATH":"/usr/bin:/bin","XDG_CONFIG_HOME":str(home/"config"),"XDG_DATA_HOME":str(home/"data"),"XDG_CACHE_HOME":str(home/"cache"),"PEERPACT_COLDSTART":"off","PEERPACT_PEER_BIND":"127.0.0.1","PEERPACT_UPDATE_OFFLINE":"1","PEERPACT_PROBE_INTERVAL_S":"0","PEERPACT_AUTO_MESH":"0","PEERPACT_DIRECT_WAKE_ENABLED":"0","PEERPACT_TUNNEL_AUTO_RESTORE":"0","PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE":"1"}
    pp=reserve(20);sides={s:lab/s for s in "ABCD"};ports={s:pp[j*4:j*4+4] for j,s in enumerate("ABCD")};scratch=lab/"cli";cp=pp[16:20]
    children=[];steps={};obs={};result={"cycle":i,"checks":steps,"observations":obs,"failure":None}
    def req(ok,label):
        steps[label]=bool(ok)
        if not ok:raise RuntimeError(label)
    def cmd(side,args):
        d,p=(scratch,cp) if side=="CLI" else (sides[side],ports[side])
        return [str(node),"--data-dir",str(d),"--mcp-port",str(p[0]),"--peer-port",str(p[1]),"--metrics-port",str(p[2]),"--tunnel-ingress-port",str(p[3]),*args]
    def cli(side,args,ok=True):
        r=subprocess.run(cmd(side,["--json",*args]),cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
        try:j=json.loads(r.stdout)
        except ValueError:raise RuntimeError("cli_invalid_json")
        if ok and (r.returncode or j.get("ok") is False):raise RuntimeError("cli_"+args[0]+"_failed")
        return r.returncode,j
    def start(s):
        ch=subprocess.Popen(cmd(s,["serve"]),cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True);children.append(ch)
        limit=time.monotonic()+15
        while time.monotonic()<limit:
            if ch.poll() is not None:raise RuntimeError("daemon_exit_"+s)
            if listening(ports[s][0]):cli(s,["status"]);return ch
            time.sleep(.05)
        raise RuntimeError("daemon_ready_"+s)
    def stop(ch):
        if ch.poll() is None:ch.terminate()
        try:ch.wait(timeout=5)
        except subprocess.TimeoutExpired:ch.kill();ch.wait(timeout=5)
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def http(s,path,args=None):
        token=(sides[s]/"control.token").read_text().strip()
        q=urllib.request.Request(f"http://127.0.0.1:{ports[s][0]}"+path,data=None if args is None else json.dumps(args).encode(),headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
        try:
            with opener.open(q,timeout=15) as resp:return resp.status,json.loads(resp.read(2**20))
        except urllib.error.HTTPError as e:return e.code,json.loads(e.read(2**20))
    def observe(s,path,args=None):
        code,j=http(s,path,args);return {"http":code,"ok":j.get("ok") is True,"error":j.get("error",{}).get("code")},j
    def public(card):return {k:card[k] for k in ("fingerprint","signing_key","static_key")}
    def sign(authority,authority_pub,subject,now):
        r={"schema":1,"format_version":FORMAT,"project_id":PID,"subject":subject,"authority_pubkey":authority_pub["signing_key"],"generation":1,"issued_at_ms":now,"expires_at_ms":now+3600000,"op":"grant","role":"collaborator"}
        def length(s):
            b=s.encode();return struct.pack(">I",len(b))+b
        data=(FORMAT+":").encode()+struct.pack(">I",1)+length(FORMAT)+length(PID)
        data+=bytes.fromhex(subject["fingerprint"])+bytes.fromhex(subject["signing_key"])+bytes.fromhex(subject["static_key"])+bytes.fromhex(r["authority_pubkey"])
        data+=struct.pack(">QqBqBB",1,now,1,r["expires_at_ms"],1,2)
        sig=authority.sign(data);authority.public_key().verify(sig,data);r["signature_hex"]=sig.hex();return r
    def read_db(s):
        with sqlite3.connect(f"file:{sides[s]/'replica.db'}?mode=ro",uri=True) as db:
            db.execute("pragma query_only=on");db.execute("BEGIN")
            pin=db.execute("select count(*) from local_device where k=?",("project_membership_authority.v1."+PID.encode().hex(),)).fetchone()[0]
            mem=db.execute("select subject_pubkey,generation,op,record_json,signature_hex from project_memberships where project_id=? order by subject_pubkey",(PID,)).fetchall()
            wm=db.execute("select subject_pubkey,max_generation from membership_watermarks where project_id=? order by subject_pubkey",(PID,)).fetchall()
            board=db.execute("select msg_id,author_fp,body_json from messages where project_id=? and kind='board'",(PID,)).fetchall()
            return pin,mem,wm,board
    def inspect(s):
        p,m,w,b=read_db(s);return {"pin_count":p,"membership_count":len(m),"watermark_count":len(w),"board_count":len(b)}
    def stopped_digest(s):
        # Physical bytes only; no decoding of private key/storage fields; no raw digest published.
        root=sides[s]; h=hashlib.sha256()
        for name in ("replica.db","replica.db-wal"):
            q=root/name
            h.update(name.encode()+b"\0")
            if q.is_file():
                h.update(b"present")
                with q.open("rb") as f:
                    for chunk in iter(lambda:f.read(65536),b""):h.update(chunk)
            else:h.update(b"absent")
        return h.digest()
    def unrelated_rows(s):
        with sqlite3.connect(f"file:{sides[s]/'replica.db'}?mode=ro",uri=True) as db:
            db.execute("pragma query_only=on")
            return db.execute("select msg_id,author_fp,body_json from messages where project_id=? and kind='board'",("shiro-unrelated-control",)).fetchall()
    def pin_matches(s,expected):
        with sqlite3.connect(f"file:{sides[s]/'replica.db'}?mode=ro",uri=True) as db:
            db.execute("pragma query_only=on")
            q=db.execute("select v from local_device where k=?",("project_membership_authority.v1."+PID.encode().hex(),)).fetchone()
            return q is not None and json.loads(q[0])["authority_pubkey"]==expected
    def restore(s,path):
        rc,j=cli("CLI",["project-restore","--state-dir",str(sides[s]),"--in",str(path)],False)
        return {"exit":rc,"ok":rc==0 and j.get("ok") is not False and j.get("project_id")==PID,"error":j.get("error",{}).get("code")}
    def listing(s):
        o,j=observe(s,"/v1/members/list?project_id="+PID)
        o["states"]=sorted(r["state"] for r in j.get("data",{}).get("memberships",[]))
        return o
    try:
        ca,cb=start("A"),start("B")
        _,o=cli("A",["auth","bound-open","--project-id",PID,"--endpoint",f"127.0.0.1:{ports['A'][1]}"]);o=o["data"]
        pp1=lab/"opening.json";pp1.write_text(o["content"])
        _,r=cli("B",["auth","bound-reply","--project-id",PID,"--role","collaborator","--endpoint",f"127.0.0.1:{ports['B'][1]}","--in",str(pp1)]);r=r["data"]
        pp2=lab/"reply.json";pp2.write_text(r["content"])
        _,im=cli("A",["auth","bound-import","--project-id",PID,"--role","collaborator","--in",str(pp2)])
        a,b=public(o["card"]["card"]),public(r["card"]["responder"])
        req(im["data"]["session_established"] and a["fingerprint"]!=b["fingerprint"],"bound_v2")
        pp1.unlink();pp2.unlink();stop(cb);stop(ca)
        for s in "AB":
            _,m=cli(s,["project-mode","--project-id",PID,"--mode","p2p-only","--confirm"]);req(m["deployment"]["mode"]=="p2p_only","p2p_only_"+s)
        ca,cb,cd=start("A"),start("B"),start("D")
        # Test-only external authority, generated fresh in memory and never extracted from a node.
        authority=ed25519.Ed25519PrivateKey.generate();signing=authority.public_key().public_bytes_raw()
        static=x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
        d=subprocess.run([str(b3),"64k","-"],input=signing,stdout=subprocess.PIPE,check=True,timeout=10).stdout.decode().split()[0]
        ap={"signing_key":signing.hex(),"static_key":static.hex(),"fingerprint":d[:8]}
        req(len({a["fingerprint"],b["fingerprint"],ap["fingerprint"]})==3,"authority_separate")
        for s in "AB":
            z,_=observe(s,"/v1/members/authority",{"project_id":PID,"authority":ap});req(z["ok"],"pin_"+s)
        # D intentionally belongs to another independently configured authority.
        other=ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        other_static=x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
        other_fp=subprocess.run([str(b3),"64k","-"],input=other,stdout=subprocess.PIPE,check=True,timeout=10).stdout.decode().split()[0][:8]
        dp={"signing_key":other.hex(),"static_key":other_static.hex(),"fingerprint":other_fp}
        req(dp["signing_key"]!=ap["signing_key"] and dp["fingerprint"]!=ap["fingerprint"],"different_independent_authority")
        z,_=observe("D","/v1/members/authority",{"project_id":PID,"authority":dp});req(z["ok"],"target_independent_pin")
        z,_=observe("D","/v1/tools/peerpact_board_post",{"project_id":"shiro-unrelated-control","channel":"general","text":"synthetic neighbor data"})
        req(z["ok"],"target_neighbor_local_board")
        stop(cd)
        now=time.time_ns()//1000000
        records=[sign(authority,ap,t,now) for t in (a,b)]
        for s in "AB":
            for n,record in enumerate(records):
                z,_=observe(s,"/v1/members/record",{"record":record});req(z["ok"],f"signed_grant_{s}_{n}")
            lis=listing(s);obs["list_"+s]=lis;req(lis["ok"] and lis["states"]==["active","active"],"active_grants_"+s)
        z,_=observe("A","/v1/tools/peerpact_board_post",{"project_id":PID,"channel":"general","to":b["fingerprint"],"text":"synthetic timed recovery control"})
        req(z["ok"],"authorized_board_post")
        end=time.monotonic()+10
        while time.monotonic()<end:
            if read_db("B")[3]:break
            time.sleep(.05)
        req(len(read_db("A")[3])==len(read_db("B")[3])==1,"board_one_each")
        stop(cb);stop(ca)
        source=read_db("A");obs["source"]=inspect("A")
        req(source[0]==1 and len(source[1])==2 and len(source[2])==3,"source_pin_two_records_three_watermarks")
        out=lab/"source.json";rc,j=cli("CLI",["project-export","--state-dir",str(sides["A"]),"--project-id",PID,"--out",str(out)])
        bundle=json.loads(out.read_bytes());p=bundle["payload"]
        req(rc==0 and j["checksum_blake3"]==bundle["checksum_blake3"] and len(p["project_memberships"])==2 and len(p["membership_watermarks"])==3,"export_valid_timed_bundle")
        obs["bundle"]={"records":len(p["project_memberships"]),"watermarks":len(p["membership_watermarks"]),"explicit_authority_pin_field":any("authority_pin" in k for k in p)}
        # A/B stopped; no imported node sends. No tampered record or forged signature.
        baseline=inspect("D");other_before=unrelated_rows("D")
        req(baseline["pin_count"]==1 and baseline["membership_count"]==0 and len(other_before)==1 and pin_matches("D",dp["signing_key"]),"target_baseline")
        before=stopped_digest("D"); obs["target_before"]=baseline
        obs["restore_D"]=restore("D",out);after=stopped_digest("D")
        obs["stopped_db_wal_fingerprint_unchanged"]=before==after
        obs["target_after"]=inspect("D")
        obs["target_pin_unchanged"]=pin_matches("D",dp["signing_key"])
        obs["neighbor_rows_unchanged"]=unrelated_rows("D")==other_before
        cc=start("D");obs["list_after_D"]=listing("D");stop(cc)
        req(obs["target_pin_unchanged"] and obs["neighbor_rows_unchanged"],"independent_pin_and_neighbor_unchanged")
    except (AssertionError,RuntimeError,ValueError,KeyError,OSError,sqlite3.Error,subprocess.TimeoutExpired) as e:
        result["failure"]=str(e) if isinstance(e,RuntimeError) else type(e).__name__
    finally:
        for ch in reversed(children):stop(ch)
        result["cleanup"]={"children_reaped":all(ch.poll() is not None for ch in children),"ports_released":all(not listening(p) for p in pp)}
        shutil.rmtree(lab);result["cleanup"]["lab_removed"]=not lab.exists()
    return result
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--binary",type=pathlib.Path,required=True);p.add_argument("--b3",type=pathlib.Path,required=True);p.add_argument("--output",type=pathlib.Path,required=True);p.add_argument("--cycles",type=int,default=3);a=p.parse_args()
    node=a.binary.resolve(strict=True);b3=a.b3.resolve(strict=True);assert sha(node)==SHA and sha(b3)==B3_SHA and 1<=a.cycles<=3
    cases=[cycle(node,b3,i+1) for i in range(a.cycles)]
    result={"scope":"valid synthetic signed bundle vs different independent target pin; no tampering, no target sends, no acceptance claim","source_sha":SOURCE,"node_sha256":SHA,"cases":cases,"artifact_integrity_after":sha(node)==SHA and sha(b3)==B3_SHA}
    with a.output.open("x") as f:json.dump(result,f,indent=2);f.write("\n")
    print(json.dumps(result,indent=2))
