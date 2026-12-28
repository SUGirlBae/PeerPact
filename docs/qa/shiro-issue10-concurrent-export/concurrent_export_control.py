"""Bounded same-host #10 characterization: normal authenticated Board writes vs project-export.
No DB writes except product CLI/HTTP; no production identity or credentials.
"""
import argparse, hashlib, json, pathlib, shutil, socket, sqlite3, subprocess, tempfile, time, threading, urllib.request
from concurrent.futures import ThreadPoolExecutor
SHA="8b9023cf51fcff28c1371c45933d85d1a2a42cd309a5e03418e634e35e760c89"
SOURCE="eeb99f21b6096bf98f00ba4cb87204c045728168"
PID="shiro-snapshot-control"
NPOSTS=25
NEXPORT=30
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def ports(n):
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
def cycle(node, index):
    lab=pathlib.Path(tempfile.mkdtemp(prefix="shiro-snapshot-")); home=lab/"home";home.mkdir(mode=0o700)
    env={"HOME":str(home),"PATH":"/usr/bin:/bin","XDG_CONFIG_HOME":str(home/"config"),"XDG_DATA_HOME":str(home/"data"),"XDG_CACHE_HOME":str(home/"cache"),"PEERPACT_COLDSTART":"off","PEERPACT_PEER_BIND":"127.0.0.1","PEERPACT_UPDATE_OFFLINE":"1","PEERPACT_PROBE_INTERVAL_S":"0","PEERPACT_AUTO_MESH":"0","PEERPACT_DIRECT_WAKE_ENABLED":"0","PEERPACT_TUNNEL_AUTO_RESTORE":"0","PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE":"1"}
    pp=ports(12);a,b,c=[lab/k for k in ("a","b","c")];pa,pb,pc=[pp[i:i+4] for i in (0,4,8)]
    scratch=lab/"cli";children=[]; writes=[]; exports=[]; failures=[]
    result={"cycle":index,"setup":False,"writes":writes,"exports":exports,"failures":failures,"restore_anomaly":None}
    origin=time.monotonic_ns()
    def tick():return (time.monotonic_ns()-origin)//1000
    def cmd(d,p,args):return [str(node),"--data-dir",str(d),"--mcp-port",str(p[0]),"--peer-port",str(p[1]),"--metrics-port",str(p[2]),"--tunnel-ingress-port",str(p[3]),*args]
    def cli(d,p,args,ok=True):
        r=subprocess.run(cmd(d,p,["--json",*args]),cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
        try:j=json.loads(r.stdout)
        except ValueError:raise RuntimeError("cli_json_invalid")
        if ok and (r.returncode or j.get("ok") is False):raise RuntimeError("cli_"+args[0]+"_failed")
        return r.returncode,j
    def start(d,p):
        ch=subprocess.Popen(cmd(d,p,["serve"]),cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        children.append(ch);limit=time.monotonic()+15
        while time.monotonic()<limit:
            if ch.poll() is not None:raise RuntimeError("daemon_exit")
            if listening(p[0]):cli(d,p,["status"]);return ch
            time.sleep(.05)
        raise RuntimeError("daemon_ready_timeout")
    def stop(ch):
        if ch.poll() is None:ch.terminate()
        try:ch.wait(timeout=5)
        except subprocess.TimeoutExpired:ch.kill();ch.wait(timeout=5)
    def read_db(d):
        with sqlite3.connect(f"file:{d/'replica.db'}?mode=ro",uri=True) as db:
            db.execute("PRAGMA query_only=ON");db.execute("BEGIN")
            chans={r[0] for r in db.execute("select channel_id from channels where project_id=?",(PID,))}
            msgs=db.execute("select msg_id,channel_id,author_fp,body_json from messages where project_id=? and kind='board'",(PID,)).fetchall()
            return chans,msgs
    def export(label):
        out=lab/(label+".json");st=tick();rc,j=cli(scratch,pc,["project-export","--project-id",PID,"--state-dir",str(a),"--out",str(out)],False);end=tick()
        row={"label":label,"start_us":st,"end_us":end,"exit":rc,"message_count":None,"channel_count":None,"missing_message_channels":None,"checksum_matches_cli":False}
        exports.append(row)
        if rc or j.get("ok") is not True:
            row["error_class"]=j.get("error",{}).get("code","unknown");return None, None
        x=json.loads(out.read_bytes());p=x["payload"];assert p["project_id"]==PID
        row["checksum_matches_cli"]=len(x["checksum_blake3"])==64 and x["checksum_blake3"]==j["checksum_blake3"]
        chan={m["channel_id"] for m in p["channels"]}; messages=[m for m in p["messages"] if m["kind"]=="board"]
        missing=[m for m in messages if m["channel_id"] not in chan]
        row.update(message_count=len(messages),channel_count=len(chan),missing_message_channels=len(missing),bundle_sha256=digest(out))
        return out,missing
    def post_all(af,bf):
        token=(a/"control.token").read_text().strip()
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for n in range(NPOSTS):
            st=tick();label=f"channel-{n:02d}"
            req=urllib.request.Request(f"http://127.0.0.1:{pa[0]}/v1/tools/peerpact_board_post",
              data=json.dumps({"project_id":PID,"channel":label,"text":f"synthetic snapshot control {n:02d}","to":bf}).encode(),
              headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
            try:
                with opener.open(req,timeout=10) as resp:j=json.loads(resp.read(2**20))
                ok=j.get("ok") is True
            except (OSError,ValueError) as e:
                writes.append({"ordinal":n,"start_us":st,"end_us":tick(),"ok":False,"error_class":type(e).__name__});break
            writes.append({"ordinal":n,"start_us":st,"end_us":tick(),"ok":ok})
            if not ok:break
            time.sleep(.012)
    try:
        ca=start(a,pa); cb=start(b,pb)
        _,o=cli(a,pa,["auth","bound-open","--project-id",PID,"--endpoint",f"127.0.0.1:{pa[1]}"]);o=o["data"]
        op=lab/"opening.json";op.write_text(o["content"])
        _,r=cli(b,pb,["auth","bound-reply","--project-id",PID,"--role","collaborator","--endpoint",f"127.0.0.1:{pb[1]}","--in",str(op)]);r=r["data"]
        rp=lab/"reply.json";rp.write_text(r["content"])
        _,im=cli(a,pa,["auth","bound-import","--project-id",PID,"--role","collaborator","--in",str(rp)])
        af=o["card"]["card"]["fingerprint"];bf=r["card"]["responder"]["fingerprint"]
        if not im["data"]["session_established"] or af==bf:raise RuntimeError("bound_v2_failed")
        op.unlink();rp.unlink();stop(cb);stop(ca)
        for d,p in ((a,pa),(b,pb)):
            _,m=cli(d,p,["project-mode","--project-id",PID,"--mode","p2p-only","--confirm"])
            if m.get("deployment",{}).get("mode")!="p2p_only":raise RuntimeError("mode_failed")
        ca=start(a,pa);cb=start(b,pb)
        result["setup"]=True
        export("baseline")
        anomalies=[]
        with ThreadPoolExecutor(max_workers=1) as pool:
            w=pool.submit(post_all,af,bf)
            for n in range(NEXPORT):
                path,missing=export(f"live-{n:02d}")
                if missing:anomalies.append((path,missing))
            w.result(timeout=30)
        result["overlapping_exports"]=sum(any(z["start_us"]<v["end_us"] and z["end_us"]>v["start_us"] for z in writes) for v in exports if v["label"].startswith("live-"))
        channels,messages=read_db(a)
        result["final_source"]={"channels":len(channels),"board_rows":len(messages),"all_channels_present":all(m[1] in channels for m in messages),"all_authors_match":all(m[2]==af for m in messages),"one_each":len({m[1] for m in messages})==len(messages)}
        result["anomaly_source_rows_confirmed"]=all((m["msg_id"],m["channel_id"],m["author_fp"],m["body_json"]) in messages and m["channel_id"] in channels for _,ms in anomalies for m in ms)
        stop(cb);stop(ca)
        export("offline")
        if anomalies:
            path,missing=anomalies[0];rc,j=cli(scratch,pc,["project-restore","--state-dir",str(c),"--in",str(path)],False)
            check={"exit":rc,"accepted":rc==0 and j.get("ok") is True,"missing_in_bundle":len(missing),"restored_missing_channel_rows":None}
            if rc==0:
                cch,cm=read_db(c)
                check["restored_missing_channel_rows"]=sum(m[1] not in cch for m in cm)
            result["restore_anomaly"]=check
    except (AssertionError,RuntimeError,ValueError,KeyError,OSError,sqlite3.Error,subprocess.TimeoutExpired) as e:
        failures.append(str(e) if isinstance(e,RuntimeError) else type(e).__name__)
    finally:
        for ch in reversed(children):stop(ch)
        result["cleanup"]={"children_reaped":all(ch.poll() is not None for ch in children),"ports_released":all(not listening(p) for p in pp)}
        shutil.rmtree(lab);result["cleanup"]["lab_removed"]=not lab.exists()
    return result
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--binary",type=pathlib.Path,required=True);p.add_argument("--output",type=pathlib.Path,required=True);p.add_argument("--cycles",type=int,default=4);a=p.parse_args();node=a.binary.resolve(strict=True)
    assert digest(node)==SHA and 1<=a.cycles<=4
    cases=[cycle(node,i+1) for i in range(a.cycles)]
    report={"scope":"same-host legitimate untimed local export under authenticated Board writes; characterization, not official QA or proof of atomicity", "source_sha":SOURCE,"node_sha256":SHA,"post_limit_per_cycle":NPOSTS,"live_export_limit_per_cycle":NEXPORT,"cases":cases,"artifact_integrity_after":digest(node)==SHA}
    with a.output.open("x") as f:json.dump(report,f,indent=2);f.write("\n")
    print(json.dumps([{"cycle":c["cycle"],"setup":c["setup"],"writes":len(c["writes"]),"exports":len(c["exports"]),"overlap":c.get("overlapping_exports"),"missing":sum(x["missing_message_channels"] or 0 for x in c["exports"]),"restore":c["restore_anomaly"],"failure":c["failures"],"cleanup":c["cleanup"]} for c in cases],indent=2))
