"""Bounded 16/64 MiB real process direct-loopback G8 rehearsal; never full 2 GiB acceptance."""
import argparse,hashlib,json,os,pathlib,shutil,socket,subprocess,tempfile,time,urllib.request
from contextlib import closing
P="shiro-artifact-preflight"
HASH="8b9023cf51fcff28c1371c45933d85d1a2a42cd309a5e03418e634e35e760c89"
CAP=210
def sha(p):
    h=hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):h.update(chunk)
    return h.hexdigest()
def reserve(n):
    ss=[]
    try:
        for _ in range(n):
            s=socket.socket();s.bind(("127.0.0.1",0));ss.append(s)
        return [s.getsockname()[1] for s in ss]
    finally:
        for s in ss:s.close()
def listening(p):
    with closing(socket.socket()) as s:
        s.settimeout(.1);return s.connect_ex(("127.0.0.1",p))==0
def main(binary,root,out,mib):
    size=mib*1024*1024;total=size//65536;cutoff=total*60//100
    assert sha(binary)==HASH and shutil.disk_usage(root).free>=10*1024**3
    lab=pathlib.Path(tempfile.mkdtemp(prefix="g8-rehearsal-",dir=root));home=lab/"home";home.mkdir(mode=0o700)
    env={"HOME":str(home),"PATH":"/usr/bin:/bin","XDG_CONFIG_HOME":str(home/"config"),"XDG_DATA_HOME":str(home/"data"),"XDG_CACHE_HOME":str(home/"cache"),"PEERPACT_COLDSTART":"off","PEERPACT_PEER_BIND":"127.0.0.1","PEERPACT_UPDATE_OFFLINE":"1","PEERPACT_PROBE_INTERVAL_S":"0","NO_COLOR":"1"}
    a,b=lab/"a",lab/"b";wa,wb=lab/"work-a",lab/"work-b";wa.mkdir();wb.mkdir()
    ports=reserve(8);pa,pb=ports[:4],ports[4:];children=[]
    result={"scope":f"{mib} MiB same-host real binaries direct-only rehearsal; G8 full 2 GiB NOT_RUN","source_sha":"eeb99f21b6096bf98f00ba4cb87204c045728168","node_sha256":HASH,"byte_size":size,"cut_target_chunks":cutoff,"wall_budget_s":CAP,"steps":{},"failure":None,"samples":[],"peak_rss_kib":0,"min_disk_free_bytes":shutil.disk_usage(root).free}
    steps=result["steps"]
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def req(cond,label):
        if not cond:raise RuntimeError(label)
        steps[label]=True
    def cmd(d,p,args):
        return [str(binary),"--data-dir",str(d),"--mcp-port",str(p[0]),"--peer-port",str(p[1]),"--metrics-port",str(p[2]),"--tunnel-ingress-port",str(p[3]),*args]
    def cli(d,p,args):
        q=subprocess.run(cmd(d,p,["--json",*args]),cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
        try:j=json.loads(q.stdout)
        except ValueError:raise RuntimeError("invalid_cli_json_"+args[0])
        if q.returncode or j.get("ok") is False:raise RuntimeError("cli_fail_"+args[0])
        return j
    def start(d,p):
        child=subprocess.Popen(cmd(d,p,["serve"]),cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True);children.append(child)
        until=time.monotonic()+15
        while time.monotonic()<until:
            if child.poll() is not None:raise RuntimeError("daemon_early_exit")
            if listening(p[0]):
                cli(d,p,["status"]);return child
            time.sleep(.05)
        raise RuntimeError("daemon_timeout")
    def monitor():
        hwm=0
        for ch in children:
            if ch.poll() is None:
                try:
                    lines=pathlib.Path(f"/proc/{ch.pid}/status").read_text().splitlines()
                    hwm=max(hwm,int(next(x.split()[1] for x in lines if x.startswith("VmHWM:"))))
                except (FileNotFoundError,StopIteration):pass
        result["peak_rss_kib"]=max(hwm,result["peak_rss_kib"])
        result["min_disk_free_bytes"]=min(result["min_disk_free_bytes"],shutil.disk_usage(root).free)
        if result["peak_rss_kib"]>=1024*1024 or result["min_disk_free_bytes"]<10*1024**3:raise RuntimeError("resource_guard")
    def stop(ch,hard=False):
        if ch.poll() is None:
            if hard:ch.kill()
            else:ch.terminate()
        try:ch.wait(timeout=5)
        except subprocess.TimeoutExpired:ch.kill();ch.wait(timeout=5)
    def tool(d,p,name,args):
        token=(d/"control.token").read_text().strip()
        request=urllib.request.Request(f"http://127.0.0.1:{p[0]}/v1/tools/{name}",data=json.dumps(dict(args,project_id=P)).encode(),headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"},method="POST")
        try:
            with opener.open(request,timeout=8) as resp:j=json.loads(resp.read(1_048_576))
        except OSError as e:raise RuntimeError("local_api_transport_"+name)
        if j.get("ok") is not True:raise RuntimeError("local_api_refused_"+name)
        return j["data"]
    def artifact(d,p,**kw):return tool(d,p,"peerpact_artifact_transfer",kw)
    t=time.monotonic()
    def deadline():
        monitor()
        if time.monotonic()-t>CAP:raise RuntimeError("bounded_time_cap")
    try:
        ca=start(a,pa);cb=start(b,pb)
        o=cli(a,pa,["auth","bound-open","--project-id",P,"--endpoint",f"127.0.0.1:{pa[1]}"])["data"];op=lab/"opening.json";op.write_text(o["content"])
        r=cli(b,pb,["auth","bound-reply","--project-id",P,"--role","collaborator","--endpoint",f"127.0.0.1:{pb[1]}","--in",str(op)])["data"];rp=lab/"reply.json";rp.write_text(r["content"])
        im=cli(a,pa,["auth","bound-import","--project-id",P,"--role","collaborator","--in",str(rp)])["data"]
        af=o["card"]["card"]["fingerprint"];bf=r["card"]["responder"]["fingerprint"]
        req(im["session_established"] is True and af!=bf,"bound_v2")
        stop(cb);stop(ca)
        for d,p in ((a,pa),(b,pb)):
            cli(d,p,["project-mode","--project-id",P,"--mode","p2p-only","--confirm"])
            mode=cli(d,p,["project-mode","--project-id",P])
            req(mode["deployment"]["mode"]=="p2p_only","p2p_policy_"+d.name)
        ca=start(a,pa);cb=start(b,pb)
        tool(a,pa,"peerpact_workspace_bind",{"abs_root":str(wa)})
        tool(b,pb,"peerpact_workspace_bind",{"abs_root":str(wb)})
        source=wa/"synthetic.bin";pattern=bytes(range(251))*4096
        with source.open("wb") as f:
            remain=size
            while remain:
                part=pattern[:min(remain,len(pattern))];f.write(part);remain-=len(part)
        expected=sha(source)
        offer=artifact(a,pa,action="offer",peer_fp=bf,rel_path="synthetic.bin")
        tid=offer["id"];req(offer["size_bytes"]==size and len(offer["hash"])==64,"offer_exact_size")
        while True:
            deadline()
            try:status=artifact(b,pb,action="status",id=tid)
            except RuntimeError as e:
                if str(e)!="local_api_refused_peerpact_artifact_transfer":raise
                time.sleep(.15);continue
            if status["state"]=="offered":break
            time.sleep(.15)
        req(not (wb/"synthetic.bin").exists(),"offer_before_accept")
        t0=time.monotonic();artifact(b,pb,action="accept",id=tid,auto=True);last=-1
        cut=False;stride=total//8;next_sample=stride
        while True:
            deadline()
            s=artifact(b,pb,action="status",id=tid);n=s["received_chunks"]
            if n>=next_sample:
                result["samples"].append({"chunks":n,"elapsed_s":round(time.monotonic()-t0,3)});next_sample=(n//stride+1)*stride
            if n<last:raise RuntimeError("non_monotonic_progress")
            last=n
            if not cut and n>=cutoff:
                if n>=total:raise RuntimeError("missed_cut")
                result["cut_observed_chunks"]=n;result["cut_elapsed_s"]=round(time.monotonic()-t0,3)
                monitor();stop(cb,hard=True);cb=start(b,pb)
                recovered=artifact(b,pb,action="status",id=tid)
                result["restart_chunks"]=recovered["received_chunks"]
                req(n<=recovered["received_chunks"]<total,"durable_cursor_restart")
                last=recovered["received_chunks"];cut=True
            if s["state"]=="complete":
                sent=artifact(a,pa,action="status",id=tid)
                if sent["state"]=="complete":break
            time.sleep(.1)
        req(cut and s["received_chunks"]==s["total_chunks"]==total,"completed_both_sides")
        result["transfer_elapsed_s"]=round(time.monotonic()-t0,3)
        artifact(b,pb,action="materialize",id=tid,rel_path="synthetic.bin")
        dest=wb/"synthetic.bin"
        req(dest.stat().st_size==size and sha(dest)==expected and sha(source)==expected,"materialized_independent_sha256")
        req(s["hash"]==offer["hash"]==sent["hash"],"product_blake3_agreement")
        result["materialized_sha256"]=expected
        result["product_blake3"]=s["hash"]
        result["mib_per_s"]=round(mib/result["transfer_elapsed_s"],6)
        result["linear_2g_minutes_not_prediction"]=round(result["transfer_elapsed_s"]*2048/mib/60,2)
    except (RuntimeError,KeyError,TypeError,OSError,ValueError,subprocess.TimeoutExpired) as e:
        result["failure"]=str(e) if isinstance(e,RuntimeError) else type(e).__name__
    finally:
        for ch in reversed(children):stop(ch)
        result["children_reaped"]=all(ch.poll() is not None for ch in children)
        result["ports_released"]=all(not listening(p) for p in ports)
        shutil.rmtree(lab);result["cleanup"]=not lab.exists()
    result["wall_elapsed_s"]=round(time.monotonic()-t,3)
    result["binary_hash_unchanged"]=sha(binary)==HASH
    result["pass"]=result["failure"] is None and all(result[k] for k in ("children_reaped","ports_released","cleanup","binary_hash_unchanged"))
    with out.open("x",encoding="utf-8") as f:json.dump(result,f,indent=2);f.write("\n")
    print(json.dumps(result,indent=2));return 0 if result["pass"] else 1
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--mib",required=True,type=int,choices=(16,64));p.add_argument("--binary",required=True,type=pathlib.Path);p.add_argument("--root",required=True,type=pathlib.Path);p.add_argument("--output",required=True,type=pathlib.Path);o=p.parse_args();raise SystemExit(main(o.binary.resolve(strict=True),o.root.resolve(strict=True),o.output.resolve(),o.mib))
