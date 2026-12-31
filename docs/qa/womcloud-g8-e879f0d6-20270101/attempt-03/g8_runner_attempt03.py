"""W6 G8 attempt-03 authorized candidate-local synthetic 2 GiB loopback transfer.
Adapted from Shiro's bounded G8 rehearsal; no external relays, real projects,
models, private endpoints or production data. Committed plan is mandatory.
"""
import argparse, hashlib, json, os, pathlib, random, re, shutil, signal, socket
import subprocess, tempfile, threading, time, urllib.request, urllib.error
from contextlib import closing

PROJECT = "womcloud-g8-synthetic"
EXPECTED = {
    "source_sha": "e879f0d67eaea43b6a7805cf29d82aac6fabd1fa",
    "tree_sha": "b4ecb5f581069cd296425c9ef6d7812ac61ca50c",
    "node_sha256": "ecf76a66404ea039a54e3f855400387226cf25ecbc562625861be72e7b7f3b01",
    "hasher_sha256": "f6da158fd50de1b3e1b4bb047b670b45f8cb78269b00985ae7228820ce60de79",
    "size_bytes": 2147483648, "total_chunks": 32768,
    "wall_cap_s": 5400, "cleanup_reserve_s": 180,
    "cut_chunks_min": 19660, "cut_chunks_max": 19988,
    "min_free_disk_bytes": 10737418240, "rss_cap_kib": 2097152,
    "max_sample_gap_s": 60,
}
def sha(path):
    with path.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()
def check(ok,label):
    if not ok: raise RuntimeError(label)
def reserve(n):
    ss=[]
    try:
        for _ in range(n):
            s=socket.socket();s.bind(("127.0.0.1",0));ss.append(s)
        return [s.getsockname()[1] for s in ss]
    finally:
        for s in ss:s.close()
def listening(port):
    with closing(socket.socket()) as s:
        s.settimeout(.08);return s.connect_ex(("127.0.0.1",port))==0

def main(binary,hasher,root,plan_file,expected_digest,out,progress):
    raw=plan_file.read_bytes(); plan=json.loads(raw)
    check(sha(plan_file)==expected_digest and plan==EXPECTED,"precommitted_plan_mismatch")
    check(not out.exists() and not progress.exists(),"unused_output_required")
    check(sha(binary)==plan["node_sha256"] and sha(hasher)==plan["hasher_sha256"],"artifact_integrity_before")
    check(root.is_dir() and shutil.disk_usage(root).free>=20*1024**3,"initial_overlay_disk_free")
    # Validate actual filesystem (avoid default tmpfs).
    fs=subprocess.run(["stat","-f","-c","%T",str(root)],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5,check=True).stdout.decode().strip()
    check(fs=="overlayfs","scratch_not_workspace_overlay")
    origin=time.monotonic_ns()
    def ms():return (time.monotonic_ns()-origin)//1_000_000
    work_cap_ms=(plan["wall_cap_s"]-plan["cleanup_reserve_s"])*1000
    report={
      "scope":"W6-G8 full 2GiB candidate-local same-host p2p-only, no cross-host or release claim",
      "plan_sha256":expected_digest,"source_sha":plan["source_sha"],"tree_sha":plan["tree_sha"],
      "size_bytes":plan["size_bytes"],"total_chunks":plan["total_chunks"],
      "node_sha256_before":sha(binary),"hasher_sha256_before":sha(hasher),"failure":None,
      "timing":{},"interruption":{"initial_accept_count":0},"completion":{},
      "source_file":{},"destination_file":{},"disk_samples":[],"processes":[],
      "steps":{}, "transfer_checkpoints":[],
      "initial_free_disk_bytes":shutil.disk_usage(root).free
    }
    steps=report["steps"]; timing=report["timing"]; cut=report["interruption"]; comp=report["completion"]
    state={"phase":"setup","last_observed_chunks":0,"abort":None}
    records=[]; lock=threading.RLock(); monitor_stop=threading.Event()
    disk=report["disk_samples"]
    def durable_json(path,data):
        # Atomic local publication; external QA-only checkpoint copies are independent.
        tmp=path.with_suffix(".tmp")
        with tmp.open("w",encoding="utf-8") as f:
            json.dump(data,f,indent=2);f.write("\n");f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        fd=os.open(path.parent,os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)
    def progress_write():
        # Aggregate only: no paths, ports, PID, peer keys, or raw logs.
        data={"status":"RUNNING","phase":state["phase"],"elapsed_s":ms()/1000,
              "last_observed_chunks":state["last_observed_chunks"],
              "total_chunks":plan["total_chunks"],"abort":state["abort"],
              "min_free_disk_bytes":min(x["free_bytes"] for x in disk) if disk else None,
              "processes_started":len(records),"processes_reaped":sum(r["p"].poll() is not None for r in records),
              "peak_sampled_rss_kib":max((r["peak"] for r in records),default=0),
              "initial_accept_count":cut["initial_accept_count"],
              "cut_observed_chunks":cut.get("observed_chunks"),"restart_chunks":cut.get("restart_chunks"),
              "receiver_killed":cut.get("receiver_killed",False)}
        durable_json(progress,data)
    def disk_sample():
        t=ms(); free=shutil.disk_usage(root).free
        if disk and t<=disk[-1]["time_ms"]:
            # Preserve lower measured free bytes at a coincident timestamp.
            disk[-1]["free_bytes"]=min(disk[-1]["free_bytes"],free)
        else:disk.append({"time_ms":t,"free_bytes":free})
        if free<plan["min_free_disk_bytes"] and state["abort"] is None:state["abort"]="disk_guard"
    def proc_sample(r):
        if r["p"].poll() is not None:return
        try:
            lines=pathlib.Path(f'/proc/{r["p"].pid}/status').read_text().splitlines()
            n=int(next(x.split()[1] for x in lines if x.startswith("VmHWM:")))
            t=ms()-r["start_ms"]
            if n>0:
                if not r["offset_ms"] or t>r["offset_ms"][-1]:r["offset_ms"].append(t)
                r["peak"]=max(r["peak"],n)
                if n>=plan["rss_cap_kib"] and state["abort"] is None:state["abort"]="rss_guard"
        except (FileNotFoundError,StopIteration,ProcessLookupError):pass
    def sample_all():
        with lock:
            disk_sample()
            for r in records:proc_sample(r)
            if ms()>=work_cap_ms and state["phase"]!="cleanup" and state["abort"] is None:state["abort"]="work_cap_reserve"
            progress_write()
            if state["abort"] and state["phase"]!="cleanup":
                for r in records:
                    if r["p"].poll() is None:
                        try:r["p"].kill()
                        except ProcessLookupError:pass
    def monitor():
        while not monitor_stop.wait(5):
            try:sample_all()
            except Exception:
                with lock:
                    if state["abort"] is None:state["abort"]="resource_monitor_failed"
    def deadline():
        if state["abort"]:raise RuntimeError(state["abort"])
        if ms()>=work_cap_ms:raise RuntimeError("work_cap_reserve")
    def timeout_limit(max_s):
        deadline()
        return max(.05,min(max_s,(work_cap_ms-ms())/1000))
    def phase(p):
        with lock:state["phase"]=p;progress_write()
    def req(ok,label):
        steps[label]=bool(ok)
        if not ok:raise RuntimeError(label)
    def on_signal(signum,frame):
        # All owned processes are cleaned in finally; no graceful extension
        # beyond the precommitted wall cap.
        with lock:state["abort"]=state["abort"] or "interrupted"
        raise RuntimeError("interrupted")
    signal.signal(signal.SIGTERM,on_signal)
    signal.signal(signal.SIGINT,on_signal)
    lab=None;ports=[];th=None
    try:
        with lock:disk_sample();progress_write()
        th=threading.Thread(target=monitor,daemon=True);th.start()
        lab=pathlib.Path(tempfile.mkdtemp(prefix="g8-w6-",dir=root))
        home=lab/"home";home.mkdir(mode=0o700)
        env={"HOME":str(home),"PATH":"/usr/bin:/bin","XDG_CONFIG_HOME":str(home/"config"),
             "XDG_DATA_HOME":str(home/"data"),"XDG_CACHE_HOME":str(home/"cache"),
             "PEERPACT_COLDSTART":"off","PEERPACT_PEER_BIND":"127.0.0.1","PEERPACT_UPDATE_OFFLINE":"1",
             "PEERPACT_PROBE_INTERVAL_S":"0","PEERPACT_AUTO_MESH":"0","PEERPACT_DIRECT_WAKE_ENABLED":"0",
             "PEERPACT_TUNNEL_AUTO_RESTORE":"0","PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE":"1","NO_COLOR":"1"}
        a,b=lab/"a",lab/"b";wa,wb=lab/"work-a",lab/"work-b";wa.mkdir();wb.mkdir()
        ports=reserve(8);pa,pb=ports[:4],ports[4:]
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        def cmd(d,p,args):
            return [str(binary),"--data-dir",str(d),"--mcp-port",str(p[0]),"--peer-port",str(p[1]),"--metrics-port",str(p[2]),"--tunnel-ingress-port",str(p[3]),*args]
        def cli(d,p,args):
            q=subprocess.run(cmd(d,p,["--json",*args]),cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout_limit(30))
            try:j=json.loads(q.stdout)
            except ValueError:raise RuntimeError("invalid_cli_json_"+args[0])
            if q.returncode or j.get("ok") is False:raise RuntimeError("cli_fail_"+args[0])
            return j
        def start(d,p,role):
            deadline()
            with lock:
                start_ms=ms()
                child=subprocess.Popen(cmd(d,p,["serve"]),cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                r={"p":child,"role":role,"instance":f"instance-{len(records)+1}","start_ms":start_ms,"offset_ms":[],"peak":0,"end_ms":None}
                records.append(r);proc_sample(r)
            limit=time.monotonic()+15
            while time.monotonic()<limit:
                deadline()
                if child.poll() is not None:raise RuntimeError("daemon_early_exit_"+role)
                if listening(p[0]):
                    cli(d,p,["status"])
                    with lock:proc_sample(r)
                    return r
                time.sleep(.05)
            raise RuntimeError("daemon_timeout_"+role)
        def stop(r,hard=False):
            if r["end_ms"] is not None:return
            with lock:
                proc_sample(r)
                ch=r["p"]
                if ch.poll() is None:
                    if hard:
                        timing["kill_ms"]=ms();ch.kill();cut["receiver_killed"]=True
                    else:ch.terminate()
            try:ch.wait(timeout=5)
            except subprocess.TimeoutExpired:ch.kill();ch.wait(timeout=5)
            with lock:r["end_ms"]=ms()
        def tool(d,p,name,args,limit=15):
            deadline()
            # Only these fixture-generated local control tokens are used; never publish them.
            token=(d/"control.token").read_text().strip()
            q=urllib.request.Request(f"http://127.0.0.1:{p[0]}/v1/tools/{name}",data=json.dumps(dict(args,project_id=PROJECT)).encode(),headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"},method="POST")
            try:
                with opener.open(q,timeout=timeout_limit(limit)) as resp:j=json.loads(resp.read(2**20))
            except urllib.error.HTTPError:raise RuntimeError("local_api_refused_"+name)
            except OSError as exc:
                report["transport_exception_class"]=type(exc).__name__
                raise RuntimeError("local_api_transport_"+name) from None
            if j.get("ok") is not True:raise RuntimeError("local_api_refused_"+name)
            return j["data"]
        def artifact(d,p,limit=15,**kw):return tool(d,p,"peerpact_artifact_transfer",kw,limit)
        def hash_file(path):
            req(path.is_file() and not path.is_symlink() and path.stat().st_size==plan["size_bytes"],"actual_hash_file_size_"+("source" if path.parent==wa else "destination"))
            q=subprocess.run([str(hasher),"1m",str(path)],cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout_limit(180),check=True)
            h=q.stdout.decode("ascii").split()
            check(len(h)==2 and re.fullmatch("[0-9a-f]{64}",h[0]) and int(h[1])==plan["size_bytes"],"independent_hash_output")
            return {"actual_file_read":True,"bytes_read":int(h[1]),"blake3":h[0]}
        # Shiro donor's exact loopback V2 setup; no public address or relay.
        ca=start(a,pa,"setup");cb=start(b,pb,"setup")
        o=cli(a,pa,["auth","bound-open","--project-id",PROJECT,"--endpoint",f"127.0.0.1:{pa[1]}"])["data"];op=lab/"opening.json";op.write_text(o["content"])
        r=cli(b,pb,["auth","bound-reply","--project-id",PROJECT,"--role","collaborator","--endpoint",f"127.0.0.1:{pb[1]}","--in",str(op)])["data"];rp=lab/"reply.json";rp.write_text(r["content"])
        im=cli(a,pa,["auth","bound-import","--project-id",PROJECT,"--role","collaborator","--in",str(rp)])["data"]
        af=o["card"]["card"]["fingerprint"];bf=r["card"]["responder"]["fingerprint"]
        req(im["session_established"] is True and af!=bf,"bound_v2");op.unlink();rp.unlink()
        stop(cb);stop(ca)
        for d,p in ((a,pa),(b,pb)):
            cli(d,p,["project-mode","--project-id",PROJECT,"--mode","p2p-only","--confirm"])
            mode=cli(d,p,["project-mode","--project-id",PROJECT])
            req(mode["deployment"]["mode"]=="p2p_only","p2p_policy_"+d.name)
        ca=start(a,pa,"sender");cb=start(b,pb,"receiver_before_cut")
        tool(a,pa,"peerpact_workspace_bind",{"abs_root":str(wa)})
        tool(b,pb,"peerpact_workspace_bind",{"abs_root":str(wb)})
        phase("generate_source")
        source=wa/"synthetic.bin"
        # Deterministic full-size non-sparse pseudorandom synthetic data; no user files.
        rng=random.Random(20270101)
        with source.open("xb") as f:
            remain=plan["size_bytes"]
            while remain:
                deadline()
                count=min(remain,4*1024*1024);f.write(rng.randbytes(count));remain-=count
            f.flush();os.fsync(f.fileno())
        first_hash=hash_file(source)
        phase("offer")
        offer=artifact(a,pa,limit=900,action="offer",peer_fp=bf,rel_path="synthetic.bin")
        tid=offer["id"];req(offer["size_bytes"]==plan["size_bytes"] and offer["hash"]==first_hash["blake3"],"offer_exact_size_and_blake3")
        while True:
            deadline()
            try:status=artifact(b,pb,action="status",id=tid)
            except RuntimeError as e:
                if str(e)!="local_api_refused_peerpact_artifact_transfer":raise
                time.sleep(.2);continue
            if status["state"]=="offered":break
            time.sleep(.2)
        req(not (wb/"synthetic.bin").exists(),"offer_before_accept")
        phase("transfer_before_cut")
        timing["start_ms"]=ms()
        artifact(b,pb,limit=30,action="accept",id=tid,auto=True)
        cut["initial_accept_count"]=1
        last=-1;did_cut=False;next_checkpoint=1024
        while True:
            deadline()
            s=artifact(b,pb,action="status",id=tid);n=s["received_chunks"]
            req(type(n) is int and 0<=n<=plan["total_chunks"],"receiver_cursor_range")
            with lock:state["last_observed_chunks"]=n
            if n>=next_checkpoint:
                report["transfer_checkpoints"].append({"chunks":n,"time_ms":ms(),"phase":state["phase"]})
                next_checkpoint=(n//1024+1)*1024
            if n<last:raise RuntimeError("non_monotonic_progress")
            last=n
            if not did_cut and n>=plan["cut_chunks_min"]:
                cut["observed_chunks"]=n;timing["cut_ms"]=ms()
                check(n<=plan["cut_chunks_max"],"cut_window_missed")
                stop(cb,hard=True)
                phase("restart_receiver")
                cb=start(b,pb,"receiver_after_restart")
                recovered=artifact(b,pb,action="status",id=tid)
                timing["restart_ms"]=ms();cut["restart_chunks"]=recovered["received_chunks"]
                cut.update({"same_receiver_state":True,"repaired":False,"manual_resume":False})
                req(n-64<=cut["restart_chunks"]<=n,"durable_cursor_restart")
                last=cut["restart_chunks"];did_cut=True
                with lock:state["last_observed_chunks"]=last
                phase("transfer_after_restart")
                continue
            if s["state"]=="complete":
                if not did_cut:raise RuntimeError("completed_without_cut")
                sent=artifact(a,pa,action="status",id=tid)
                if sent["state"]=="complete":
                    timing["finish_ms"]=ms()
                    break
            if not did_cut and n>=plan["cut_chunks_min"]-512:time.sleep(.05)
            elif not did_cut and n>=plan["cut_chunks_min"]-2048:time.sleep(.15)
            else:time.sleep(.5)
        req(s["received_chunks"]==s["total_chunks"]==plan["total_chunks"],"completed_both_sides")
        timing["transfer_elapsed_s"]=(timing["finish_ms"]-timing["start_ms"])/1000
        comp.update({"sender_state":sent["state"],"receiver_state":s["state"],"receiver_chunks":s["received_chunks"],"product_blake3":s["hash"]})
        req(s["hash"]==offer["hash"]==sent["hash"],"product_blake3_agreement")
        phase("materialize_and_hash")
        artifact(b,pb,limit=900,action="materialize",id=tid,rel_path="synthetic.bin")
        report["source_file"]=hash_file(source)
        report["destination_file"]=hash_file(wb/"synthetic.bin");report["destination_file"]["materialized_after_resume"]=True
        req(report["source_file"]==first_hash and report["source_file"]["blake3"]==report["destination_file"]["blake3"]==comp["product_blake3"],"independent_actual_file_hash_agreement")
        deadline()
    except (RuntimeError,AssertionError,KeyError,TypeError,OSError,ValueError,subprocess.SubprocessError) as exc:
        label=str(exc) if isinstance(exc,RuntimeError) else type(exc).__name__
        report["failure_phase"]=state["phase"]
        report["exception_class"]=type(exc).__name__
        report["failure"]=label if re.fullmatch(r"[A-Za-z0-9_]+",label) else type(exc).__name__
    finally:
        timing["work_elapsed_s"]=ms()/1000
        with lock:state["phase"]="cleanup";disk_sample();progress_write()
        # Stop monitoring kill guard during cleanup, but keep disk/RSS sampling.
        for r in reversed(records):
            try:
                if r["end_ms"] is None:stop(r)
            except Exception:
                try:r["p"].kill();r["p"].wait(timeout=5);r["end_ms"]=ms()
                except Exception:pass
        cleanup={"children_reaped":all(r["p"].poll() is not None for r in records),"ports_released":all(not listening(p) for p in ports),"scratch_removed":False}
        if lab is not None:
            try:
                if cleanup["children_reaped"]:shutil.rmtree(lab)
                cleanup["scratch_removed"]=not lab.exists()
            except OSError:pass
        else:cleanup["scratch_removed"]=True
        monitor_stop.set()
        if th is not None:th.join(timeout=6)
        with lock:disk_sample()
        report["cleanup"]=cleanup
        report["processes"]=[{"role":r["role"],"process_instance":r["instance"],"start_s":r["start_ms"]/1000,
            "duration_s":(r["end_ms"]-r["start_ms"])/1000 if r["end_ms"] is not None else 0,
            "sample_offsets_s":[t/1000 for t in r["offset_ms"]],"samples":len(r["offset_ms"]),
            "sample_source":"linux_proc_pid_vmhwm","peak_rss_kib":r["peak"],"reaped":r["p"].poll() is not None} for r in records]
        report["min_free_disk_bytes"]=min(x["free_bytes"] for x in disk)
        report["node_sha256_after"]=sha(binary);report["hasher_sha256_after"]=sha(hasher)
        timing["cleanup_included"]=True;timing["wall_elapsed_s"]=ms()/1000
        report["guard_failure"]=state["abort"]
        if report["failure"] is None and state["abort"]:report["failure"]=state["abort"]
        if report["failure"] is None and (not all(cleanup.values()) or timing["wall_elapsed_s"]>plan["wall_cap_s"] or timing["work_elapsed_s"]>work_cap_ms/1000):report["failure"]="cleanup_or_wall_cap"
        if report["node_sha256_after"]!=plan["node_sha256"] or report["hasher_sha256_after"]!=plan["hasher_sha256"]:report["failure"]="artifact_integrity_after"
        check(not out.exists(),"terminal_output_exists")
        durable_json(out,report)
        state["phase"]="terminal";data={"status":"PASS" if report["failure"] is None else "FAIL","failure":report["failure"],"wall_elapsed_s":timing["wall_elapsed_s"],"last_observed_chunks":state["last_observed_chunks"]}
        durable_json(progress,data)
        print(json.dumps(data,indent=2),flush=True)
    return 0 if report["failure"] is None else 1

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("binary","hasher","root","plan","output","progress"):p.add_argument("--"+key,type=pathlib.Path,required=True)
    p.add_argument("--expected-plan-sha256",required=True)
    a=p.parse_args()
    raise SystemExit(main(a.binary.resolve(strict=True),a.hasher.resolve(strict=True),a.root.resolve(strict=True),a.plan.resolve(strict=True),a.expected_plan_sha256,a.output.resolve(),a.progress.resolve()))
