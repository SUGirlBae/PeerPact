"""Proposed strict report verifier for the *2 GiB transfer subgate only*.
A successful check validates report fields against a separately committed plan.
It does not attest runtime truth, approve a candidate, verify scale, or run a transfer.
"""
import argparse,hashlib,json,math,re,pathlib
SIZE=2*1024**3
TOTAL=SIZE//65536
CUT=TOTAL*60//100
CAP=5400
# Lead decision 8254292427: exact inclusive cut bounds.
MAX_CUT_OVERSHOOT=19988-CUT
MAX_SAMPLE_GAP_S=60
DISK=10*1024**3
RSS_KIB=2*1024**2
SHA40=re.compile(r"[0-9a-f]{40}\Z")
SHA64=re.compile(r"[0-9a-f]{64}\Z")
def integer(x):return type(x) is int
def number(x):return type(x) in (int,float) and math.isfinite(x)
def hexmatch(x,pattern):return isinstance(x,str) and pattern.fullmatch(x) is not None
def verify(plan_bytes,report,expected_plan_sha256):
    errors=[]
    def need(condition,label):
        if not condition:errors.append(label)
    try:
        actual_hash=hashlib.sha256(plan_bytes).hexdigest()
        need(hexmatch(expected_plan_sha256,SHA64) and actual_hash==expected_plan_sha256,"committed_plan_digest")
        need(report["plan_sha256"]==actual_hash,"report_plan_digest")
        plan=json.loads(plan_bytes)
        need(integer(plan["size_bytes"]) and plan["size_bytes"]==SIZE and integer(plan["total_chunks"]) and plan["total_chunks"]==TOTAL,"plan_full_size")
        need(hexmatch(plan["source_sha"],SHA40) and hexmatch(plan["tree_sha"],SHA40),"plan_candidate")
        need(hexmatch(plan["node_sha256"],SHA64) and hexmatch(plan["hasher_sha256"],SHA64),"plan_artifact_hashes")
        cap,res=plan["wall_cap_s"],plan["cleanup_reserve_s"]
        need(integer(cap) and 0<cap<=CAP and integer(res) and 180<=res<cap,"plan_timing")
        low,high=plan["cut_chunks_min"],plan["cut_chunks_max"]
        # The lead selects the maximum polling tolerance before execution.
        # No implicit tolerance; this checker cannot approve a loose interval.
        need(integer(low) and low==CUT and integer(high) and high==CUT+MAX_CUT_OVERSHOOT,"plan_cut")
        need(integer(plan["min_free_disk_bytes"]) and plan["min_free_disk_bytes"]>=DISK and integer(plan["rss_cap_kib"]) and 0<plan["rss_cap_kib"]<=RSS_KIB,"plan_resource_limits")
        max_gap=plan["max_sample_gap_s"]
        need(number(max_gap) and 0<max_gap<=MAX_SAMPLE_GAP_S,"plan_sample_gap")
        for k in ("source_sha","tree_sha","size_bytes","total_chunks"):
            need(report[k]==plan[k] and type(report[k]) is type(plan[k]),"report_"+k)
        need(report["node_sha256_before"]==report["node_sha256_after"]==plan["node_sha256"],"node_integrity")
        need(report["hasher_sha256_before"]==report["hasher_sha256_after"]==plan["hasher_sha256"],"hasher_integrity")
        t=report["timing"];work,wall=t["work_elapsed_s"],t["wall_elapsed_s"]
        need(number(work) and number(wall) and 0<work<=wall<=cap and work<=cap-res,"wall_cap_including_cleanup")
        need(number(t["transfer_elapsed_s"]) and 0<t["transfer_elapsed_s"]<=work,"transfer_time")
        anchors=[t[k] for k in ("start_ms","cut_ms","kill_ms","restart_ms","finish_ms")]
        anchors_ok=(all(integer(v) for v in anchors) and 0<=anchors[0]<=anchors[1]<=anchors[2]<=anchors[3]<=anchors[4]<=work*1000 and anchors[4]-anchors[0]==round(t["transfer_elapsed_s"]*1000))
        need(anchors_ok,"monotonic_transfer_anchors")
        need(t["cleanup_included"] is True,"cleanup_included")
        need(report["failure"] is None,"failure_none")
        cut=report["interruption"]
        n,recovered=cut["observed_chunks"],cut["restart_chunks"]
        need(integer(n) and low<=n<=high and integer(recovered) and n-64<=recovered<=n,"interruption_and_cursor")
        need(cut["receiver_killed"] is True and cut["same_receiver_state"] is True and cut["repaired"] is False and cut["manual_resume"] is False,"automatic_resume")
        need(integer(cut["initial_accept_count"]) and cut["initial_accept_count"]==1,"accept_once")
        st=report["completion"]
        need(st["sender_state"]==st["receiver_state"]=="complete" and integer(st["receiver_chunks"]) and st["receiver_chunks"]==TOTAL,"both_complete")
        src,dst=report["source_file"],report["destination_file"]
        for label,f in (("source",src),("destination",dst)):
            need(f["actual_file_read"] is True and integer(f["bytes_read"]) and f["bytes_read"]==SIZE and hexmatch(f["blake3"],SHA64),label+"_file")
        need(dst["materialized_after_resume"] is True,"destination_materialized")
        need(src["blake3"]==dst["blake3"]==st["product_blake3"],"independent_hash_agreement")
        disk_samples=report["disk_samples"]
        disk_ok=(isinstance(disk_samples,list) and bool(disk_samples)
                 and all(isinstance(v,dict) and integer(v.get("time_ms")) and 0<=v["time_ms"]<=wall*1000 and integer(v.get("free_bytes")) for v in disk_samples))
        need(disk_ok,"disk_sample_fields")
        if disk_ok:
            times=[v["time_ms"] for v in disk_samples]
            gaps=[times[0],wall*1000-times[-1],*(b-a for a,b in zip(times,times[1:]))]
            need(all(b>a for a,b in zip(times,times[1:])) and max(gaps)<=max_gap*1000,"disk_sample_coverage")
            need(min(v["free_bytes"] for v in disk_samples)==report["min_free_disk_bytes"],"disk_sample_minimum")
        need(integer(report["min_free_disk_bytes"]) and report["min_free_disk_bytes"]>=plan["min_free_disk_bytes"],"disk_minimum")
        proc=report["processes"]
        need(isinstance(proc,list) and len(proc)>=3,"process_records")
        seen=set(); phases=set(); lifetimes={}
        for p in proc:
            role=p["role"];key=p["process_instance"]
            need(role in ("sender","receiver_before_cut","receiver_after_restart","setup"),"process_role")
            need(isinstance(key,str) and bool(key) and key not in seen,"distinct_process_instance")
            seen.add(key);phases.add(role)
            need(integer(p["samples"]) and p["samples"]>0 and integer(p["peak_rss_kib"]) and 0<p["peak_rss_kib"]<plan["rss_cap_kib"],"per_process_rss")
            start,duration=p["start_s"],p["duration_s"]
            offsets=p["sample_offsets_s"]
            valid_timing=number(start) and number(duration) and start>=0 and 0<duration and start+duration<=wall
            need(valid_timing,"process_lifetime")
            if valid_timing and role!="setup":
                need(role not in lifetimes,"one_instance_per_phase")
                lifetimes[role]=(round(start*1000),round((start+duration)*1000))
            valid_offsets=(valid_timing and isinstance(offsets,list) and len(offsets)==p["samples"] and len(offsets)>0
                           and all(number(t) and 0<=t<=duration for t in offsets)
                           and all(a<b for a,b in zip(offsets,offsets[1:])))
            need(valid_offsets,"sample_timeline")
            if valid_offsets:
                gaps=[offsets[0],duration-offsets[-1],*(b-a for a,b in zip(offsets,offsets[1:]))]
                need(number(max_gap) and max(gaps)<=max_gap,"sample_gap_including_final")
            need(p["sample_source"]=="linux_proc_pid_vmhwm","per_pid_measurement")
            need(p["reaped"] is True,"process_reaped")
        need({"sender","receiver_before_cut","receiver_after_restart"}<=phases,"required_roles")
        if anchors_ok and {"sender","receiver_before_cut","receiver_after_restart"}<=lifetimes.keys():
            start,cut_ms,kill,restart,finish=anchors
            sender,before,after=[lifetimes[k] for k in ("sender","receiver_before_cut","receiver_after_restart")]
            need(sender[0]<=start<=finish<=sender[1],"sender_anchor_coverage")
            need(before[0]<=start<=cut_ms<=kill<=before[1]<=after[0],"receiver_before_anchor_coverage")
            need(kill<=after[0]<=restart<=finish<=after[1],"receiver_after_anchor_coverage")
        cl=report["cleanup"]
        need(all(cl[k] is True for k in ("children_reaped","ports_released","scratch_removed")),"cleanup")
    except (KeyError,TypeError,ValueError,OverflowError):
        errors.append("missing_or_invalid_field")
    return {"report_fields_valid":not errors,"errors":sorted(set(errors)),"scope":"2GiB transfer subgate report structure only; not runtime attestation, candidate selection, full G8 or production acceptance"}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--plan",type=pathlib.Path,required=True);p.add_argument("--report",type=pathlib.Path,required=True);p.add_argument("--expected-plan-sha256",required=True,help="Independent SHA-256 of the exact precommitted plan bytes");a=p.parse_args()
    try:r=verify(a.plan.read_bytes(),json.loads(a.report.read_text()),a.expected_plan_sha256)
    except (OSError,ValueError):r={"report_fields_valid":False,"errors":["input_unreadable"]}
    print(json.dumps(r,indent=2));return 0 if r["report_fields_valid"] else 1
if __name__=="__main__":raise SystemExit(main())
