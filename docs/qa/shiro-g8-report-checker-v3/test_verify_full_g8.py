"""Synthetic-only checks; fixtures never describe product executions."""
import hashlib,json,unittest
from verify_full_g8 import verify,SIZE,TOTAL,CUT,DISK,RSS_KIB,MAX_CUT_OVERSHOOT
def fixture():
    p={"source_sha":"1"*40,"tree_sha":"2"*40,"node_sha256":"3"*64,"hasher_sha256":"4"*64,"size_bytes":SIZE,"total_chunks":TOTAL,"wall_cap_s":5400,"cleanup_reserve_s":180,"cut_chunks_min":CUT,"cut_chunks_max":CUT+MAX_CUT_OVERSHOOT,"min_free_disk_bytes":DISK,"rss_cap_kib":RSS_KIB,"max_sample_gap_s":60}
    r={k:p[k] for k in ("source_sha","tree_sha","size_bytes","total_chunks")}
    r.update(node_sha256_before=p["node_sha256"],node_sha256_after=p["node_sha256"],hasher_sha256_before=p["hasher_sha256"],hasher_sha256_after=p["hasher_sha256"],
        timing={"work_elapsed_s":4000,"wall_elapsed_s":4020,"transfer_elapsed_s":3900,"cleanup_included":True,"start_ms":100000,"cut_ms":2400000,"kill_ms":2410000,"restart_ms":2430000,"finish_ms":4000000},failure=None,
        interruption={"observed_chunks":CUT+1,"restart_chunks":CUT+1,"receiver_killed":True,"same_receiver_state":True,"repaired":False,"manual_resume":False,"initial_accept_count":1},
        completion={"sender_state":"complete","receiver_state":"complete","receiver_chunks":TOTAL,"product_blake3":"5"*64},
        source_file={"actual_file_read":True,"bytes_read":SIZE,"blake3":"5"*64},
        destination_file={"actual_file_read":True,"bytes_read":SIZE,"blake3":"5"*64,"materialized_after_resume":True},
        min_free_disk_bytes=DISK+1,disk_samples=[{"time_ms":i*60000,"free_bytes":DISK+1} for i in range(68)],
        processes=[{"role":role,"process_instance":str(i),"samples":len(offsets),"start_s":start,"duration_s":duration,"sample_offsets_s":offsets,"peak_rss_kib":200000,"sample_source":"linux_proc_pid_vmhwm","reaped":True} for i,(role,start,duration) in enumerate((("sender",90,3910),("receiver_before_cut",90,2320),("receiver_after_restart",2420,1580))) for offsets in [sorted(set(range(0,duration+1,60))|{duration})]],
        cleanup={"children_reaped":True,"ports_released":True,"scratch_removed":True})
    r["plan_sha256"]=digest(encode(p))
    return p,r
def encode(p):return json.dumps(p,sort_keys=True).encode()
def digest(b):return hashlib.sha256(b).hexdigest()
def check(p,r):
    # Rebind synthetic bytes for testing plan-field validation, not for live evidence.
    b=encode(p); r["plan_sha256"]=digest(b); return verify(b,r,digest(b))
class Check(unittest.TestCase):
    def check_change(self,which,path,value):
        p,r=fixture();n=[p,r][which]
        for k in path[:-1]:n=n[k]
        n[path[-1]]=value
        self.assertFalse(check(p,r)["report_fields_valid"])
    def test_valid_synthetic(self):
        self.assertTrue(check(*fixture())["report_fields_valid"])
    def test_negative_matrix(self):
        rows=[
        (0,("size_bytes",),64*1024**2),(0,("wall_cap_s",),6000),(0,("cleanup_reserve_s",),0),
        (0,("cut_chunks_min",),CUT-1),(0,("min_free_disk_bytes",),DISK-1),(0,("rss_cap_kib",),RSS_KIB+1),
        (1,("source_sha",),"9"*40),(1,("tree_sha",),"9"*40),(1,("node_sha256_after",),"9"*64),
        (1,("hasher_sha256_after",),"9"*64),(1,("size_bytes",),64*1024**2),(1,("timing","wall_elapsed_s"),5845.2),
        (1,("timing","work_elapsed_s"),5300),(1,("timing","cleanup_included"),False),(1,("timing","transfer_elapsed_s"),float("nan")),
        (1,("failure",),"timeout"),(1,("interruption","observed_chunks"),CUT-1),(1,("interruption","observed_chunks"),TOTAL-1),
        (1,("interruption","restart_chunks"),CUT-64),(1,("interruption","receiver_killed"),False),
        (1,("interruption","same_receiver_state"),False),(1,("interruption","repaired"),True),(1,("interruption","manual_resume"),True),
        (1,("interruption","initial_accept_count"),2),(1,("interruption","initial_accept_count"),True),(1,("completion","sender_state"),"pending"),
        (1,("completion","receiver_chunks"),TOTAL-1),(1,("destination_file","actual_file_read"),False),
        (1,("destination_file","materialized_after_resume"),False),(1,("source_file","bytes_read"),SIZE-1),
        (1,("destination_file","blake3"),"6"*64),(1,("completion","product_blake3"),"6"*64),
        (1,("min_free_disk_bytes",),DISK-1),(1,("min_free_disk_bytes",),float("inf")),(0,("min_free_disk_bytes",),float("inf")),(1,("processes",0,"peak_rss_kib"),RSS_KIB),
        (1,("processes",1,"samples"),0),(1,("processes",1,"sample_source"),"RUSAGE_CHILDREN"),
        (1,("processes",2,"process_instance"),"1"),(1,("processes",2,"role"),"setup"),
        (1,("processes",0,"reaped"),False),(1,("cleanup","scratch_removed"),False)]
        for i,path,val in rows:
            with self.subTest(path=path,value=val):self.check_change(i,path,val)
        self.assertEqual(len(rows),42)
    def test_plan_binding(self):
        p,r=fixture();b=encode(p);h=digest(b)
        self.assertTrue(verify(b,r,h)["report_fields_valid"])
        for candidate,expected,reported in [(b,"0"*64,h),(b,h,"0"*64),(b+b" ",h,digest(b+b" "))]:
            with self.subTest(candidate=candidate,expected=expected,reported=reported):
                r["plan_sha256"]=reported
                self.assertFalse(verify(candidate,r,expected)["report_fields_valid"])
    def test_cursor_and_sampling(self):
        rows=[
            (0,("cut_chunks_max",),CUT+MAX_CUT_OVERSHOOT+1),
            (1,("interruption","restart_chunks"),TOTAL-1),
            (1,("interruption","restart_chunks"),CUT+17),
            (0,("max_sample_gap_s",),61),
            (0,("max_sample_gap_s",),0),
            (1,("processes",0,"duration_s"),51),
            (1,("processes",0,"sample_offsets_s"),[11,20,25,30,40]),
            (1,("processes",0,"sample_offsets_s"),[0,10,21,30,40]),
            (1,("processes",0,"sample_offsets_s"),[0,10,10,30,40]),
            (1,("processes",0,"sample_offsets_s"),[0,10,20,30]),
            (1,("processes",0,"sample_offsets_s"),[0,10,20,30,41]),
            (1,("processes",0,"sample_offsets_s"),[0,10,20,30,float("nan")]),
            (1,("processes",0,"start_s"),4000),
            (1,("processes",0,"samples"),1),
        ]
        for i,path,val in rows:
            with self.subTest(path=path,value=val):self.check_change(i,path,val)
        self.assertEqual(len(rows),14)
        p,r=fixture();r["interruption"]["observed_chunks"]=p["cut_chunks_max"];r["interruption"]["restart_chunks"]=p["cut_chunks_max"]-64
        self.assertTrue(check(p,r)["report_fields_valid"])
    def test_event_anchors(self):
        rows=[
            (0,("cleanup_reserve_s",),179),
            (0,("cut_chunks_max",),CUT+1),
            (1,("timing","start_ms"),2500000),
            (1,("timing","kill_ms"),2399999),
            (1,("timing","restart_ms"),2409999),
            (1,("timing","finish_ms"),3999999),
            (1,("timing","transfer_elapsed_s"),3899),
            (1,("timing","cut_ms"),True),
            (1,("processes",2,"start_s"),1),
            (1,("disk_samples",0,"free_bytes"),DISK),
            (1,("disk_samples",1,"time_ms"),120001),
        ]
        for i,path,val in rows:
            with self.subTest(path=path,value=val):self.check_change(i,path,val)
        p,r=fixture();r["processes"][0].update(duration_s=40,samples=2,sample_offsets_s=[0,40])
        self.assertIn("sender_anchor_coverage",check(p,r)["errors"])
        p,r=fixture();r["disk_samples"].pop(1)
        self.assertIn("disk_sample_coverage",check(p,r)["errors"])
    def test_missing_fields(self):
        p,r=fixture();del r["destination_file"];self.assertFalse(check(p,r)["report_fields_valid"])
    def test_invalid_type(self):
        p,r=fixture();r["processes"]=[None,None,None];self.assertFalse(check(p,r)["report_fields_valid"])
if __name__=="__main__":unittest.main()
