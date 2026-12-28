"""Synthetic-only checks; fixtures never describe product executions."""
import copy,unittest
from verify_full_g8 import verify,SIZE,TOTAL,CUT,DISK,RSS_KIB
def fixture():
    p={"source_sha":"1"*40,"tree_sha":"2"*40,"node_sha256":"3"*64,"hasher_sha256":"4"*64,"size_bytes":SIZE,"total_chunks":TOTAL,"wall_cap_s":5400,"cleanup_reserve_s":120,"cut_chunks_min":CUT,"cut_chunks_max":CUT+16,"min_free_disk_bytes":DISK,"rss_cap_kib":RSS_KIB}
    r={k:p[k] for k in ("source_sha","tree_sha","size_bytes","total_chunks")}
    r.update(node_sha256_before=p["node_sha256"],node_sha256_after=p["node_sha256"],hasher_sha256_before=p["hasher_sha256"],hasher_sha256_after=p["hasher_sha256"],
        timing={"work_elapsed_s":4000,"wall_elapsed_s":4020,"transfer_elapsed_s":3900,"cleanup_included":True},failure=None,
        interruption={"observed_chunks":CUT+1,"restart_chunks":CUT+1,"receiver_killed":True,"same_receiver_state":True,"repaired":False,"manual_resume":False,"initial_accept_count":1},
        completion={"sender_state":"complete","receiver_state":"complete","receiver_chunks":TOTAL,"product_blake3":"5"*64},
        source_file={"actual_file_read":True,"bytes_read":SIZE,"blake3":"5"*64},
        destination_file={"actual_file_read":True,"bytes_read":SIZE,"blake3":"5"*64,"materialized_after_resume":True},
        min_free_disk_bytes=DISK+1,
        processes=[{"role":role,"process_instance":str(i),"samples":50,"peak_rss_kib":200000,"sample_source":"linux_proc_pid_vmhwm","reaped":True} for i,role in enumerate(("sender","receiver_before_cut","receiver_after_restart"))],
        cleanup={"children_reaped":True,"ports_released":True,"scratch_removed":True})
    return p,r
class Check(unittest.TestCase):
    def check_change(self,which,path,value):
        p,r=fixture();n=[p,r][which]
        for k in path[:-1]:n=n[k]
        n[path[-1]]=value
        self.assertFalse(verify(p,r)["report_fields_valid"])
    def test_valid_synthetic(self):
        self.assertTrue(verify(*fixture())["report_fields_valid"])
    def test_negative_matrix(self):
        rows=[
        (0,("size_bytes",),64*1024**2),(0,("wall_cap_s",),6000),(0,("cleanup_reserve_s",),0),
        (0,("cut_chunks_min",),CUT-1),(0,("min_free_disk_bytes",),DISK-1),(0,("rss_cap_kib",),RSS_KIB+1),
        (1,("source_sha",),"9"*40),(1,("tree_sha",),"9"*40),(1,("node_sha256_after",),"9"*64),
        (1,("hasher_sha256_after",),"9"*64),(1,("size_bytes",),64*1024**2),(1,("timing","wall_elapsed_s"),5845.2),
        (1,("timing","work_elapsed_s"),5300),(1,("timing","cleanup_included"),False),(1,("timing","transfer_elapsed_s"),float("nan")),
        (1,("failure",),"timeout"),(1,("interruption","observed_chunks"),CUT-1),(1,("interruption","observed_chunks"),TOTAL-1),
        (1,("interruption","restart_chunks"),CUT),(1,("interruption","receiver_killed"),False),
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
    def test_missing_fields(self):
        p,r=fixture();del r["destination_file"];self.assertFalse(verify(p,r)["report_fields_valid"])
    def test_invalid_type(self):
        p,r=fixture();r["processes"]=[None,None,None];self.assertFalse(verify(p,r)["report_fields_valid"])
if __name__=="__main__":unittest.main()
