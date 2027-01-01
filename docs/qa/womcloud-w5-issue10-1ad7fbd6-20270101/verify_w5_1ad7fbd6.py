"""Independent strict aggregate verifier for the three exact W5 evidence JSONs."""
import json, pathlib, sys
SHA="1ad7fbd6005c65ae7a48a8b1db12fbaa615fdf39"
NODE="576fcfc73129ae0dfb13a6c081b71d68276b894426fe2d84aad09e1438d791b9"
EXPECTED={
 "missing_pin":("restore_pin_missing","consent_required","TYPED_WRAPPER",False),
 "wrong_pin":("restore_authority_mismatch","consent_required","TYPED_WRAPPER",False),
 "wrong_expected_project":("restore_project_mismatch","restore_project_mismatch","LITERAL",True),
 "invalid_record":("restore_record_invalid","hash_mismatch","TYPED_WRAPPER",False),
 "stale_generation":("version_unsupported","version_unsupported","LITERAL",True),
}
def require(value,label):
 if not value: raise ValueError(label)
def check_observation(k, o):
 mark,outer,shape,literal=EXPECTED[k]; a=o["strict_observation"]; s=a["observed_shape"]; r=o["restore"]
 require(a["expected_marker"]==mark and a["result"]["code"]==mark and s["marker"]==mark,k+":marker")
 require(s["outer_prefix"]==outer and s["shape"]==shape and s["literal_prefix_matches"] is literal,k+":exact_anchored_shape")
 require(r["shape"]==s and s["returncode"]==r["exit"]==a["returncode"]==1 and r["ok"] is False,k+":exit")
 require(s["envelope_ok_false"] is True and s["error_code"]==r["error"]=="cli_error",k+":envelope")
 require(k!="stale_generation" or s["stale_message_match"] is True,k+":stale_text")
 require(a["semantic_diff"]==o["semantic_changed_components"]==[] and o["before"]==o["after"],k+":zero_semantic_diff")
 require(a["side_effects"]==[] and a["checker"]=={"fields_valid":True,"errors":[]} and a["strong_pass"] is True,k+":zero_side_effects")
def check(d):
 untimed,timed,rust=(json.loads((d/n).read_text()) for n in ("untimed.json","timed.json","rust.json"))
 for r in (untimed,timed):
  require(r["source_sha"]==SHA and r["node_sha256"]==NODE,"binary_pin")
  require(len(r["cases"])==3,"three_cycles")
 require(timed["project_option"]=="--project-id" and timed["artifact_integrity_after"] is True,"timed_pin")
 for i,c in enumerate(untimed["cases"],1):
  require(c["case"]==i and c["pass"] is True and c["failure"] is None,"untimed_case")
  require(len(c["steps"])==19 and all(x is True for x in c["steps"].values()),"untimed_steps")
  require(all(c[k] is True for k in ("children_reaped","ports_released","cleaned")),"untimed_cleanup")
 for i,c in enumerate(timed["cases"],1):
  require(c["cycle"]==i and c["failure"] is None and len(c["checks"])==27 and all(x is True for x in c["checks"].values()),"timed_setup")
  require(set(c["verdicts"])==set(EXPECTED)|{"correct_pin","idempotent"} and set(c["verdicts"].values())=={"PASS"},"timed_verdicts")
  require(c["cleanup"]=={"children_reaped":True,"ports_released":True,"lab_removed":True},"timed_cleanup")
  for k in EXPECTED:check_observation(k,c["observations"][k])
  p=c["observations"]["correct_pin"]; idem=c["observations"]["idempotent"]
  require(p["restore"]["exit"]==0 and p["restore"]["ok"] is True and p["selected_rows_match"] is True and p["listing"]["ok"] is True and p["listing"]["states"]==["active","active"],"correct_pin_positive")
  require(idem["restore"]["exit"]==0 and idem["restore"]["ok"] is True and idem["selected_rows_unchanged"] is True and idem["semantic_changed_components"]==[],"idempotent_positive")
 require(rust["source_sha"]==SHA and rust["tree_sha"]=="691bc010d9543df7dace88e520889373276cc2e9" and rust["cargo_lock_sha256"]=="eab4143a35e1274d5616d3df9a34a196cabda2b6a6aaa723b9df029e0dd432a7" and rust["locked_offline"] is True and rust["unfiltered"] is True,"rust_pin")
 counts={"export_snapshot_tx":4,"m10_restore_isolation_and_rollback":6,"project_backup_restore_security":6}
 require(set(rust["suites"])==set(counts),"rust_exact_suites")
 for name,count in counts.items():
  r=rust["suites"][name]
  require(r["exit"]==0 and r["passed"]==count and r["failed"]==r["ignored"]==r["filtered"]==0 and len(r["tests"])==count and set(r["tests"].values())=={"ok"},name)
 require(rust["suites"]["export_snapshot_tx"]["tests"].get("export_snapshot_after_channels")=="ok","snapshot_seam")
 require(rust["suites"]["project_backup_restore_security"]["tests"].get("cli_project_restore_enforces_issue10_authority_and_record_contract")=="ok","full_cli_contract")
 return {"status":"PASS","untimed_cycles":3,"untimed_checks":57,"timed_cycles":3,"timed_setup":81,"timed_verdicts":21,"exact_negative_observations":15,"positive_timed_verdicts":6,"rust_unfiltered":16}
if __name__=="__main__":
 print(json.dumps(check(pathlib.Path(sys.argv[1]) if len(sys.argv)>1 else pathlib.Path(__file__).parent),indent=2))
