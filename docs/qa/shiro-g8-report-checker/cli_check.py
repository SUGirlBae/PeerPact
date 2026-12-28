"""Three isolated CLI tests, synthetic report only."""
import json,tempfile,pathlib,subprocess,sys
from test_verify_full_g8 import fixture
p,r=fixture()
with tempfile.TemporaryDirectory(prefix="g8-checker-") as d:
    q=pathlib.Path(d);(q/"plan").write_text(json.dumps(p));(q/"report").write_text(json.dumps(r))
    cmd=[sys.executable,"-B",str(pathlib.Path(__file__).with_name("verify_full_g8.py")),"--plan",str(q/"plan"),"--report",str(q/"report")]
    a=subprocess.run(cmd,capture_output=True,text=True)
    assert a.returncode==0 and json.loads(a.stdout)["report_fields_valid"]
    r["timing"]["wall_elapsed_s"]=5845.2;(q/"report").write_text(json.dumps(r))
    b=subprocess.run(cmd,capture_output=True,text=True)
    assert b.returncode==1 and "wall_cap_including_cleanup" in json.loads(b.stdout)["errors"]
    (q/"report").write_text("{")
    c=subprocess.run(cmd,capture_output=True,text=True)
    assert c.returncode==1 and "input_unreadable" in json.loads(c.stdout)["errors"]
print("CLI 3/3 PASS (valid synthetic, overrun, malformed JSON)")
