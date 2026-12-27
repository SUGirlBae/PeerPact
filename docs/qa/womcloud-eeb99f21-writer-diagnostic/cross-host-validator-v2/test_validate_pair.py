"""Fixtures only: these unit tests cannot establish network or runtime acceptance."""
import json
import pathlib
import subprocess
import sys
import tempfile
import hashlib
import unittest
from validate_pair import validate_pair, Invalid, no_duplicate_keys

EXPECTED = dict(source="a"*40, tree="b"*40, node_a="c"*64, relay_a="d"*64,
                node_b="e"*64, relay_b="d"*64,
                actor_a="WOMCloud", actor_b="Shiro", project="9"*64)

def fixture():
    def msg(phase):
        return hashlib.sha256(("fixture:" + phase).encode()).hexdigest()
    def s(phase):
        return dict(status="PASS", local_persisted=True, send_count=1, message_digest=msg(phase), project_match=True)
    def r(phase):
        return dict(status="PASS", recipient_count=1, author_match=True, message_digest=msg(phase), project_match=True)
    def ready():
        return dict(status="PASS", distinct_host_attested=True, private_route_attested=True,
                    writer_refused=True, initial_marker_count=0)
    def clean(phases):
        return dict(status="PASS", pin_unchanged=True, pending_count=0, remaining_children=0,
                    ports_released=True, lab_removed=True, prior_recipient_counts={p:1 for p in phases},
                    project_match=True, parent_digest=msg("P1"), parent_resolved_in_local_project=True)
    def meta(side):
        return dict(version=2, scope="fixture", test_id="f"*32, side=side,
                    actor=EXPECTED["actor_"+side.lower()], project_digest=EXPECTED["project"],
                    source_sha=EXPECTED["source"], tree_sha=EXPECTED["tree"],
                    node_sha256=EXPECTED["node_"+side.lower()], relay_sha256=EXPECTED["relay_"+side.lower()],
                    platform="linux-x86_64")
    a=meta("A"); b=meta("B")
    a["phases"] = {"P0":ready(), "P1":s("P1"), "P2":dict(r("P2"),parent_digest=msg("P1"),parent_resolved_in_local_project=True),
        "P3":dict(s("P3"), recipient_stopped_before_send=True, relay_ack_observed=True),
        "P4":dict(status="PASS", sender_stopped_during_recovery=True, durable_relay_restarted=True),
        "P5":clean(["P2"])}
    b["phases"] = {"P0":ready(), "P1":r("P1"), "P2":dict(s("P2"),parent_digest=msg("P1"),parent_resolved_in_local_project=True),
        "P3":dict(status="PASS", stopped_before_send=True, marker_absent_before_stop=True),
        "P4":dict(r("P3"), sender_stopped_during_recovery=True, recovered_without_resend=True),
        "P5":clean(["P1","P3"])}
    return a,b

class TestPair(unittest.TestCase):
    def test_fixture_claims_only(self):
        a,b=fixture()
        accepted=validate_pair(a,b,**EXPECTED)
        self.assertEqual(accepted["consistency"],"FIXTURE_CONSISTENT")
        self.assertFalse(accepted["runtime_verified"])
        self.assertFalse(accepted["release_approved"])
    def test_runtime_label_does_not_prove_execution(self):
        a,b=fixture(); a["scope"]=b["scope"]="runtime_claim"
        accepted=validate_pair(a,b,**EXPECTED)
        self.assertEqual(accepted["consistency"],"CONSISTENT_CLAIMS_NOT_RUNTIME_VERIFIED")
        self.assertFalse(accepted["distinct_hosts_verified"])
        self.assertFalse(accepted["signed_receipt_verified"])
    def test_reject_duplicate_json_key(self):
        with self.assertRaises(Invalid):
            no_duplicate_keys([("P1",1),("P1",2)])
    def test_cli_fixture_and_rejections(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory); a,b=fixture()
            pa=root/"a.json"; pb=root/"b.json"
            pa.write_text(json.dumps(a)); pb.write_text(json.dumps(b))
            script=pathlib.Path(__file__).with_name("validate_pair.py")
            args=[sys.executable,str(script),str(pa),str(pb)]
            for key,value in EXPECTED.items():
                args.extend(["--"+key.replace("_","-"),value])
            def run():
                result=subprocess.run(args,capture_output=True,text=True,check=False)
                return result.returncode,json.loads(result.stdout)
            rc,data=run()
            self.assertEqual(rc,0); self.assertEqual(data["consistency"],"FIXTURE_CONSISTENT")
            b["phases"]["P4"]["recipient_count"]=0
            pb.write_text(json.dumps(b))
            self.assertEqual(run()[0],2)
            pb.write_text('{"version":1,"version":1}')
            self.assertEqual(run()[0],2)
            pb.write_text("invalid JSON")
            self.assertEqual(run()[0],2)
            pb.unlink()
            self.assertEqual(run()[0],2)
    def test_explicit_reversed_actor_mapping(self):
        a,b=fixture()
        a["actor"],b["actor"]=b["actor"],a["actor"]
        with self.assertRaises(Invalid):
            validate_pair(a,b,**EXPECTED)
        swapped=dict(EXPECTED,actor_a="Shiro",actor_b="WOMCloud")
        self.assertEqual(validate_pair(a,b,**swapped)["consistency"],"FIXTURE_CONSISTENT")
        with self.assertRaises(Invalid):
            validate_pair(a,b,**dict(EXPECTED,actor_b="WOMCloud"))
    def test_reject_each_mutation(self):
        mutations=[
            ("test-id",lambda a,b:b.update(test_id="1"*32)),
            ("source",lambda a,b:b.update(source_sha="2"*40)),
            ("tree",lambda a,b:b.update(tree_sha="2"*40)),
            ("artifact",lambda a,b:b.update(node_sha256="2"*64)),
            ("mixed-scope",lambda a,b:b.update(scope="runtime_claim")),
            ("side",lambda a,b:b.update(side="A")),
            ("v1",lambda a,b:b.update(version=1)),
            ("actor",lambda a,b:b.update(actor="WOMCloud")),
            ("project-digest",lambda a,b:b.update(project_digest="8"*64)),
            ("send-project",lambda a,b:a["phases"]["P1"].update(project_match=False)),
            ("recipient-project",lambda a,b:b["phases"]["P1"].update(project_match=False)),
            ("p3-project",lambda a,b:a["phases"]["P3"].update(project_match=False)),
            ("p4-project",lambda a,b:b["phases"]["P4"].update(project_match=False)),
            ("p5-project",lambda a,b:a["phases"]["P5"].update(project_match=False)),
            ("missing-parent",lambda a,b:b["phases"]["P2"].pop("parent_digest")),
            ("parent-mismatch",lambda a,b:a["phases"]["P2"].update(parent_digest="8"*64)),
            ("parent-not-p1",lambda a,b:(a["phases"]["P2"].update(parent_digest=a["phases"]["P2"]["message_digest"]), b["phases"]["P2"].update(parent_digest=a["phases"]["P2"]["message_digest"]))),
            ("parent-unresolved",lambda a,b:b["phases"]["P2"].update(parent_resolved_in_local_project=False)),
            ("parent-after-reopen",lambda a,b:a["phases"]["P5"].update(parent_resolved_in_local_project=False)),
            ("parent-after-reopen-digest",lambda a,b:b["phases"]["P5"].update(parent_digest="8"*64)),
            ("missing-phase",lambda a,b:b["phases"].pop("P4")),
            ("extra-phase",lambda a,b:b["phases"].update(P6={})),
            ("unexpected-field",lambda a,b:b.update(unexpected="fixture")),
            ("not-pass",lambda a,b:b["phases"]["P4"].update(status="FAIL")),
            ("missing-route-attestation",lambda a,b:b["phases"]["P0"].update(private_route_attested=False)),
            ("missing-distinct-attestation",lambda a,b:b["phases"]["P0"].update(distinct_host_attested=False)),
            ("writer",lambda a,b:a["phases"]["P0"].update(writer_refused=False)),
            ("digest-mismatch",lambda a,b:b["phases"]["P1"].update(message_digest="3"*64)),
            ("duplicate",lambda a,b:b["phases"]["P1"].update(recipient_count=2)),
            ("bool-count",lambda a,b:b["phases"]["P1"].update(recipient_count=True)),
            ("wrong-author",lambda a,b:b["phases"]["P1"].update(author_match=False)),
            ("transport-only",lambda a,b:b["phases"]["P4"].update(recipient_count=0)),
            ("sender-alive",lambda a,b:b["phases"]["P4"].update(sender_stopped_during_recovery=False)),
            ("resend",lambda a,b:b["phases"]["P4"].update(recovered_without_resend=False)),
            ("no-relay-restart",lambda a,b:a["phases"]["P4"].update(durable_relay_restarted=False)),
            ("pending",lambda a,b:a["phases"]["P5"].update(pending_count=1)),
            ("cleanup",lambda a,b:b["phases"]["P5"].update(remaining_children=1)),
            ("reopen-duplicate",lambda a,b:b["phases"]["P5"]["prior_recipient_counts"].update(P3=2)),
            ("reuse-id",lambda a,b:(a["phases"]["P2"].update(message_digest=a["phases"]["P1"]["message_digest"]), b["phases"]["P2"].update(message_digest=a["phases"]["P1"]["message_digest"]))),
        ]
        for label, mutate in mutations:
            with self.subTest(label=label):
                a,b = fixture(); mutate(a,b)
                with self.assertRaises(Invalid):
                    validate_pair(a,b,**EXPECTED)

if __name__ == "__main__":
    unittest.main()
