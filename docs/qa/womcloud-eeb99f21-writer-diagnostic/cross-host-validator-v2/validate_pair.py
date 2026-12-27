"""Offline consistency checker for P0–P5 claims; never proves runtime or host identity."""
import argparse
import json
import re
from pathlib import Path

HEX64 = re.compile(r"[0-9a-f]{64}\Z")
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
TEST_ID = re.compile(r"[0-9a-f]{32}\Z")
COMMON = {"version", "scope", "test_id", "side", "source_sha", "tree_sha",
          "node_sha256", "relay_sha256", "platform", "phases", "actor", "project_digest"}
READY = {"status", "distinct_host_attested", "private_route_attested",
         "writer_refused", "initial_marker_count"}
SEND = {"status", "local_persisted", "send_count", "message_digest", "project_match"}
RECV = {"status", "recipient_count", "author_match", "message_digest", "project_match"}
PARENT = {"parent_digest", "parent_resolved_in_local_project"}
OFFLINE_SEND = SEND | {"recipient_stopped_before_send", "relay_ack_observed"}
OFFLINE_RECV = {"status", "stopped_before_send", "marker_absent_before_stop"}
RECOVERY_A = {"status", "sender_stopped_during_recovery", "durable_relay_restarted"}
RECOVERY_B = RECV | {"sender_stopped_during_recovery", "recovered_without_resend"}
CLEAN = {"status", "pin_unchanged", "pending_count", "remaining_children",
         "ports_released", "lab_removed", "prior_recipient_counts", "project_match"} | PARENT
PHASES = {
    "A": [READY, SEND, RECV | PARENT, OFFLINE_SEND, RECOVERY_A, CLEAN],
    "B": [READY, RECV, SEND | PARENT, OFFLINE_RECV, RECOVERY_B, CLEAN],
}
class Invalid(ValueError):
    pass

def reject(condition, label):
    if not condition:
        raise Invalid(label)

def exact_keys(obj, expected, label):
    reject(type(obj) is dict and set(obj) == expected, label)

def digest(value):
    return type(value) is str and HEX64.fullmatch(value) is not None

def strict_equal(value, expected):
    return type(value) is type(expected) and value == expected

def need(obj, fields, value, label):
    for field in fields:
        reject(strict_equal(obj[field], value), label + "." + field)

def validate_side(data, side, source, tree, node_hash, relay_hash, actor, project):
    exact_keys(data, COMMON, side + ".schema")
    reject(strict_equal(data["version"], 2), side + ".version")
    reject(data["scope"] in ("fixture", "runtime_claim"), side + ".scope")
    reject(data["side"] == side, side + ".side")
    reject(data["actor"] == actor, side + ".actor")
    reject(data["project_digest"] == project, side + ".project_digest")
    reject(type(data["test_id"]) is str and TEST_ID.fullmatch(data["test_id"]), side + ".test_id")
    reject(data["source_sha"] == source and data["tree_sha"] == tree, side + ".candidate")
    reject(data["node_sha256"] == node_hash and data["relay_sha256"] == relay_hash, side + ".artifact")
    reject(data["platform"] in ("linux-x86_64", "linux-aarch64", "windows-x86_64", "macos-x86_64", "macos-aarch64"), side + ".platform")
    phases = data["phases"]
    exact_keys(phases, {f"P{i}" for i in range(6)}, side + ".phases")
    for i, schema in enumerate(PHASES[side]):
        label = f"{side}.P{i}"
        p = phases[f"P{i}"]
        exact_keys(p, schema, label + ".schema")
        reject(p["status"] == "PASS", label + ".not_pass")
        if "message_digest" in schema:
            reject(digest(p["message_digest"]), label + ".message_digest")
        if "project_match" in schema:
            need(p, ["project_match"], True, label)
        if "parent_digest" in schema:
            reject(digest(p["parent_digest"]), label + ".parent_digest")
            need(p, ["parent_resolved_in_local_project"], True, label)
        if "local_persisted" in schema:
            need(p, ["local_persisted"], True, label)
            need(p, ["send_count"], 1, label)
        if "recipient_count" in schema:
            need(p, ["recipient_count"], 1, label)
            need(p, ["author_match"], True, label)
    p0, p3, p4, p5 = [phases[f"P{i}"] for i in (0, 3, 4, 5)]
    need(p0, ["distinct_host_attested", "private_route_attested", "writer_refused"], True, side + ".P0")
    need(p0, ["initial_marker_count"], 0, side + ".P0")
    if side == "A":
        need(p3, ["recipient_stopped_before_send", "relay_ack_observed"], True, side + ".P3")
        need(p4, ["sender_stopped_during_recovery", "durable_relay_restarted"], True, side + ".P4")
        expected_prior = {"P2"}
    else:
        need(p3, ["stopped_before_send", "marker_absent_before_stop"], True, side + ".P3")
        need(p4, ["sender_stopped_during_recovery", "recovered_without_resend"], True, side + ".P4")
        expected_prior = {"P1", "P3"}
    need(p5, ["pin_unchanged", "ports_released", "lab_removed"], True, side + ".P5")
    need(p5, ["pending_count", "remaining_children"], 0, side + ".P5")
    exact_keys(p5["prior_recipient_counts"], expected_prior, side + ".P5.prior_recipient_counts")
    need(p5["prior_recipient_counts"], expected_prior, 1, side + ".P5.prior_recipient_counts")
    return phases

def validate_pair(a, b, *, source, tree, node_a, relay_a, node_b, relay_b, actor_a, actor_b, project):
    reject(type(source) is str and HEX40.fullmatch(source), "expected.source")
    reject(type(tree) is str and HEX40.fullmatch(tree), "expected.tree")
    reject(all(digest(v) for v in (node_a, relay_a, node_b, relay_b)), "expected.artifact")
    reject({actor_a, actor_b} == {"WOMCloud", "Shiro"}, "expected.actor_mapping")
    reject(digest(project), "expected.project_digest")
    pa = validate_side(a, "A", source, tree, node_a, relay_a, actor_a, project)
    pb = validate_side(b, "B", source, tree, node_b, relay_b, actor_b, project)
    reject(a["test_id"] == b["test_id"], "pair.test_id")
    reject(a["scope"] == b["scope"], "pair.scope")
    ids = []
    for ap, bp in (("P1", "P1"), ("P2", "P2"), ("P3", "P4")):
        left, right = pa[ap]["message_digest"], pb[bp]["message_digest"]
        reject(left == right, "pair.digest." + ap)
        ids.append(left)
    reject(len(set(ids)) == 3, "pair.reused_message_digest")
    # P2 replies to the P1 message, resolved from each replica's own local ref_seq.
    for side, phases in (("A", pa), ("B", pb)):
        for phase in ("P2", "P5"):
            reject(phases[phase]["parent_digest"] == ids[0], side + "." + phase + ".parent_digest_not_p1")
    return {
        "consistency": "FIXTURE_CONSISTENT" if a["scope"] == "fixture" else "CONSISTENT_CLAIMS_NOT_RUNTIME_VERIFIED",
        "joined_message_count": 3, "parent_claims_consistent": True, "runtime_verified": False,
        "distinct_hosts_verified": False, "signed_receipt_verified": False,
        "release_approved": False,
    }

def no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        reject(key not in result, "duplicate_json_key")
        result[key] = value
    return result

def load(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(65537)
    reject(len(raw) <= 65536, "record_too_large")
    return json.loads(raw, object_pairs_hook=no_duplicate_keys)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("side_a")
    p.add_argument("side_b")
    for option in ("source", "tree", "node-a", "relay-a", "node-b", "relay-b", "actor-a", "actor-b", "project"):
        p.add_argument("--" + option, required=True)
    args = vars(p.parse_args())
    try:
        a, b = load(args.pop("side_a")), load(args.pop("side_b"))
        print(json.dumps(validate_pair(a, b, **args), sort_keys=True))
    except Invalid as e:
        print(json.dumps({"consistency": "REJECTED", "reason": str(e), "runtime_verified": False}))
        return 2
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps({"consistency": "REJECTED", "reason": "malformed_or_unreadable_record", "runtime_verified": False}))
        return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
