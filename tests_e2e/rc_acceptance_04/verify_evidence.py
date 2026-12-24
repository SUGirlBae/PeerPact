#!/usr/bin/env python3
"""Cross-check the two saved runs offline. No network and no test execution."""

import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "evidence/linux-wsl"
SOURCE = "13a7fb05de0a68be14d4c17b8e38f71402c8b7a8"
PIN = "c4e9a7f6e9aa77792368dffd264e79684ed92a61b3598df16e8914a1ce777329"
CASES = {
    "lost-peer-ack-warm",
    "lost-peer-ack",
    "lost-server-ack",
    "matrix",
    "durable-guards",
    "default-guards",
    "observer-new",
    "revoked-new",
    "uncommitted",
}


def check(ok, label):
    if not ok:
        raise SystemExit("FAIL " + label)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def checksums():
    expected = {}
    for line in (ROOT / "SHA256SUMS").read_text().splitlines():
        value, name = line.split("  ", 1)
        check(name not in expected and re.fullmatch("[0-9a-f]{64}", value), "checksum format")
        expected[name] = value
    actual = {
        path.relative_to(ROOT).as_posix(): sha(path)
        for path in ROOT.rglob("*")
        if path.is_file() and path != ROOT / "SHA256SUMS"
    }
    check(expected == actual, "evidence checksums or file set")
    check(sha(ROOT / "PP-QA04-SOURCE.json") == PIN, "inventory")
    return json.loads((ROOT / "PP-QA04-SOURCE.json").read_bytes())


def history(row, n):
    check(row["same_identities_and_pins"] is True, "pin continuity")
    check(row["ids_per_replica"] == row["matching_ack_rows"] == n, "history")
    check(row["pending_per_replica"] == row["duplicates"] == 0, "duplicate or pending")


def matrix(rows):
    delivered = [r for r in rows if "direction" in r]
    by_id = {r["message_id_sha256"]: r for r in delivered}
    check(len(by_id) == len(delivered) == 12, "unique IDs")
    check(
        all(
            r["board_exact_count"] == 1
            and r["sender_acked_at_present"]
            and r["recipient_receipt"] == "NOT_VERIFIED"
            for r in delivered
        ),
        "Board vs ACK",
    )
    replies = [r for r in delivered if r["direction"] == "B->A"]
    check(len({r["reply_to_sha256"] for r in replies}) == len(replies) == 3, "three replies")
    check(all(by_id[r["reply_to_sha256"]]["direction"] == "A->B" for r in replies), "reply target")
    check(rows[8]["repeat_response"] == "ok" and rows[8]["repeat_writes"] == 0, "repeat")
    before, delivery, proof = rows[16:19]
    check(
        before["message_id_sha256"] == delivery["message_id_sha256"] == proof["message_id_sha256"],
        "offline ID",
    )
    check(
        before["relay_http_status"] == 200
        and before["sender_acked_at_present"]
        and before["board_on_peer"] == 0,
        "relay before storage",
    )
    check(
        proof["receiver_stopped_during_relay_restart"]
        and proof["sender_stopped_until_delivery"]
        and proof["board_exact_count"] == 1,
        "durable mailbox",
    )
    check(
        rows[-2]["persisted_flows_per_replica"] == 12 and rows[-2]["reply_edges_per_replica"] == 3,
        "graph",
    )
    history(rows[-1], 12)
    return set(by_id)


def scenario(data):
    name, rows = data["case"], data["checks"]
    check(rows and all(r["status"] == "PASS" for r in rows), "individual steps")
    if name == "matrix":
        return matrix(rows)
    if name.startswith("lost-"):
        pending, cut = rows[4:6]
        ack = data["reconnect"]
        check(
            pending["board_exact_count"] == pending["mentions"] == 1
            and pending["sender_acked_at_present"] is False,
            "pending despite commit",
        )
        check(cut["both_restarted"] == (name != "lost-peer-ack-warm"), "restart mode")
        check(
            ack["outbox_acked_at_present"]
            and ack["same_frame_observations"] > 0
            and ack["inbound_commit_records"] == ack["board_exact_count"] == 1,
            "retry",
        )
        check(
            cut["matching_events_before_reconnect"] == ack["matching_events_after_reconnect"] <= 1,
            "extra event",
        )
        if name == "lost-server-ack":
            check(200 in ack["relay_http_statuses"] and ack["retry_writes"] is None, "relay ACK")
        else:
            check(
                "ok" in ack["peer_replies"]
                and ack["retry_writes"] == 0
                and pending["peer_reported_writes"] == 1,
                "peer ACK",
            )
        history(rows[-1], 1)
    elif name.endswith("-guards"):
        scope, revoke = (
            ("not_paired", "not_paired")
            if name == "durable-guards"
            else ("consent_required", "peer_revoked")
        )
        tests = [r for r in rows if "response" in r]
        codes = ["ok", "hash_mismatch", "hash_mismatch", "ok", scope, "consent_required", revoke]
        check([r["response"] for r in tests] == codes, "refusal codes")
        check(
            all(
                r["ack"] == (r["response"] == "ok")
                and r["pins_unchanged"]
                and r["sender_ack_unchanged"]
                and r["mentions"] == r["commit_records"] == r["board_exact_count"] == 1
                for r in tests
            ),
            "guard results",
        )
    else:
        end = rows[-1]
        check(
            end["sender_acked_at_present"] is False
            and end["pins_unchanged"]
            and end["mentions"] == end["commit_records"] == end["board_exact_count"] == 0,
            "false positive",
        )
        if name == "uncommitted":
            check(
                len(end["peer_replies"]) >= 2 and set(end["peer_replies"]) == {"hash_mismatch"},
                "aborted write",
            )
        else:
            expected = "not_paired" if name == "revoked-new" else "consent_required"
            check(end["first_response"] == expected, "new Board refusal")
    return {r["message_id_sha256"] for r in rows if "message_id_sha256" in r}


def main():
    inventory = checksums()
    seen = set()
    for run in ("first", "repeat"):
        paths = sorted((ROOT / run).glob("*.json"))
        check({path.stem for path in paths} == CASES, "suite completeness")
        for path in paths:
            result = json.loads(path.read_bytes())
            pkg = result["package"]
            check(
                pkg["commit"] == inventory["commit"] == SOURCE
                and pkg["kind"] == inventory["kind"] == "source-candidate"
                and pkg["manifest_sha256"] == PIN,
                "source identity",
            )
            for artifact in ("node", "relay", "wake_wait"):
                check(
                    pkg["artifact_sha256"][artifact] == inventory[artifact]["sha256"]
                    and pkg["bytes"][artifact] == inventory[artifact]["size"],
                    "artifact identity",
                )
            check(
                result["case"] == path.stem
                and result["status"] == result["cleanup"] == "PASS"
                and result["children_stopped"]
                and result["relay_storage"] == "durable",
                "lab outcome",
            )
            check(
                result["model_invoked"] is False
                and result["wake_wait_live"] == "NOT_RUN_NO_APPROVAL"
                and result["direct_wake"]
                == {"enabled": False, "grants_across_both": 0, "projections_across_both": 0}
                and result["release_approval"] == "BLOCKED",
                "scope",
            )
            ids = scenario(result)
            check(ids and ids.isdisjoint(seen), "reused test data")
            seen.update(ids)
            print(run, path.stem, "PASS", "first-probe", result["first_probe_reliability"])
    print("PASS checksums, artifact pins and independent case IDs")


if __name__ == "__main__":
    main()
