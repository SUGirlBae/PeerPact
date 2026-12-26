"""Offline checks over desensitized lab observations. No process or network activity."""

from __future__ import annotations

from membership import DURATIONS, REQUIRED, summarize
from membership_lab import STATES
from pairs import GRAPH, MEMBER, PROBE, first_probe
from rust_checks import require
from source_gate import SHA

ARTIFACTS = ("node", "relay", "wake_wait")
DENIALS = {"consent_required", "not_paired", "peer_revoked"}


def check_process(row, case, inv, inventory_sha):
    require(
        row["case"] == case
        and row["scope"] == "linux-loopback-disposable-processes"
        and row["status"] in ("FAIL", "PASS")
        and row["cleanup"] == "PASS"
        and row["children_stopped"] is True
        and row["children_remaining"] == 0
        and row["model_invoked"] is False
        and row["relay_storage"] == "durable"
        and row["two_machine"] == row["wake_wait_live"] == "NOT_RUN"
        and row["signed_recipient_receipt"] == "NOT_VERIFIED",
        "lab boundary or cleanup",
    )
    if "probe_trace" in row:
        require(case == PROBE and not row.get("change_to"), "unexpected probe diagnostics")
    package = row["package"]
    require(
        package["manifest_sha256"] == inventory_sha
        and all(package[k] == inv[k] for k in ("os", "arch", "kind", "source"))
        and package["artifact_sha256"] == {k: inv[k]["sha256"] for k in ARTIFACTS}
        and package["bytes"] == {k: inv[k]["size"] for k in ARTIFACTS}
        and len(package["wake_static_markers"]) == 5
        and all(v is True for v in package["wake_static_markers"].values()),
        "lab package mismatch",
    )
    if case != GRAPH:
        require(first_probe(row) == row["first_probe_reliability"], "probe result drift")
        phases = [r for r in row["checks"] if isinstance(r.get("attempts"), dict)]
        if "probe_failure" not in row:
            anomalies = [
                (r["check"].split()[0], side, code)
                for r in phases
                for side in "AB"
                for code in r["attempts"][side]
                if code != 200
            ]
            require(
                anomalies == [(a["phase"], a["side"], a["status"]) for a in row["probe_anomalies"]],
                "probe history mismatch",
            )
    if row["status"] == "PASS":
        require(
            "exception" not in row
            and row["checks"]
            and all(c["status"] == "PASS" for c in row["checks"])
            and row["direct_wake"] == {"enabled": False, "grants": 0, "projections": 0}
            and (case == GRAPH or first_probe(row) == "PASS"),
            "false process pass",
        )


def one(checks, name):
    (entry,) = [r for r in checks if r["check"] == name]
    return entry


def delivery(d):
    require(
        SHA.fullmatch(d["message_id_sha256"])
        and SHA.fullmatch(d["frame_sha256"])
        and d["board_exact_count"] == 1
        and d["recipient_receipt"] == "NOT_VERIFIED"
        and d["transport"] == {"direct": "peer_ack", "server": "relay_accepted"}[d["route"]]
        and d["sender_acked_at_present"] is True,
        "missing delivery proof",
    )


def persistence(d, count):
    require(
        d["ids_per_replica"] == d["matching_ack_rows"] == count
        and d["duplicates"] == d["pending_per_replica"] == 0
        and d["same_identities_and_pins"] is True,
        "post-restart loss or duplicate",
    )


def check_loss(row, frozen):
    checks = row["checks"]
    server = row["case"] == "lost-server-ack"
    warm = row["case"] == "lost-peer-ack-warm"
    (pending,) = [x for x in checks if "message_id_sha256" in x]
    (before,) = [x for x in checks if "both_restarted" in x]
    retry = row["reconnect"]
    require(
        pending["sender_acked_at_present"] is False
        and pending["mentions"] == 1
        and pending["route"] == ("server" if server else "direct")
        and SHA.fullmatch(pending["message_id_sha256"])
        and SHA.fullmatch(pending["frame_sha256"])
        and before["both_restarted"] is not warm
        and before["matching_events_before_reconnect"] == retry["matching_events_after_reconnect"]
        and retry["outbox_acked_at_present"] is True
        and retry["board_exact_count"]
        == pending["board_exact_count"]
        == retry["inbound_commit_records"]
        == 1
        and retry["same_frame_observations"] >= 1,
        "lost ACK observations incomplete",
    )
    if server:
        codes = retry["relay_http_statuses"]
        require(
            not retry["peer_replies"]
            and codes[-1] == 200
            and all(c in (409, 200) for c in codes)
            and (not frozen or codes == [409, 200] and retry["same_frame_observations"] == 2),
            "missing relay replay evidence",
        )
    else:
        require(
            not retry["relay_http_statuses"]
            and retry["peer_replies"]
            and set(retry["peer_replies"]) == {"ok"}
            and retry["retry_writes"] == 0
            and pending["peer_reported_writes"] == 1,
            "unexpected direct replay write",
        )
    persistence(checks[-1], 1)


def check_matrix(checks):
    sent = [r for r in checks if "direction" in r]
    require(
        len(sent) == len({r["message_id_sha256"] for r in sent}) == 12,
        "ID collision or omitted row",
    )
    reply_indices = {3, 6, 10}
    for i, d in enumerate(sent):
        delivery(d)
        require(d["route"] == ("server" if i in (5, 6, 7, 9) else "direct"), "wrong route")
        if i in reply_indices:
            require(
                d["direction"] == "B->A"
                and d["reply_to_sha256"] == sent[i - 1]["message_id_sha256"],
                "reply correlation failed",
            )
        else:
            require(
                d["direction"] == "A->B" and d.get("reply_to_sha256") is None, "unexpected parent"
            )
    custody = one(checks, "server ACK observed before recipient Board storage")
    disk = one(checks, "server disk persistence")
    require(
        custody["board_on_peer"] == 0
        and custody["relay_http_status"] == 200
        and custody["sender_acked_at_present"] is True
        and disk["board_exact_count"] == 1
        and disk["sender_stopped_until_delivery"] is True
        and disk["receiver_stopped_during_relay_restart"] is True,
        "relay custody and storage conflated",
    )
    require(
        one(checks, "peerpact_wait selected only B mention at timeout zero")["model_calls"] == 0,
        "targeted mention boundary",
    )
    duplicate = one(checks, "one repeated sealed frame, one Board row and one addressed event")
    require(
        duplicate["message_id_sha256"] == sent[2]["message_id_sha256"]
        and custody["message_id_sha256"]
        == disk["message_id_sha256"]
        == sent[5]["message_id_sha256"],
        "custody, disk or exact repeat used a different ID",
    )
    require(
        duplicate["repeat_writes"] == 0 and duplicate["repeat_response"] == "ok", "duplicate write"
    )
    offline = [r for r in checks if "same_frame" in r]
    require(
        len(offline) == 4
        and all(
            r["pending"] is r["same_frame"] is True and r["board_on_peer"] == 0 for r in offline
        ),
        "outage data missing",
    )
    persistence(one(checks, "two-node restart retained conversation and pins"), 4)
    persistence(checks[-1], 12)


def check_case(row, frozen):
    case = row["case"]
    checks = row["checks"]
    if case.startswith("lost-"):
        check_loss(row, frozen)
    elif case == "matrix":
        check_matrix(checks)
    elif case in ("default-guards", "durable-guards"):
        delivery(one(checks, "authorized Board delivery before controls"))
        controls = [r for r in checks if "ack" in r]
        require(len(controls) == 7, "missing guards")
        for i, d in enumerate(controls):
            ack = i in (0, 3)
            require(
                d["ack"] is ack
                and d["pins_unchanged"] is d["sender_ack_unchanged"] is True
                and d["mentions"] == d["commit_records"] == d["board_exact_count"] == 1
                and d["exact_frame"] is (i not in (1, 2))
                and d["response"]
                in ({"ok"} if ack else {"hash_mismatch"} if i in (1, 2) else DENIALS),
                "unauthorized replay or false ACK",
            )
    else:
        d = checks[-1]
        require(
            d["pins_unchanged"] is True
            and d["sender_acked_at_present"] is False
            and d["board_exact_count"] == d["commit_records"] == d["mentions"] == 0,
            "negative control persisted or acknowledged",
        )
        if case == "uncommitted":
            require(
                len(d["peer_replies"]) >= 2 and set(d["peer_replies"]) == {"hash_mismatch"},
                "uncommitted frame acknowledged",
            )
        else:
            require(
                d["state"] == case.removesuffix("-new") and d["first_response"] in DENIALS,
                "new post not denied",
            )


def check_graph(row):
    scope, msg, reply, after = row["checks"]
    require(
        scope["check"] == "three V2-bound collaborators, unpaired D and wrong project denied"
        and msg["direction"] == "A-B"
        and reply["direction"] == "B-A"
        and msg["reply_to_sha256"] is None
        and reply["reply_to_sha256"] == msg["id_sha256"]
        and msg["id_sha256"] != reply["id_sha256"]
        and all(
            SHA.fullmatch(r["id_sha256"]) and r["sender_rows"] == r["recipient_rows"] == 1
            for r in (msg, reply)
        ),
        "graph reply divergence",
    )
    require(
        after["observed_edges"] == after["observed_flows"] == 2
        and after["durable_phase_rows"] == 4
        and after["observer_board_rows"]
        == after["observer_wakes"]
        == after["unpaired_rows"]
        == after["wrong_scope_edges"]
        == 0
        and after["pins_preserved"] is after["withdrawal_hides_history"] is True,
        "observer scope or restart evidence drift",
    )


def check_guard(row, *, legacy=False, frozen=False):
    route, guard = row["route"], row["guard"]
    require(
        (route, guard) in REQUIRED
        and row["fixture_exit"] == 0
        and SHA.fullmatch(row["helper_sha256"])
        and row["case"] == MEMBER
        and row["active_control"] is row["inbound_denied"] is row["restart_denied"] is True,
        "incomplete guard trial",
    )
    delivery(one(row["checks"], "active member control"))
    grants, b, probe, a, *remaining = row["steps"]
    require(
        grants == {"phase": "grants", "both_replicas": list(DURATIONS)}
        and all(
            s
            == {
                "phase": "policy",
                "side": side,
                "observed": STATES[guard],
                "can_communicate": False,
            }
            for side, s in zip("AB", (a, b), strict=True)
        ),
        "incorrect policy or term",
    )
    relay = route == "relay"
    counts = probe["rejection_delta"]
    require(
        probe["phase"] == "inbound"
        and SHA.fullmatch(probe["id_sha256"])
        and probe["peer_ack"] is False
        and probe["relay_accepted"] is relay
        and probe["sender_transport_acked"] is relay
        and probe["events"]
        == probe["mentions"]
        == probe["commit_rows"]
        == probe["recipient_rows"]
        == 0
        and counts["recipient_board_persisted"] == 0,
        "false recipient acceptance",
    )
    if relay:
        require(
            probe["direct_attempts"] == 0
            and not probe["peer_replies"]
            and counts["permanent_rejected"] + counts["transient_deferred"] >= 1,
            "no relay rejection",
        )
    else:
        require(
            probe["direct_attempts"] > 0
            and probe["peer_replies"]
            and set(probe["peer_replies"]) <= DENIALS,
            "no direct denial",
        )
    phases = ["synced"] if legacy else ["synced_live", "synced_restart"]
    expected = [(ph, side) for ph in phases for side in "AB"]
    require(len(remaining) == (2 if legacy else 8), "missing synced checks")
    failed = 0
    for i, (ph, side) in enumerate(expected):
        d = remaining[i]
        require(
            (d["phase"], d["side"]) == (ph, side)
            and d["result"] in DENIALS
            and d["denied"] is True
            and d["recipient_rows"] == d["new_outbox_rows"] == d["new_transport_acks"] == 0
            and d["new_frame_on_link"] is False,
            "incorrect denial, remote write or ACK",
        )
        n = d["local_rows"]
        if frozen:
            expected_write = guard != "clock_rollback" and (
                side == "A" or (guard == "expired" and ph == "synced_live")
            )
            require(n == int(expected_write), "observed local denial changed")
        require(n in (0, 1) and d["clean_denial"] is (n == 0), "incorrect sender classification")
        failed += n
        if not legacy:
            reopened = remaining[i + 4]
            require(
                d["sequence_delta"] == n == len(d["exact_local_ids"])
                and d["exact_remote_ids"] == []
                and all(SHA.fullmatch(h) for h in d["exact_local_ids"])
                and reopened
                == {
                    "phase": "reopened",
                    "source_phase": ph,
                    "side": side,
                    "same_local_ids": True,
                    "same_remote_ids": True,
                    "persisted_on_sender": n,
                    "persisted_on_recipient": 0,
                },
                "reopen did not preserve exact denied ID or sequence delta",
            )
    if not legacy:
        require(
            row["pins_preserved"] is True
            and row["denied_wake_projections"] == row["denied_inbound_rows_after_reopen"] == 0
            and row["persisted_denied_rows"] == failed
            and row["synced_live_clean"] is all(r["clean_denial"] for r in remaining[:2])
            and row["synced_restart_clean"] is all(r["clean_denial"] for r in remaining[2:4]),
            "unconfirmed persistence",
        )
    require(
        row.get("sender_denied", False) is (failed == 0)
        and ("observation" in row) == (failed == 0)
        and row["status"] == ("FAIL" if failed or first_probe(row) != "PASS" else "PASS"),
        "false guard verdict",
    )
    if not failed:
        obs = row["observation"]
        require(
            (obs["route"], obs["guard"]) == (route, guard)
            and obs["relay_transport_ack"] is relay
            and obs["sender_delivery_ack"] is obs["recipient_commit"] is False
            and obs["wakes"] == obs["board_inserts"] == 0,
            "false guard observation",
        )
    return failed


def check_guards(reports, summary, *, legacy=False, frozen=False):
    require(
        len({r["helper_sha256"] for r in reports}) == 1 and summarize(reports) == summary,
        "membership summary mismatch",
    )
    total = sum(check_guard(r, legacy=legacy, frozen=frozen) for r in reports)
    ids = [h for r in reports for s in r["steps"] for h in s.get("exact_local_ids", [])]
    require(len(ids) == len(set(ids)) and (legacy or len(ids) == total), "denied ID collision")
    if frozen:
        require(
            total == (6 if legacy else 14)
            and summary["sender_denied"] == 2
            and summary["active_controls"]
            == summary["inbound_denied"]
            == summary["restart_denied"]
            == 8,
            "published guard failures omitted",
        )
    return total


def check_recorded_scope(checks):
    """The two destination sequence controls have different outcomes."""
    require(
        checks["stale_snapshot"]["status"] == "PASS"
        and checks["stale_snapshot"]["restore_accepted"] is True,
        "stale snapshot result changed",
    )
    for key, before, after in (("dotted_sibling", 7, 7), ("dotted_lower", 1, 3)):
        item = checks[key]
        require(
            item["status"] == "FAIL"
            and item["foreign_counters"] == 1
            and item["exported_counters"] == 2
            and item["scope_only"] is False
            and item["unrelated_high_seq_before"] == before
            and item["unrelated_high_seq_after"] == after
            and item["backup_verified"] is item["restore_accepted"] is True
            and item["local_canaries_absent"] is item["private_destination_intact"] is True,
            "recorded dotted-project failure omitted",
        )


def check_recorded_integration(folder, load):
    """Freeze the published measurements, never use expected failures for a fresh run."""
    check_recorded_scope(load(folder / "store-probe.json")["checks"])
    ids = set()
    for group in ("", "recheck"):
        root = folder / group
        stats = load(root / (MEMBER + ".json"))
        require(
            stats["active_controls"] == stats["inbound_denied"] == stats["restart_denied"] == 7
            and stats["sender_denied"] == 1,
            "incorrect partial membership denominator",
        )
        for route, guard in sorted(REQUIRED):
            r = load(root / "membership" / f"{route}-{guard}.json")
            if (route, guard) == ("p2p", "clock_rollback"):
                require(
                    r["status"] == "FAIL"
                    and not r["steps"]
                    and r["active_control"] is False
                    and r["fixture_exit"] == 0,
                    "setup incorrectly credited",
                )
                if group:
                    require(
                        r["control_http_status"] == 500
                        and "membership_lab.py#84" in r["locations"],
                        "authority setup error omitted",
                    )
                else:
                    require(
                        r["exception"] == "TimeoutError"
                        and "membership_lab.py#50" in r["locations"],
                        "startup timeout omitted",
                    )
                continue
            check_guard(r, frozen=True)
            for step in r["steps"]:
                for value in step.get("exact_local_ids", []):
                    require(value not in ids, "duplicate ID across cohorts")
                    ids.add(value)
    require(len(ids) == 28, "wrong number of denied rows across independent trials")
    probes = load(folder / "clock-probes" / "summary.json")
    require(
        probes["status"] == "PASS" and probes["observed_clock_guards"] == 3,
        "clock control coverage lost",
    )
    baseline = load(folder / (GRAPH + ".json"))
    require(
        baseline["status"] == "FAIL"
        and "graph_lab.py#251" in baseline["locations"]
        and len(baseline["checks"]) == 2,
        "untraced graph failure omitted",
    )
    for i, phases in enumerate(((0, 1), (0, 0), (0, 0)), 1):
        entry = load(folder / "recheck" / f"graph-{i:02}.json")
        sample = entry["graph_progress"][0][-1]
        require(
            entry["status"] == "FAIL"
            and len(entry["checks"]) == 2
            and len(entry["graph_progress"]) == 1
            and (sample["sender_phases"], sample["recipient_phases"]) == phases
            and sample["observer_board_rows"] == sample["observer_wakes"] == 0
            and not sample["api_complete"],
            "graph timeout or phase coverage drift",
        )
    trace = load(folder / "graph-transport.json")
    last = trace["graph_progress"][0][-1]
    require(
        trace["status"] == "FAIL"
        and last["reporters"]["A"]["to_c_direct"] == {"hash_mismatch": 37}
        and last["reporters"]["A"]["waiting_to_c"] == 1
        and last["reporters"]["B"]["to_c_direct"] == {"ok": 1}
        and last["reporters"]["B"]["waiting_to_c"] == 0
        and last["sender_phases"] == 0
        and last["recipient_phases"] == 1,
        "direct reporter observations missing",
    )
