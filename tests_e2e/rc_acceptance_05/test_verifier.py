"""Reject contradictory QA observations even if a checksum list were regenerated."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from source_gate import RECORDINGS, recorded_selection, select, M1, M1_TREE

from evidence_checks import check_case, check_graph, check_guard, check_guards, check_process
from evidence_checks import check_recorded_scope
from membership import REQUIRED
from pairs import GRAPH, MEMBER
from publish_scan import safe_keys
from verify_evidence import EVIDENCE, PUBLISHED, check_store, checksum_files, load

ROOT = EVIDENCE.parent / "m2" / "first"


def recording(key):
    return load(ROOT / (key + ".json"))


class RecordedEvidence(unittest.TestCase):
    def test_reproduction_rejects_unpublished_or_modified_pins(self):
        with patch("source_gate.git") as git:
            for commit, tree in (
                (M1, M1_TREE),
                ("a" * 40, "b" * 40),
                (PUBLISHED["m2"][0], "0" * 40),
            ):
                with self.assertRaises(RuntimeError):
                    recorded_selection(Path("."), commit, tree)
            git.assert_not_called()
            for commit, (tree, _) in RECORDINGS.items():
                git.return_value = "b" * 40
                with self.assertRaises(RuntimeError):
                    recorded_selection(Path("."), commit, tree)
                git.side_effect = ["f" * 40, "a" * 40]
                with self.assertRaises(RuntimeError):
                    select(Path("."), commit, tree, full=True)
                git.side_effect = None

    def test_failed_coverage_cannot_be_filled_from_a_different_source(self):
        row = recording("matrix")
        row["package"]["source"]["tree"] = PUBLISHED["integration"][1]
        with self.assertRaises(RuntimeError):
            check_process(row, "matrix", recording("QA05-BUILD"), PUBLISHED["m2"][2])

    def test_checksum_tamper_and_omission(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            row = d / "result.json"
            row.write_bytes(b"{}")
            (d / "SHA256SUMS").write_text(
                hashlib.sha256(row.read_bytes()).hexdigest() + "  result.json\n"
            )
            self.assertEqual(checksum_files(d), 1)
            row.write_bytes(b"[]")
            with self.assertRaises(RuntimeError):
                checksum_files(d)
            row.write_bytes(b"{}")
            (d / "extra.txt").write_text("unexpected")
            with self.assertRaises(RuntimeError):
                checksum_files(d)

    def test_process_cleanup_and_binary_binding(self):
        inventory = recording("QA05-BUILD")
        for key, value in (
            ("children_remaining", 1),
            ("wake_wait_live", "PASS"),
            ("model_invoked", True),
            ("signed_recipient_receipt", "PASS"),
            ("first_probe_reliability", "FAIL"),
        ):
            row = recording("matrix")
            row[key] = value
            with self.assertRaises(RuntimeError):
                check_process(row, "matrix", inventory, PUBLISHED["m2"][2])
        row = recording("matrix")
        row["package"]["artifact_sha256"]["node"] = "a" * 64
        with self.assertRaises(RuntimeError):
            check_process(row, "matrix", inventory, PUBLISHED["m2"][2])

    def test_hash_mismatch_is_not_an_ack(self):
        for key in ("durable-guards", "default-guards"):
            row = recording(key)
            next(r for r in row["checks"] if r.get("response") == "hash_mismatch")["ack"] = True
            with self.assertRaises(RuntimeError):
                check_case(row, True)
        row = recording("uncommitted")
        row["checks"][-1]["sender_acked_at_present"] = True
        with self.assertRaises(RuntimeError):
            check_case(row, True)

    def test_lost_ack_or_duplicate_mention(self):
        for k, v in (
            ("outbox_acked_at_present", False),
            ("board_exact_count", 2),
            ("matching_events_after_reconnect", 2),
        ):
            row = recording("lost-peer-ack-warm")
            row["reconnect"][k] = v
            with self.assertRaises(RuntimeError):
                check_case(row, True)
        row = recording("lost-server-ack")
        row["reconnect"]["relay_http_statuses"] = [200]
        with self.assertRaises(RuntimeError):
            check_case(row, True)

    def test_wrong_parent_or_relay_custody(self):
        row = recording("matrix")
        next(r for r in row["checks"] if r.get("reply_to_sha256"))["reply_to_sha256"] = "f" * 64
        with self.assertRaises(RuntimeError):
            check_case(row, True)
        row = recording("matrix")
        next(r for r in row["checks"] if r["check"] == "server disk persistence")[
            "message_id_sha256"
        ] = "f" * 64
        with self.assertRaises(RuntimeError):
            check_case(row, True)

    def test_observer_leak_or_duplicate(self):
        for k, n in (
            ("observer_board_rows", 1),
            ("unpaired_rows", 1),
            ("wrong_scope_edges", 1),
            ("observer_wakes", 1),
            ("observed_flows", 3),
        ):
            row = recording(GRAPH)
            row["checks"][-1][k] = n
            with self.assertRaises(RuntimeError):
                check_graph(row)

    def test_membership_failure_cannot_be_relabelled_or_erased(self):
        records = [recording(f"recheck/membership/{r}-{g}") for r, g in sorted(REQUIRED)]
        summary = recording("recheck/" + MEMBER)
        self.assertEqual(check_guards(records, summary, frozen=True), 14)
        with self.assertRaises(RuntimeError):
            check_guards(records[:-1], summary, frozen=True)
        for field, value in (
            ("status", "PASS"),
            ("persisted_denied_rows", 0),
            ("denied_wake_projections", 1),
        ):
            row = recording("recheck/membership/relay-expired")
            row[field] = value
            with self.assertRaises(RuntimeError):
                check_guard(row, frozen=True)
        row = recording("recheck/membership/p2p-left")
        row["steps"][2]["peer_ack"] = True
        with self.assertRaises(RuntimeError):
            check_guard(row, frozen=True)

    def test_denied_id_did_not_match_after_restart(self):
        row = recording("recheck/membership/p2p-expired")
        row["steps"][-1]["same_local_ids"] = False
        with self.assertRaises(RuntimeError):
            check_guard(row, frozen=True)

    def test_historical_store_failure_not_removed(self):
        row = recording("store-probe")
        row["checks"]["stale_snapshot"]["status"] = "PASS"
        with self.assertRaises(RuntimeError):
            check_store(row, True)

    def test_partial_restore_fix_cannot_erase_scope_error(self):
        path = EVIDENCE.parent / "integration" / "first" / "store-probe.json"
        checks = load(path)["checks"]
        check_recorded_scope(checks)
        checks["dotted_lower"]["unrelated_high_seq_after"] = 1
        with self.assertRaises(RuntimeError):
            check_recorded_scope(checks)

    def test_matched_experiment_requires_correct_build(self):
        inv = recording("QA05-BUILD")
        case = load(EVIDENCE.parent / "observer_comparison" / "integration" / "poll.json")
        with self.assertRaises(RuntimeError):
            check_process(case, GRAPH, inv, PUBLISHED["m2"][2])

    def test_private_fields_rejected_recursively(self):
        for key in ("body", "native_session_id", "control_token", "msg_id", "signing_key"):
            self.assertFalse(safe_keys({"levels": [{key: None}]}))


if __name__ == "__main__":
    unittest.main()
