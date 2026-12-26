"""Protect the distinction between setup, transport and data persistence results."""

import copy
import unittest
from unittest.mock import patch

from verify_evidence import (
    EVIDENCE,
    check_authority,
    check_focus,
    check_m53,
    check_m53_recording,
    load,
)

M53 = EVIDENCE.parent / "m53_b17bf97" / "first"


class M53EvidenceTests(unittest.TestCase):
    def test_focused_cli_failure_is_a_failed_run_not_a_broken_recording(self):
        # Exercise the readiness panic shape without changing a historical file.
        report = load(M53 / "bound_auth_cli.json")
        report.update(
            status="FAIL",
            exit=101,
            tests={"cli_one_writer_per_replica_even_on_different_ports": "FAILED"},
            failure_locations=["crates/peerpact-node/tests/bound_auth_cli.rs:132:13"],
        )
        preflight = load(M53 / "preflight.json")
        preflight["groups"]["bound_auth_cli"] = preflight["status"] = "FAIL"

        def altered(path):
            if path.name == "bound_auth_cli.json":
                return report
            if path.name == "preflight.json":
                return preflight
            return load(path)

        inv = load(M53 / "QA05-BUILD.json")
        with patch("verify_evidence.load", side_effect=altered):
            self.assertEqual(check_focus(M53, inv, False), "FAIL")
            with self.assertRaises(RuntimeError):
                check_focus(M53, inv, False, published=True)
            for edit in (
                {"exit": 0},
                {"exit": -9},
                {"filtered": -1},
                {"filtered": True},
                {"exception": "TimeoutExpired"},
                {"cleanup": "FAIL"},
                {"sha256": "bad"},
                {"tests": {"unrelated": "FAILED"}},
                {"tests": dict.fromkeys(report["tests"], "ok")},
                {"failure_locations": []},
            ):
                with (
                    self.subTest(edit=edit),
                    patch.dict(report, edit),
                    self.assertRaises(RuntimeError),
                ):
                    check_focus(M53, inv, False)
            with patch.dict(preflight, status="PASS"), self.assertRaises(RuntimeError):
                check_focus(M53, inv, False)
            with (
                patch.dict(preflight["groups"], bound_auth_cli="PASS"),
                self.assertRaises(RuntimeError),
            ):
                check_focus(M53, inv, False)

    def test_both_cli_selections_must_describe_the_same_test_inventory(self):
        from verify_evidence import check_selected

        def altered(path):
            report = load(path)
            if path.name == "bound_auth_cli.json":
                report["filtered"] = writer
            if path.name == "v2_cli.tests.json":
                report["filtered"] = board
            return report

        for writer, board in ((0, 1), (2, 1), (True, 1), (1, True), (0, 0)):
            with (
                self.subTest(writer=writer, board=board),
                patch("verify_evidence.load", side_effect=altered),
                self.assertRaises(RuntimeError),
            ):
                check_selected(M53, True)
        # A new test in the executable need not be part of the reviewed selection.
        writer = board = 2
        with patch("verify_evidence.load", side_effect=altered):
            self.assertEqual(check_selected(M53, True)["v2_cli"], "PASS")

    def test_replay_requires_expected_source_and_all_requested_groups(self):
        from verify_evidence import check_replay_scope

        # Only exercise the scope check here. The historical run has no probe traces.
        summary = load(M53 / "summary.json")
        expected = (summary["source"]["commit"], summary["source"]["tree"])
        check_replay_scope(summary, expected)
        for wrong in (("f" * 40, expected[1]), (expected[0], "f" * 40)):
            with self.subTest(wrong=wrong), self.assertRaises(RuntimeError):
                check_replay_scope(summary, wrong)
        for group in ("extensions", "rust", "m53_local"):
            for name in summary[group]:
                incomplete = copy.deepcopy(summary)
                del incomplete[group][name]
                with self.subTest(group=group, name=name), self.assertRaises(RuntimeError):
                    check_replay_scope(incomplete, expected)
        del summary["m53_local"]
        with self.assertRaises(RuntimeError):
            check_replay_scope(summary, expected)

    def test_corrupt_pin_count_is_not_credited(self):
        report = load(M53 / "authority-probe.json")
        row = report["samples"][0]["concurrent"]
        row["accepted"] += 1
        with self.assertRaises(RuntimeError):
            check_authority(report)

    def test_false_acceptance_of_pin_errors(self):
        report = load(M53 / "authority-probe.json")
        report["status"] = "PASS"
        with self.assertRaises(RuntimeError):
            check_authority(report)

    def test_clean_reproduction_is_allowed(self):
        report = load(M53 / "authority-probe.json")
        for sample in report["samples"]:
            sample["concurrent"] = copy.deepcopy(sample["sequential"])
        report["status"] = "PASS"
        self.assertEqual(check_authority(report), "PASS")
        report["samples"][0]["concurrent"]["inconsistent_after_reopen"] = 1
        with self.assertRaises(RuntimeError):
            check_authority(report)

    def test_five_extra_results_are_tied_to_their_test_executables(self):
        def altered(path):
            result = load(path)
            if path.name == "m53-graph.json":
                result["sha256"] = "a" * 64
            return result

        with patch("verify_evidence.load", side_effect=altered), self.assertRaises(RuntimeError):
            check_m53(M53)

    def test_do_not_substitute_recheck_for_failed_authority_setup(self):
        def altered(path):
            if path == M53 / "membership/p2p-clock_rollback.json":
                return load(M53 / "recheck/membership/p2p-clock_rollback.json")
            return load(path)

        with patch("verify_evidence.load", side_effect=altered), self.assertRaises(RuntimeError):
            check_m53_recording(M53)

    def test_observer_trace_cannot_hide_hash_mismatch(self):
        def altered(path):
            data = load(path)
            if path == M53 / "graph-transport.json":
                data["graph_progress"][0][0]["reporters"]["A"]["to_c_direct"]["hash_mismatch"] = 1
            return data

        with patch("verify_evidence.load", side_effect=altered), self.assertRaises(RuntimeError):
            check_m53_recording(M53)
