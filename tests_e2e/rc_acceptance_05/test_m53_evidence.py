"""Protect the distinction between setup, transport and data persistence results."""

import copy
import unittest
from unittest.mock import patch

from verify_evidence import EVIDENCE, check_authority, check_m53, check_m53_recording, load

M53 = EVIDENCE.parent / "m53_b17bf97" / "first"


class M53EvidenceTests(unittest.TestCase):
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
