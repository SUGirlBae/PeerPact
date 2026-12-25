"""Offline harness checks. All identities and responses below are inert contract data."""

from __future__ import annotations

import asyncio
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import full
from gates import Gate, digest
from graph_lab import META, observed
from lab import Failure, environment, no_duplicate_fields, stage
from membership import REQUIRED, assess, pending
from pairs import CASES, PROBE, distribution, execute, first_probe
from rust_checks import M1 as FOCUSED
from rust_checks import artifacts, selected
from source_gate import M1, M1_PIN, M1_TREE, WAIT, classify, select, unpack, validate
from writer import clean_refusal


class SourceTests(unittest.TestCase):
    def test_m1_recognized_only_at_exact_tree(self):
        self.assertIsNone(classify(M1, M1_TREE, []))
        with self.assertRaises(RuntimeError):
            classify(M1, "a" * 40, [])
        validate(M1_PIN)

    def test_no_cargo_or_lab_on_m1(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch("source_gate.git", side_effect=[M1, M1_TREE, "", ""]),
            patch("full.create_archive") as archive,
            patch("full.compile_target") as build,
            patch("full.execute") as lab,
        ):
            dest = Path(d) / "out"
            with self.assertRaisesRegex(RuntimeError, WAIT):
                full.run_full(Path(d), M1, M1_TREE, dest)
            self.assertFalse(dest.exists())
            archive.assert_not_called()
            build.assert_not_called()
            lab.assert_not_called()

    def test_all_lab_cases_require_post_m2_inventory(self):
        for case in (*CASES, PROBE, "three-node-graph-isolation"):
            with self.subTest(case=case), self.assertRaisesRegex(RuntimeError, WAIT):
                asyncio.run(execute(case, None, None, M1_PIN))

    def test_drift_and_missing_pins(self):
        for key in M1_PIN:
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                validate({k: v for k, v in M1_PIN.items() if k != key})
        for key in ("commit", "tree", "archive", "adapter", "cargo_lock"):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                validate({**M1_PIN, key: "a" * len(M1_PIN[key])})

    def test_head_change_does_not_fall_back(self):
        with (
            patch("source_gate.git", side_effect=["a" * 40, "b" * 40]),
            self.assertRaises(RuntimeError),
        ):
            select(".", M1, M1_TREE, False)

    def test_requires_exact_merge_subject_beyond_m1(self):
        for title in (
            "feat(m2): local changes",
            "docs: merge(m2) later",
            "merge(m20): other",
            "revert merge(m2)",
            "merge(m2.1): later",
        ):
            with self.subTest(title=title), self.assertRaises(RuntimeError):
                classify("a" * 40, "b" * 40, [("a" * 40, title)])
        self.assertEqual(
            classify(
                "a" * 40, "b" * 40, [("a" * 40, "follow up"), ("c" * 40, "merge(m2): membership")]
            ),
            "c" * 40,
        )

    def test_modified_archive_rejected_before_extraction(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "archive"
            path.write_bytes(b"changed")
            with self.assertRaises(RuntimeError):
                unpack(path, Path(d) / "tree", M1_PIN)
            self.assertFalse((Path(d) / "tree").exists())

    def test_inventory_rejected_before_stage(self):
        candidate = {
            **M1_PIN,
            "commit": "a" * 40,
            "tree": "b" * 40,
            "m2_merge": "c" * 40,
            "archive": "d" * 64,
        }
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            file = root / "QA05-BUILD.json"
            file.write_text("{}")
            with self.assertRaises(Failure):
                stage(file, "0" * 64, root, candidate)
            with self.assertRaises(Failure):
                stage(file, digest(file.read_bytes()), root, candidate)
            with self.assertRaises(Failure):
                json.loads('{"size":1,"size":2}', object_pairs_hook=no_duplicate_fields)

    def test_reviewed_rust_targets(self):
        names = full.allowlists()
        self.assertEqual(sum(map(len, names.values())), 94)
        self.assertEqual(sum(len(tests) for _, tests in FOCUSED.values()), 11)
        self.assertEqual(
            FOCUSED["bound_auth_cli"][1], ("cli_one_writer_per_replica_even_on_different_ports",)
        )
        with self.assertRaises(RuntimeError):
            selected(None, (), None)

    def test_incomplete_build_does_not_prove_pass(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "messages"
            path.write_text('{"reason":"build-finished","success":false}\n')
            with self.assertRaises(RuntimeError):
                artifacts(path)
        self.assertEqual(full.rollup(["PASS", "NOT_RUN"]), "NOT_RUN")
        self.assertEqual(full.rollup(["NOT_RUN", "FAIL"]), "FAIL")

    def test_private_environment(self):
        with patch.dict(
            "os.environ",
            {
                "PEERPACT_DATA_DIR": "outside",
                "PEERPACT_RELAY_URL": "outside",
                "HTTPS_PROXY": "outside",
                "PEERPACT_DIRECT_WAKE_ENABLED": "1",
                "CARGO_HOME": "outside",
            },
        ):
            env = environment(Path("/lab"))
        self.assertNotIn("outside", env.values())
        self.assertEqual(env["PEERPACT_DIRECT_WAKE_ENABLED"], "0")
        self.assertEqual(env["PEERPACT_UPDATE_OFFLINE"], "1")
        self.assertEqual(env["PEERPACT_PEER_BIND"], "127.0.0.1")


class WriterAndAckTests(unittest.TestCase):
    def test_only_writer_diagnostic_counts(self):
        msg = b"local PeerPact replica already open"
        self.assertTrue(clean_refusal(1, msg))
        for code, error in (
            (0, msg),
            (-9, msg),
            (1, b"address already in use"),
            (1, b"panic " + msg),
            (1, b"not available"),
            (127, msg),
        ):
            self.assertFalse(clean_refusal(code, error))

    def test_exactly_nine_cases(self):
        self.assertCountEqual(
            CASES,
            [
                "lost-peer-ack-warm",
                "lost-peer-ack",
                "lost-server-ack",
                "matrix",
                "durable-guards",
                "default-guards",
                "observer-new",
                "revoked-new",
                "uncommitted",
            ],
        )

    def test_duplicate_ack_source_and_count_required(self):
        header = {"recipient": "b"}
        base = {"ok": True, "by": "b", "written": 0}
        self.assertEqual(Gate.confirmed_rows(base, header), 0)
        for delta in (
            {"by": "a"},
            {"written": False},
            {"written": -1},
            {"written": "0"},
            {"code": "hash_mismatch"},
            {"error": {"code": "hash_mismatch"}},
        ):
            with self.assertRaises(ValueError):
                Gate.confirmed_rows({**base, **delta}, header)

    def test_no_ack_on_rejection(self):
        for code in ("hash_mismatch", "peer_revoked", "not_paired", "rate_limited"):
            self.assertIsNone(
                Gate.confirmed_rows({"ok": False, "code": code, "written": 0}, {"recipient": "b"})
            )

    def test_drop_only_first_accepted_board_ack(self):
        gate = Gate(1, "lab", direct=True)
        gate.drop_next_board_ack = True
        self.assertFalse(gate.drop_board_ack("one", "probe", True))
        self.assertFalse(gate.drop_board_ack("two", "board", False))
        self.assertTrue(gate.drop_board_ack("three", "board", True))
        self.assertFalse(gate.drop_board_ack("four", "board", True))
        self.assertEqual(gate.dropped_digest, "three")


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.samples = [
            {
                "case": PROBE,
                "status": "PASS",
                "cleanup": "PASS",
                "children_remaining": 0,
                "checks": [{"attempts": {"A": [200], "B": [200]}}],
                "probe_anomalies": [],
            }
            for _ in range(10)
        ]

    def test_counts_both_directions(self):
        self.assertEqual(
            distribution(self.samples)["total"], {"200": 20, "429": 0, "other": 0, "missing": 0}
        )
        self.assertEqual(distribution(self.samples)["status"], "PASS")

    def test_retry_never_hides_429(self):
        self.samples[2]["checks"][0]["attempts"]["A"] = [429, 200]
        self.samples[5]["checks"][0]["attempts"]["B"] = [500, 200]
        data = distribution(self.samples)
        self.assertEqual(data["status"], "FAIL")
        self.assertEqual(data["total"], {"200": 18, "429": 1, "other": 1, "missing": 0})
        self.assertEqual(data["per_direction"]["A"]["429"], 1)

    def test_no_false_pass_on_skipped_probe_or_residue(self):
        self.assertEqual(distribution(self.samples[:-1])["status"], "FAIL")
        self.samples[0]["children_remaining"] = 1
        self.assertEqual(distribution(self.samples)["status"], "FAIL")
        self.samples[0].update(checks=[], probe_failure=[{"side": "A", "probe_statuses": [429]}])
        self.assertEqual(distribution(self.samples)["total"]["missing"], 1)
        self.assertEqual(distribution(self.samples)["total"]["429"], 1)

    def test_matrix_requires_four_clean_phases(self):
        report = self.samples[0]
        report["case"] = "matrix"
        self.assertEqual(first_probe(report), "INCOMPLETE")
        report["checks"] *= 4
        self.assertEqual(first_probe(report), "PASS")
        report["probe_anomalies"].append({"status": 429})
        self.assertEqual(first_probe(report), "FAIL")


class GraphTests(unittest.TestCase):
    def setUp(self):
        base = {"id": "observed:" + "a" * 64, "kind": "unicast", "ref_id": None}
        self.sample = {
            "project_id": "p",
            "project_filter": "p",
            "edges": [
                {**base, "from": "a", "to": "b", "state": "recipient_reported", "label": META}
            ],
            "flows": [{**base, "from_fp": "a", "to_fp": "b", "summary": META}],
        }

    def check(self, data):
        return observed(data, "p", [("a", "b")], ["private-marker", "opaque-identifier"])

    def test_requires_both_phases(self):
        self.assertEqual(self.check(self.sample), {"observed:" + "a" * 64})
        self.sample["edges"][0]["state"] = "sender_reported"
        self.assertIsNone(self.check(self.sample))

    def test_no_payload_session_or_original_id(self):
        for name, value in (
            ("native_session_id", "unexpected"),
            ("text", "private-marker"),
            ("ref_id", "opaque-identifier"),
            ("body_json", "{}"),
            ("delivery_evidence", "local_persisted"),
        ):
            data = copy.deepcopy(self.sample)
            data["flows"][0][name] = value
            with self.assertRaises(Failure):
                self.check(data)

    def test_wrong_project_direction_or_duplicate_fails(self):
        for variant in ("project", "direction", "duplicate"):
            data = copy.deepcopy(self.sample)
            if variant == "project":
                data["project_filter"] = "p.other"
            elif variant == "direction":
                data["edges"][0]["to"] = "c"
            else:
                data["edges"] *= 2
            with self.assertRaises(Failure):
                self.check(data)


class MembershipContractTests(unittest.TestCase):
    # Judgement rules only. These rows cannot become integration evidence.
    def setUp(self):
        self.rows = [
            {
                "route": route,
                "guard": guard,
                "fresh_fixture": True,
                "authorized_control": True,
                "route_exercised": True,
                "denial_observed": True,
                "pin_unchanged": True,
                "sender_delivery_ack": False,
                "recipient_commit": False,
                "board_inserts": 0,
                "wakes": 0,
                "relay_transport_ack": route == "relay",
                "revocation_verified": guard == "signed_revocation",
                "rollback_guard_triggered": guard == "clock_rollback",
                "restart_still_blocked": True,
            }
            for route, guard in sorted(REQUIRED)
        ]

    def test_transport_custody_is_not_delivery(self):
        self.assertTrue(assess(self.rows))
        self.assertEqual(pending()["status"], "NOT_RUN")
        self.assertEqual(pending()["observed_rows"], 0)

    def test_reject_incomplete_or_duplicated_route_matrix(self):
        for rows in ([], self.rows[:-1], self.rows[1:] + [self.rows[1]]):
            with self.assertRaises(RuntimeError):
                assess(rows)

    def test_no_guard_can_gain_board_ack_or_wake(self):
        for i in range(len(self.rows)):
            for key, value in (
                ("sender_delivery_ack", True),
                ("recipient_commit", True),
                ("board_inserts", 1),
                ("wakes", 1),
                ("pin_unchanged", False),
                ("authorized_control", False),
                ("denial_observed", False),
                ("route_exercised", False),
                ("restart_still_blocked", False),
            ):
                rows = copy.deepcopy(self.rows)
                rows[i][key] = value
                with self.assertRaises(RuntimeError):
                    assess(rows)

    def test_require_revocation_and_clock_evidence(self):
        for guard, field in (
            ("signed_revocation", "revocation_verified"),
            ("clock_rollback", "rollback_guard_triggered"),
        ):
            rows = copy.deepcopy(self.rows)
            next(r for r in rows if r["guard"] == guard)[field] = False
            with self.assertRaises(RuntimeError):
                assess(rows)


if __name__ == "__main__":
    unittest.main()
