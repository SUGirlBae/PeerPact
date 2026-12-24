#!/usr/bin/env python3
"""Offline unit tests for two_machine/harness.py guardrails, evaluators, and redaction."""

from __future__ import annotations

import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import harness  # noqa: E402

SAMPLE_COMMIT = "7bbe64df96850e4728c48aff3d2acc0e88d058b1"
FP_A = "a1b2c3d4"
FP_B = "e5f60718"
PUB_A = "11" * 32
PUB_B = "22" * 32
DIG_1 = "aa" * 32
DIG_2 = "bb" * 32


def _make_manifest_fixture(
    root: Path,
    *,
    target_os: str = "linux",
    target_arch: str = "x86_64",
    commit: str = SAMPLE_COMMIT,
    node_bytes: bytes | None = None,
    relay_bytes: bytes | None = None,
    adapter_bytes: bytes | None = None,
    raw_manifest_override: bytes | None = None,
) -> tuple[Path, str, Path]:
    pkg = root / "pkg"
    (pkg / "plugin" / "scripts").mkdir(parents=True, exist_ok=True)
    suffix = ".exe" if target_os == "windows" else ""
    magic = b"\x7fELF\x02\x01\x01\x00" if target_os == "linux" else b"MZ\x90\x00\x03\x00"
    if node_bytes is None:
        node_bytes = (
            magic
            + b" /v1/wake/register-wait /v1/wake/wait wake_wait.v1. synthetic-node"
        )
    if relay_bytes is None:
        relay_bytes = magic + b" synthetic-relay"
    if adapter_bytes is None:
        adapter_bytes = b"// wake_wait /v1/wake/wait synthetic-adapter\n"

    node_path = pkg / f"peerpact-node{suffix}"
    relay_path = pkg / f"peerpact-relay{suffix}"
    adapter_path = pkg / "plugin" / "scripts" / "wake-wait-mcp.mjs"
    node_path.write_bytes(node_bytes)
    relay_path.write_bytes(relay_bytes)
    adapter_path.write_bytes(adapter_bytes)

    manifest_obj = {
        "schema": 1,
        "kind": "rc",
        "commit": commit,
        "os": target_os,
        "arch": target_arch,
        "node": {
            "path": node_path.relative_to(pkg).as_posix(),
            "size": len(node_bytes),
            "sha256": hashlib.sha256(node_bytes).hexdigest(),
        },
        "relay": {
            "path": relay_path.relative_to(pkg).as_posix(),
            "size": len(relay_bytes),
            "sha256": hashlib.sha256(relay_bytes).hexdigest(),
        },
        "wake_wait": {
            "path": adapter_path.relative_to(pkg).as_posix(),
            "size": len(adapter_bytes),
            "sha256": hashlib.sha256(adapter_bytes).hexdigest(),
        },
    }
    manifest_bytes = (
        raw_manifest_override
        if raw_manifest_override is not None
        else json.dumps(manifest_obj, indent=2).encode("utf-8")
    )
    manifest_path = pkg / "PEERPACT-RC-MANIFEST.json"
    manifest_path.write_bytes(manifest_bytes)
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    return manifest_path, manifest_sha, pkg


def _envelope(mode: str, revision: int, relays: list[str]) -> dict:
    return {
        "ok": True,
        "data": {
            "transport_state": "connected",
            "transport_policy": {
                "project_id": "lab-proj-01",
                "mode": mode,
                "revision": revision,
                "approved_relays": relays,
            },
        },
    }


def _valid_snapshots() -> dict:
    base = "https://approved-relay.example"
    return {
        "identity_pre": {"device_fp": FP_A, "project_id": "lab-proj-01", "pins": {FP_B: PUB_B}},
        "identity_post": {"device_fp": FP_A, "project_id": "lab-proj-01", "pins": {FP_B: PUB_B}},
        "modes": [
            {
                "expected_mode": "p2p_only",
                "expected_revision": 1,
                "expected_server_base": None,
                "observed_route": "direct_tcp",
                "connection_report": _envelope("p2p_only", 1, []),
                "deck": _envelope("p2p_only", 1, []),
            },
            {
                "expected_mode": "server_only",
                "expected_revision": 2,
                "expected_server_base": base,
                "observed_route": "shared_relay",
                "connection_report": _envelope("server_only", 2, [base]),
                "deck": _envelope("server_only", 2, [base]),
            },
            {
                "expected_mode": "hybrid",
                "expected_revision": 3,
                "expected_server_base": base,
                "observed_route": "direct_tcp",
                "connection_report": _envelope("hybrid", 3, [base]),
                "deck": _envelope("hybrid", 3, [base]),
            },
        ],
        "relay_restart": {
            "queued_before_restart": 2,
            "delivered_after_restart": 2,
            "relay_restarted": True,
            "relay_state_dir_preserved": True,
            "duplicate_count": 0,
            "lost_count": 0,
            "outbox_pending_final": 0,
            "message_id_digests_before": [DIG_1, DIG_2],
            "message_id_digests_after": [DIG_2, DIG_1],
            "relay_ack_observed": True,
            "recipient_board_persisted": True,
            "signed_receipt_verified": False,
        },
        "offline_recovery": {
            "sent_count": 1,
            "recipient_rows_after_recovery": 1,
            "client_restarted": True,
            "ack_dropped_or_outage": True,
            "duplicate_board_rows": 0,
            "outbox_pending_final": 0,
            "reply_ref_matches_root": True,
            "new_wake_events_on_replay": 0,
            "message_id_digests_sender": [DIG_1],
            "message_id_digests_recipient": [DIG_1],
        },
        "cleanup": {
            "children_stopped": True,
            "leftover_pids": 0,
            "scratch_removed": True,
            "production_untouched": True,
            "historical_trial_untouched": True,
        },
    }


class GuardrailTests(unittest.TestCase):
    def test_live_approval_requires_both_endpoint_and_approver_ref(self) -> None:
        with self.assertRaises(harness.GuardrailError):
            harness.validate_live_approval(None, "HUNG-20261224-01")
        with self.assertRaises(harness.GuardrailError):
            harness.validate_live_approval("https://relay.example", None)
        for bad_ref in ("TBD", "pending", "approved-by-ops-2026", "HUNG\nBAD", "a"):
            with self.assertRaises(harness.GuardrailError, msg=bad_ref):
                harness.validate_operator_approval_ref(bad_ref)
        ep, ref = harness.validate_live_approval(
            "wss://approved-relay.example/", "Shiro approval ticket #99"
        )
        self.assertEqual(ep, "wss://approved-relay.example")
        self.assertIn("Shiro", ref)
        _, vn_ref = harness.validate_live_approval(
            "http://127.0.0.1:18888", "Hùng sign-off 2026-12-24"
        )
        self.assertIn("Hùng", vn_ref)

    def test_endpoint_and_server_base_validation(self) -> None:
        for ok in (
            "https://relay.example",
            "https://relay.example/n/client-a/",
            "wss://relay.example/v1/relay/ws",
            "http://127.0.0.1:18888",
            "http://[::1]:18888",
        ):
            harness.validate_approved_endpoint(ok)
        for bad in (
            "http://relay.example",
            "ws://relay.example",
            "http://localhost:18888",
            "https://user:pass@relay.example",
            "https://@relay.example",
            "https://relay.example?x=1",
            "https://relay.example#frag",
            "https://relay.example:0",
            "https://relay.example/a/../b",
            "https://relay.example\\x",
            "https://relay.example\n",
            "ftp://relay.example",
        ):
            with self.assertRaises(harness.GuardrailError, msg=bad):
                harness.validate_approved_endpoint(bad)
        # project_transport_policy.rs server_base specifically rejects wss://
        with self.assertRaises(harness.GuardrailError):
            harness.validate_project_server_base("wss://relay.example")
        self.assertEqual(
            harness.validate_project_server_base("https://relay.example/"),
            "https://relay.example",
        )

    def test_relay_bind_restricts_to_non_prod_loopback(self) -> None:
        self.assertEqual(harness.validate_relay_bind("127.0.0.1", 18888), ("127.0.0.1", 18888))
        self.assertEqual(harness.validate_relay_bind("::1", 18889), ("::1", 18889))
        for bad_ip, bad_port in (
            ("0.0.0.0", 18888),
            ("::", 18888),
            ("192.168.1.10", 18888),
            ("8.8.8.8", 18888),
            ("localhost", 18888),
            ("127.0.0.1", 0),
            ("127.0.0.1", 8787),
            ("127.0.0.1", 8788),
            ("127.0.0.1", 8789),
            ("127.0.0.1", 8790),
            ("127.0.0.1", 70000),
        ):
            with self.assertRaises(harness.GuardrailError, msg=f"{bad_ip}:{bad_port}"):
                harness.validate_relay_bind(bad_ip, bad_port)

    def test_state_dir_and_trial_marker_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            empty = base / "fresh-empty"
            empty.mkdir()
            self.assertEqual(harness.validate_state_dir(empty), empty)

            nonexistent = base / "fresh-new"
            self.assertEqual(harness.validate_state_dir(nonexistent), nonexistent)

            with self.assertRaises(harness.GuardrailError):
                harness.validate_state_dir("relative/path")

            dirty = base / "dirty"
            dirty.mkdir()
            (dirty / "stray.db").write_bytes(b"x")
            with self.assertRaises(harness.GuardrailError):
                harness.validate_state_dir(dirty)
            with self.assertRaises(harness.GuardrailError):
                harness.validate_state_dir(dirty, allow_existing_relay_state=True)

            relay_state = base / "relay-state"
            relay_state.mkdir()
            (relay_state / "state.v1").write_bytes(b"v1")
            (relay_state / "state.lock").write_bytes(b"")
            with self.assertRaises(harness.GuardrailError):
                harness.validate_state_dir(relay_state)
            self.assertEqual(
                harness.validate_state_dir(relay_state, allow_existing_relay_state=True),
                relay_state,
            )

            not_dir = base / "file"
            not_dir.write_bytes(b"x")
            with self.assertRaises(harness.GuardrailError):
                harness.validate_state_dir(not_dir)

            sym = base / "sym"
            sym.symlink_to(empty)
            with self.assertRaises(harness.GuardrailError):
                harness.validate_state_dir(sym)

            for marker in ("2f72f9d1", "WakeWait", "WakeTrial", "wake-wait-1224"):
                with self.assertRaises(harness.GuardrailError, msg=marker):
                    harness.validate_state_dir(base / f"lab-{marker}")
                with self.assertRaises(harness.GuardrailError, msg=marker):
                    harness.validate_project_id(f"proj-{marker}")

    def test_manifest_verification_happy_and_negative_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mp, sha, pkg = _make_manifest_fixture(root, target_os="linux")
            res = harness.verify_manifest(
                mp, sha, SAMPLE_COMMIT, package_dir=pkg, expect_os="linux", expect_arch="x86_64"
            )
            self.assertEqual(res["release_approval"], "BLOCKED")
            self.assertTrue(all(res["static_markers"]["node"].values()))
            self.assertTrue(all(res["static_markers"]["wake_wait"].values()))

            # Windows PE fixture also passes when expect_os='windows'
            win_root = root / "win"
            wmp, wsha, wpkg = _make_manifest_fixture(win_root, target_os="windows")
            wres = harness.verify_manifest(
                wmp, wsha, SAMPLE_COMMIT, package_dir=wpkg, expect_os="windows", expect_arch="x86_64"
            )
            self.assertEqual(wres["os"], "windows")

            # Wrong manifest sha
            with self.assertRaises(harness.GuardrailError):
                harness.verify_manifest(mp, "0" * 64, SAMPLE_COMMIT, package_dir=pkg)

            # Baseline commit rejected
            with self.assertRaises(harness.GuardrailError):
                harness.verify_manifest(mp, sha, harness.BASELINE_COMMIT, package_dir=pkg)

            # Mismatched approved commit
            with self.assertRaises(harness.GuardrailError):
                harness.verify_manifest(mp, sha, "a" * 40, package_dir=pkg)

            # Mismatched OS
            with self.assertRaises(harness.GuardrailError):
                harness.verify_manifest(mp, sha, SAMPLE_COMMIT, package_dir=pkg, expect_os="windows")

            # Duplicate JSON key rejected
            dup_raw = b'{"schema":1,"schema":1,"kind":"rc"}'
            dmp = root / "dup.json"
            dmp.write_bytes(dup_raw)
            with self.assertRaises(harness.GuardrailError):
                harness.verify_manifest(
                    dmp, hashlib.sha256(dup_raw).hexdigest(), SAMPLE_COMMIT
                )

            # Missing wake marker on node rejected
            bad_node = b"\x7fELF\x02\x01\x01\x00 missing-markers"
            bmp, bsha, bpkg = _make_manifest_fixture(root / "nomark", node_bytes=bad_node)
            with self.assertRaises(harness.GuardrailError):
                harness.verify_manifest(bmp, bsha, SAMPLE_COMMIT, package_dir=bpkg)

            # Wrong ELF magic rejected
            bad_magic = b"NOPE /v1/wake/register-wait /v1/wake/wait wake_wait.v1."
            mmp, msha, mpkg = _make_manifest_fixture(root / "badmagic", node_bytes=bad_magic)
            with self.assertRaises(harness.GuardrailError):
                harness.verify_manifest(mmp, msha, SAMPLE_COMMIT, package_dir=mpkg)

            # Tampered binary after manifest written rejected
            (pkg / "peerpact-relay").write_bytes(b"\x7fELF tampered")
            with self.assertRaises(harness.GuardrailError):
                harness.verify_manifest(mp, sha, SAMPLE_COMMIT, package_dir=pkg)

            # Path traversal rejected
            trav = root / "trav"
            trav.mkdir()
            trav_obj = {
                "schema": 1,
                "kind": "rc",
                "commit": SAMPLE_COMMIT,
                "os": "linux",
                "arch": "x86_64",
                "node": {"path": "../peerpact-node", "size": 10, "sha256": "1" * 64},
                "relay": {"path": "peerpact-relay", "size": 10, "sha256": "1" * 64},
                "wake_wait": {"path": "wake-wait-mcp.mjs", "size": 10, "sha256": "1" * 64},
            }
            trav_bytes = json.dumps(trav_obj).encode("utf-8")
            tmp_m = trav / "PEERPACT-RC-MANIFEST.json"
            tmp_m.write_bytes(trav_bytes)
            with self.assertRaises(harness.GuardrailError):
                harness.verify_manifest(
                    tmp_m, hashlib.sha256(trav_bytes).hexdigest(), SAMPLE_COMMIT
                )

    def test_forbidden_actions_and_relay_token_validation(self) -> None:
        for action in ("wake_wait", "wake-wait-mcp.mjs", "invoke_adapter", "call_model"):
            with self.assertRaises(harness.GuardrailError, msg=action):
                harness.refuse_forbidden_action(action)
        for bad_tok in (None, "too-short", "a" * 31, "a" * 31 + " ", "a" * 32 + "\n", "a" * 257):
            with self.assertRaises(harness.GuardrailError):
                harness.validate_relay_token_env(bad_tok)
        harness.validate_relay_token_env("s" * 40)

    def test_build_relay_command_uses_loopback_only(self) -> None:
        cmd = harness.build_relay_command(
            Path("/opt/lab/peerpact-relay"), "127.0.0.1", 18888, Path("/opt/lab/state")
        )
        self.assertEqual(
            cmd,
            [
                "/opt/lab/peerpact-relay",
                "server",
                "--bind",
                "127.0.0.1",
                "--port",
                "18888",
                "--state-dir",
                "/opt/lab/state",
            ],
        )
        with self.assertRaises(harness.GuardrailError):
            harness.build_relay_command(
                Path("/opt/lab/peerpact-relay"), "0.0.0.0", 18888, Path("/opt/lab/state")
            )


class EvaluatorAndRedactionTests(unittest.TestCase):
    def test_evaluate_all_snapshots_pass_and_preserves_ack_distinction(self) -> None:
        result = harness.evaluate_all_snapshots(_valid_snapshots())
        self.assertEqual(result["live_two_machine"], "PASS")
        self.assertEqual(result["release_approval"], "BLOCKED")
        levels = result["checks"]["relay_restart"]["evidence_levels"]
        self.assertTrue(levels["relay_ack_observed"])
        self.assertTrue(levels["recipient_board_persisted"])
        self.assertFalse(levels["signed_receipt_verified"])

    def test_evaluators_catch_pin_mode_restart_dedup_and_cleanup_defects(self) -> None:
        # Changed pin
        snap = _valid_snapshots()
        snap["identity_post"]["pins"][FP_B] = "33" * 32
        self.assertEqual(harness.evaluate_all_snapshots(snap)["live_two_machine"], "FAIL")

        # Short pin rejected
        snap = _valid_snapshots()
        snap["identity_post"]["pins"][FP_B] = "abcd1234"
        self.assertFalse(harness.evaluate_identity_and_pins(snap["identity_pre"], snap["identity_post"])["passed"])

        # server_only leaking direct_tcp rejected
        snap = _valid_snapshots()
        snap["modes"][1]["observed_route"] = "direct_tcp"
        self.assertEqual(harness.evaluate_all_snapshots(snap)["live_two_machine"], "FAIL")

        # p2p_only leaking relay rejected
        snap = _valid_snapshots()
        snap["modes"][0]["observed_route"] = "shared_relay"
        self.assertEqual(harness.evaluate_all_snapshots(snap)["live_two_machine"], "FAIL")

        # deck vs connection_report mismatch rejected
        snap = _valid_snapshots()
        snap["modes"][2]["deck"] = _envelope("server_only", 3, ["https://approved-relay.example"])
        self.assertEqual(harness.evaluate_all_snapshots(snap)["live_two_machine"], "FAIL")

        # Relay restart duplicate rejected
        snap = _valid_snapshots()
        snap["relay_restart"]["duplicate_count"] = 1
        self.assertEqual(harness.evaluate_all_snapshots(snap)["live_two_machine"], "FAIL")

        # Offline recovery wake event on replay rejected
        snap = _valid_snapshots()
        snap["offline_recovery"]["new_wake_events_on_replay"] = 1
        self.assertEqual(harness.evaluate_all_snapshots(snap)["live_two_machine"], "FAIL")

        # Cleanup failure rejected
        snap = _valid_snapshots()
        snap["cleanup"]["leftover_pids"] = 1
        self.assertEqual(harness.evaluate_all_snapshots(snap)["live_two_machine"], "FAIL")

    def test_secret_and_private_path_redaction(self) -> None:
        fake_pem = (
            "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n"
            + "SYNTHETICDATA\n"
            + "-----END " + "OPENSSH PRIVATE KEY-----"
        )
        fake_gh = "gh" + "p_" + "SYNTHETIC123456"
        fake_auth = "Auth" + "orization: " + "Bea" + "rer " + "synthetic-val-999"
        fake_env = "PEERPACT_RELAY_" + "TOKEN=synthetic_env_val_999"
        payload = {
            "msg": f"{fake_pem} {fake_gh} {fake_auth} {fake_env}",
            "relay_token": "synthetic-secret",
            "signing_secret": "synthetic-signing",
            "capability": "cap-xyz",
            "operator_path": "/home/alice/secret/state",
            "win_path": "C:\\Users\\Alice\\PeerPact\\state",
            "win_trial": "D:\\PeerPact-Lab-1224\\state",
            "manifest_sha256": DIG_1,
            "commit": SAMPLE_COMMIT,
            "message_id_sha256": DIG_2,
            "release_approval": "BLOCKED",
        }
        redacted = harness.redact_obj(payload)
        serialized = json.dumps(redacted)
        self.assertNotIn("SYNTHETICDATA", serialized)
        self.assertNotIn(fake_gh, serialized)
        self.assertNotIn("synthetic-val-999", serialized)
        self.assertNotIn("synthetic_env_val_999", serialized)
        self.assertNotIn("synthetic-secret", serialized)
        self.assertNotIn("synthetic-signing", serialized)
        self.assertNotIn("cap-xyz", serialized)
        self.assertNotIn("/home/alice", serialized)
        self.assertNotIn("C:\\\\Users\\\\Alice", serialized)
        self.assertNotIn("D:\\\\PeerPact-Lab-1224", serialized)
        # Preserve verifiable hashes & release_approval
        self.assertEqual(redacted["manifest_sha256"], DIG_1)
        self.assertEqual(redacted["commit"], SAMPLE_COMMIT)
        self.assertEqual(redacted["message_id_sha256"], DIG_2)
        self.assertEqual(redacted["release_approval"], "BLOCKED")


class CliTests(unittest.TestCase):
    def _run(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = harness.run_cli(argv)
        return code, out.getvalue(), err.getvalue()

    def test_preflight_only_succeeds_and_reports_not_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mp, sha, pkg = _make_manifest_fixture(root, target_os="linux")
            state = root / "empty-state"
            state.mkdir()
            code, out, err = self._run(
                [
                    "--preflight-only",
                    "--role",
                    "linux-relay",
                    "--manifest",
                    str(mp),
                    "--manifest-sha256",
                    sha,
                    "--approved-commit",
                    SAMPLE_COMMIT,
                    "--package-dir",
                    str(pkg),
                    "--expect-os",
                    "linux",
                    "--expect-arch",
                    "x86_64",
                    "--state-dir",
                    str(state),
                    "--bind",
                    "127.0.0.1",
                    "--port",
                    "18888",
                    "--project-id",
                    "pp-lab-01",
                ]
            )
            self.assertEqual(code, 0, err)
            data = json.loads(out)
            self.assertEqual(data["live_two_machine"], "NOT RUN")
            self.assertEqual(data["release_approval"], "BLOCKED")
            self.assertTrue(data["manifest_verified"])
            self.assertNotIn(str(root), out)

    def test_cli_refuses_live_without_approval_and_non_loopback_and_forbidden_flags(self) -> None:
        code, _, err = self._run(["--role", "linux-relay"])
        self.assertEqual(code, 1)
        self.assertIn("approved-endpoint", err)

        code, _, err = self._run(["--preflight-only", "--bind", "0.0.0.0", "--port", "18888"])
        self.assertEqual(code, 1)
        self.assertIn("non-loopback", err)

        for flag in (
            "--invoke-adapter",
            "--run-wake-wait",
            "--call-model",
            "--retry-historical",
            "--reissue-auth-card",
        ):
            code, _, err = self._run(["--preflight-only", flag])
            self.assertEqual(code, 1, flag)
            self.assertIn("forbidden action", err)

    def test_verifier_cli_pass_and_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "snap.json"
            p.write_text(json.dumps(_valid_snapshots()), encoding="utf-8")
            code, out, err = self._run(
                [
                    "--role",
                    "verifier",
                    "--approved-endpoint",
                    "https://approved-relay.example",
                    "--operator-approval-ref",
                    "HUNG-20261224-01",
                    "--snapshots-json",
                    str(p),
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["live_two_machine"], "PASS")

            bad = _valid_snapshots()
            bad["cleanup"]["children_stopped"] = False
            p.write_text(json.dumps(bad), encoding="utf-8")
            code, out, _ = self._run(
                [
                    "--role",
                    "verifier",
                    "--approved-endpoint",
                    "https://approved-relay.example",
                    "--operator-approval-ref",
                    "Shiro-20261224-01",
                    "--snapshots-json",
                    str(p),
                ]
            )
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(out)["live_two_machine"], "FAIL")

    def test_linux_relay_plan_only_does_not_leak_state_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mp, sha, pkg = _make_manifest_fixture(root, target_os="linux")
            state = root / "fresh-relay"
            state.mkdir()
            code, out, err = self._run(
                [
                    "--role",
                    "linux-relay",
                    "--approved-endpoint",
                    "https://approved-relay.example",
                    "--operator-approval-ref",
                    "HUNG-20261224-01",
                    "--manifest",
                    str(mp),
                    "--manifest-sha256",
                    sha,
                    "--approved-commit",
                    SAMPLE_COMMIT,
                    "--package-dir",
                    str(pkg),
                    "--expect-os",
                    "linux",
                    "--expect-arch",
                    "x86_64",
                    "--state-dir",
                    str(state),
                    "--bind",
                    "127.0.0.1",
                    "--port",
                    "18888",
                ]
            )
            self.assertEqual(code, 0, err)
            data = json.loads(out)
            self.assertEqual(data["live_execution"], "NOT_EXECUTED_PLAN_ONLY")
            self.assertEqual(data["live_two_machine"], "NOT RUN")
            self.assertNotIn(str(state), out)

    def test_snapshot_trial_marker_malformed_json_and_role_os_mismatch(self) -> None:
        # Trial marker inside snapshot payload must fail closed
        bad_snap = _valid_snapshots()
        bad_snap["identity_pre"]["project_id"] = "proj-2f72f9d1"
        bad_snap["identity_post"]["project_id"] = "proj-2f72f9d1"
        with self.assertRaises(harness.GuardrailError):
            harness.evaluate_all_snapshots(bad_snap)

        # Malformed snapshots JSON file exits 1 cleanly
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_json = root / "bad.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            code, _, err = self._run(
                [
                    "--role",
                    "verifier",
                    "--approved-endpoint",
                    "https://approved-relay.example",
                    "--operator-approval-ref",
                    "HUNG-20261224-01",
                    "--snapshots-json",
                    str(bad_json),
                ]
            )
            self.assertEqual(code, 1)
            self.assertIn("snapshots JSON", err)

            # windows-client rejects linux manifest
            mp, sha, pkg = _make_manifest_fixture(root, target_os="linux")
            state = root / "win-state"
            state.mkdir()
            code, _, err = self._run(
                [
                    "--role",
                    "windows-client",
                    "--approved-endpoint",
                    "https://approved-relay.example",
                    "--operator-approval-ref",
                    "HUNG-20261224-01",
                    "--manifest",
                    str(mp),
                    "--manifest-sha256",
                    sha,
                    "--approved-commit",
                    SAMPLE_COMMIT,
                    "--package-dir",
                    str(pkg),
                    "--expect-os",
                    "linux",
                    "--expect-arch",
                    "x86_64",
                    "--state-dir",
                    str(state),
                ]
            )
            self.assertEqual(code, 1)
            self.assertIn("windows manifest", err)

            # Non-loopback mcp-base-url rejected in preflight
            code, _, err = self._run(
                ["--preflight-only", "--mcp-base-url", "http://example.com:18787"]
            )
            self.assertEqual(code, 1)
            self.assertIn("loopback", err)

    def test_verifier_audit_fixes(self) -> None:
        # 1. validate_loopback_mcp_url rejects production ports 8787..8790 and portless http
        for bad_mcp in (
            "http://127.0.0.1:8787",
            "http://127.0.0.1:8788",
            "http://[::1]:8789",
            "http://127.0.0.1:8790",
            "http://127.0.0.1",
        ):
            with self.assertRaises(harness.GuardrailError, msg=bad_mcp):
                harness.validate_loopback_mcp_url(bad_mcp)
        self.assertEqual(
            harness.validate_loopback_mcp_url("http://127.0.0.1:18787"),
            "http://127.0.0.1:18787",
        )

        # 2. evaluate_all_snapshots handles non-dict mode items and non-dict sections cleanly
        bad_modes = _valid_snapshots()
        bad_modes["modes"] = ["not-a-dict", None, 42]
        res = harness.evaluate_all_snapshots(bad_modes)
        self.assertEqual(res["live_two_machine"], "FAIL")
        self.assertFalse(res["checks"]["modes"]["_matrix"]["passed"])

        bad_modes_dup = _valid_snapshots()
        bad_modes_dup["modes"].append(dict(bad_modes_dup["modes"][0]))
        self.assertEqual(harness.evaluate_all_snapshots(bad_modes_dup)["live_two_machine"], "FAIL")

        bad_sections = _valid_snapshots()
        bad_sections["cleanup"] = "oops"
        bad_sections["identity_pre"] = []
        self.assertEqual(harness.evaluate_all_snapshots(bad_sections)["live_two_machine"], "FAIL")

        # 3. windows-client --execute accepts non-empty running lab state dir (read-only snapshot)
        #    while non-execute windows-client still refuses non-empty state dir
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mp, sha, pkg = _make_manifest_fixture(root, target_os="windows")
            running_state = root / "win-running"
            running_state.mkdir()
            (running_state / "replica.db").write_bytes(b"sqlite")
            tok_file = running_state / "control.token"
            tok_file.write_text("synthetic-control-tok-only", encoding="utf-8")

            common_args = [
                "--role",
                "windows-client",
                "--approved-endpoint",
                "https://approved-relay.example",
                "--operator-approval-ref",
                "HUNG-20261224-01",
                "--manifest",
                str(mp),
                "--manifest-sha256",
                sha,
                "--approved-commit",
                SAMPLE_COMMIT,
                "--package-dir",
                str(pkg),
                "--expect-os",
                "windows",
                "--expect-arch",
                "x86_64",
                "--state-dir",
                str(running_state),
                "--project-id",
                "pp-lab-01",
                "--mcp-base-url",
                "http://127.0.0.1:18787",
                "--control-token-file",
                str(tok_file),
            ]
            # Without --execute, non-empty state dir must still be refused
            code, _, err = self._run(common_args)
            self.assertEqual(code, 1)
            self.assertIn("empty", err)

            # With --execute, read-only loopback snapshot succeeds without mutating state dir
            fake_env = _envelope("hybrid", 1, ["https://approved-relay.example"])
            with patch.object(harness, "fetch_loopback_json", return_value=fake_env) as mock_get:
                code, out, err = self._run([*common_args, "--execute"])
            self.assertEqual(code, 0, err)
            self.assertEqual(mock_get.call_count, 2)
            self.assertEqual(json.loads(out)["live_execution"], "READ_ONLY_LOOPBACK_SNAPSHOT")
            self.assertNotIn("synthetic-control-tok-only", out)

            # Production port 8787 refused even on windows-client --execute
            prod_args = [
                "http://127.0.0.1:8787" if a == "http://127.0.0.1:18787" else a
                for a in common_args
            ] + ["--execute"]
            code, _, err = self._run(prod_args)
            self.assertEqual(code, 1)
            self.assertIn("8787..8790", err)


if __name__ == "__main__":
    unittest.main()
