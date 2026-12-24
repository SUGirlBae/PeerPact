#!/usr/bin/env python3
"""Offline unit tests for PP-REMOTE-02 QA02-M2 mixed_lab/lab_kit.py."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import lab_kit  # noqa: E402

FP_WIN = "a1b2c3d4"
FP_LNX = "e5f60718"
PUB_LNX = "22" * 32
DIG_1 = "aa" * 32
DIG_2 = "bb" * 32


def _make_manifest_fixture(
    root: Path,
    *,
    target_os: str = "linux",
    target_arch: str = "x86_64",
    kind: str = "test-only",
    release_approval: str = "BLOCKED",
    commit: str = lab_kit.TARGET_COMMIT,
    tree: str = lab_kit.TARGET_TREE,
    node_bytes: bytes | None = None,
    relay_bytes: bytes | None = None,
    adapter_bytes: bytes | None = None,
    raw_override: bytes | None = None,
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
        "kind": kind,
        "release_approval": release_approval,
        "commit": commit,
        "tree": tree,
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
    raw = raw_override if raw_override is not None else json.dumps(manifest_obj, indent=2).encode("utf-8")
    mp = pkg / "TEST-ONLY-MANIFEST.json"
    mp.write_bytes(raw)
    return mp, hashlib.sha256(raw).hexdigest(), pkg


def _envelope(mode: str, revision: int, relays: list[str]) -> dict:
    return {
        "ok": True,
        "data": {
            "transport_state": "connected",
            "transport_policy": {
                "project_id": "pp-mixed-lab-02",
                "mode": mode,
                "revision": revision,
                "approved_relays": relays,
            },
        },
    }


def _valid_snapshots() -> dict:
    base = "http://127.0.0.1:19888"
    return {
        "identity_pre": {"device_fp": FP_WIN, "project_id": "pp-mixed-lab-02", "pins": {FP_LNX: PUB_LNX}},
        "identity_post": {"device_fp": FP_WIN, "project_id": "pp-mixed-lab-02", "pins": {FP_LNX: PUB_LNX}},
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
        "relay_ack_vs_board": {
            "relay_submit_http_status": 200,
            "sender_outbox_acked": True,
            "recipient_sqlite_rows_while_offline": 0,
            "queued_before_restart": 2,
            "delivered_after_restart": 2,
            "recipient_sqlite_rows_after_recovery": 2,
            "relay_restarted": True,
            "relay_state_dir_preserved": True,
            "recipient_board_read_verified": True,
            "reply_ref_matches_root": True,
            "duplicate_count": 0,
            "lost_count": 0,
            "outbox_pending_final": 0,
            "message_id_digests_before": [DIG_1, DIG_2],
            "message_id_digests_after": [DIG_2, DIG_1],
            "signed_receipt_verified": False,
        },
        "lost_ack_replay": {
            "sent_count": 1,
            "recipient_rows_after_recovery": 1,
            "ack_dropped_or_replayed": True,
            "duplicate_board_rows": 0,
            "outbox_pending_final": 0,
            "new_wake_events_on_replay": 0,
            "message_id_digests_sender": [DIG_1],
            "message_id_digests_recipient": [DIG_1],
        },
        "cleanup": {
            "children_stopped": True,
            "leftover_pids": 0,
            "scratch_removed": True,
            "no_concurrent_daemon_writers": True,
            "production_untouched": True,
            "historical_trial_untouched": True,
        },
    }


class GuardrailTests(unittest.TestCase):
    def test_live_approval_requires_endpoint_and_shiro_route_ref(self) -> None:
        with self.assertRaises(lab_kit.GuardrailError):
            lab_kit.validate_live_approval(None, "SHIRO-ROUTE-01")
        with self.assertRaises(lab_kit.GuardrailError):
            lab_kit.validate_live_approval("http://127.0.0.1:18888", None)
        for bad_ref in ("TBD", "pending", "HUNG-ONLY-ROUTE-01", "SHIRO\nBAD", "hi"):
            with self.assertRaises(lab_kit.GuardrailError, msg=bad_ref):
                lab_kit.validate_shiro_route_ref(bad_ref)
        fake_tunnel_ref = "shiro-" + "abc." + "try" + "cloudflare.com"
        with self.assertRaises(lab_kit.GuardrailError):
            lab_kit.validate_shiro_route_ref(fake_tunnel_ref)
        ep, ref = lab_kit.validate_live_approval(
            "http://127.0.0.1:19888/", "Shiro confirmed route #42"
        )
        self.assertEqual(ep, "http://127.0.0.1:19888")
        self.assertIn("Shiro", ref)

    def test_endpoint_rejects_prod_ports_tunnel_hosts_and_unsafe_urls(self) -> None:
        for ok in (
            "http://127.0.0.1:19888",
            "http://[::1]:19888",
            "https://approved-relay.example",
            "wss://approved-relay.example/v1/relay/ws",
        ):
            lab_kit.validate_approved_endpoint(ok)
        fake_tunnel_url = "https://rand-sub." + "try" + "cloudflare.com"
        for bad in (
            fake_tunnel_url,
            "http://127.0.0.1:8787",
            "http://127.0.0.1:8788",
            "http://relay.example",
            "http://localhost:19888",
            "https://user:pass@relay.example",
            "https://relay.example?x=1",
            "https://relay.example#frag",
            "https://relay.example:0",
            "https://relay.example/a/../b",
            "https://relay.example\\x",
        ):
            with self.assertRaises(lab_kit.GuardrailError, msg=bad):
                lab_kit.validate_approved_endpoint(bad)
        for bad_mcp in (
            "http://127.0.0.1:8787",
            "http://[::1]:8789",
            "http://127.0.0.1:8790",
            "http://127.0.0.1",
            "http://example.com:18787",
        ):
            with self.assertRaises(lab_kit.GuardrailError, msg=bad_mcp):
                lab_kit.validate_loopback_mcp_url(bad_mcp)
        self.assertEqual(
            lab_kit.validate_loopback_mcp_url("http://127.0.0.1:18787"),
            "http://127.0.0.1:18787",
        )

    def test_bind_state_dir_and_trial_markers(self) -> None:
        self.assertEqual(lab_kit.validate_relay_bind("127.0.0.1", 18888), ("127.0.0.1", 18888))
        self.assertEqual(lab_kit.validate_relay_bind("::1", 18889), ("::1", 18889))
        for ip, port in (
            ("0.0.0.0", 18888),
            ("::", 18888),
            ("192.168.1.2", 18888),
            ("localhost", 18888),
            ("127.0.0.1", 0),
            ("127.0.0.1", 8787),
            ("127.0.0.1", 8788),
        ):
            with self.assertRaises(lab_kit.GuardrailError, msg=f"{ip}:{port}"):
                lab_kit.validate_relay_bind(ip, port)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            empty = base / "empty"
            empty.mkdir()
            self.assertEqual(lab_kit.validate_state_dir(empty), empty)
            dirty = base / "dirty"
            dirty.mkdir()
            (dirty / "x.db").write_bytes(b"1")
            with self.assertRaises(lab_kit.GuardrailError):
                lab_kit.validate_state_dir(dirty)
            relay_state = base / "relay"
            relay_state.mkdir()
            (relay_state / "state.v1").write_bytes(b"v1")
            (relay_state / "state.lock").write_bytes(b"")
            with self.assertRaises(lab_kit.GuardrailError):
                lab_kit.validate_state_dir(relay_state)
            self.assertEqual(
                lab_kit.validate_state_dir(relay_state, allow_existing_relay_state=True),
                relay_state,
            )
            sym = base / "sym"
            sym.symlink_to(empty)
            with self.assertRaises(lab_kit.GuardrailError):
                lab_kit.validate_state_dir(sym)
            for marker in ("2f72f9d1", "WakeWait", "WakeTrial"):
                with self.assertRaises(lab_kit.GuardrailError):
                    lab_kit.validate_state_dir(base / f"lab-{marker}")
                with self.assertRaises(lab_kit.GuardrailError):
                    lab_kit.validate_project_id(f"proj-{marker}")

    def test_test_only_manifest_rejects_rc_relabel_and_forbidden_commits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mp, sha, pkg = _make_manifest_fixture(root, target_os="linux")
            res = lab_kit.verify_test_only_manifest(
                mp, sha, package_dir=pkg, expect_os="linux", expect_arch="x86_64"
            )
            self.assertEqual(res["kind"], "test-only")
            self.assertEqual(res["release_approval"], "BLOCKED")
            self.assertEqual(res["commit"], lab_kit.TARGET_COMMIT)
            self.assertEqual(res["tree"], lab_kit.TARGET_TREE)

            # Windows PE fixture passes
            wmp, wsha, wpkg = _make_manifest_fixture(root / "win", target_os="windows")
            self.assertEqual(
                lab_kit.verify_test_only_manifest(
                    wmp, wsha, package_dir=wpkg, expect_os="windows", expect_arch="x86_64"
                )["os"],
                "windows",
            )

            # Refuses kind='rc' relabeling!
            rmp, rsha, rpkg = _make_manifest_fixture(root / "rc", kind="rc")
            with self.assertRaises(lab_kit.GuardrailError):
                lab_kit.verify_test_only_manifest(rmp, rsha, package_dir=rpkg)

            # Refuses release_approval != BLOCKED
            amp, asha, apkg = _make_manifest_fixture(
                root / "approved", release_approval="APPROVED"
            )
            with self.assertRaises(lab_kit.GuardrailError):
                lab_kit.verify_test_only_manifest(amp, asha, package_dir=apkg)

            # Refuses baseline fb8e8f4f and TCP_NODELAY c2a3eaab
            for bad_commit in (
                "fb8e8f4f32b71f421406d30cdbd41e1557c50383",
                "c2a3eaab" + "0" * 32,
                "7bbe64df96850e4728c48aff3d2acc0e88d058b1",
            ):
                cmp, csha, cpkg = _make_manifest_fixture(
                    root / bad_commit[:8], commit=bad_commit
                )
                with self.assertRaises(lab_kit.GuardrailError, msg=bad_commit):
                    lab_kit.verify_test_only_manifest(cmp, csha, package_dir=cpkg)

            # Refuses wrong tree
            tmp_m, tsha, tpkg = _make_manifest_fixture(root / "badtree", tree="1" * 40)
            with self.assertRaises(lab_kit.GuardrailError):
                lab_kit.verify_test_only_manifest(tmp_m, tsha, package_dir=tpkg)

            # Refuses duplicate keys
            dup = b'{"schema":1,"schema":1,"kind":"test-only"}'
            dmp = root / "dup.json"
            dmp.write_bytes(dup)
            with self.assertRaises(lab_kit.GuardrailError):
                lab_kit.verify_test_only_manifest(dmp, hashlib.sha256(dup).hexdigest())

            # Refuses missing wake marker & tampered relay
            bad_node = b"\x7fELF\x02\x01\x01\x00 no-markers"
            bmp, bsha, bpkg = _make_manifest_fixture(root / "nomark", node_bytes=bad_node)
            with self.assertRaises(lab_kit.GuardrailError):
                lab_kit.verify_test_only_manifest(bmp, bsha, package_dir=bpkg)
            (pkg / "peerpact-relay").write_bytes(b"\x7fELF tampered")
            with self.assertRaises(lab_kit.GuardrailError):
                lab_kit.verify_test_only_manifest(mp, sha, package_dir=pkg)

    def test_forbidden_actions_and_token_validation(self) -> None:
        for action in (
            "wake_wait",
            "wake-wait-mcp.mjs",
            "invoke_adapter",
            "call_model",
            "allow_tcp_nodelay",
            "relabel_rc",
        ):
            with self.assertRaises(lab_kit.GuardrailError, msg=action):
                lab_kit.refuse_forbidden_action(action)
        for bad_tok in (None, "short", "a" * 31 + " ", "a" * 32 + "\n", "a" * 257):
            with self.assertRaises(lab_kit.GuardrailError):
                lab_kit.validate_relay_token_env(bad_tok)
        lab_kit.validate_relay_token_env("t" * 40)


class EvaluatorAndRedactionTests(unittest.TestCase):
    def test_relay_ack_vs_board_commit_separation_and_failures(self) -> None:
        result = lab_kit.evaluate_all_snapshots(_valid_snapshots())
        self.assertEqual(result["live_cross_machine"], "PASS")
        self.assertEqual(result["release_approval"], "BLOCKED")
        rab = result["checks"]["relay_ack_vs_board"]
        self.assertTrue(rab["offline_gap_observed"])
        self.assertTrue(rab["evidence_levels"]["relay_submit_ack_200"])
        self.assertTrue(rab["evidence_levels"]["sender_outbox_acked"])
        self.assertTrue(rab["evidence_levels"]["recipient_board_persisted"])
        self.assertFalse(rab["evidence_levels"]["signed_receipt_verified"])

        # Fails if offline recipient already had rows (did not prove offline gap!)
        bad = _valid_snapshots()
        bad["relay_ack_vs_board"]["recipient_sqlite_rows_while_offline"] = 1
        self.assertEqual(lab_kit.evaluate_all_snapshots(bad)["live_cross_machine"], "FAIL")

        # Fails if HTTP != 200 or duplicate_count != 0 or board_read unverified
        for field, val in (
            ("relay_submit_http_status", 503),
            ("sender_outbox_acked", False),
            ("duplicate_count", 1),
            ("lost_count", 1),
            ("outbox_pending_final", 1),
            ("recipient_board_read_verified", False),
            ("relay_restarted", False),
        ):
            s = _valid_snapshots()
            s["relay_ack_vs_board"][field] = val
            self.assertEqual(
                lab_kit.evaluate_all_snapshots(s)["live_cross_machine"],
                "FAIL",
                msg=f"{field}={val}",
            )

    def test_pin_mode_replay_cleanup_and_non_dict_guards(self) -> None:
        s = _valid_snapshots()
        s["identity_post"]["pins"][FP_LNX] = "short"
        self.assertEqual(lab_kit.evaluate_all_snapshots(s)["live_cross_machine"], "FAIL")

        s = _valid_snapshots()
        s["modes"][1]["observed_route"] = "direct_tcp"
        self.assertEqual(lab_kit.evaluate_all_snapshots(s)["live_cross_machine"], "FAIL")

        s = _valid_snapshots()
        s["lost_ack_replay"]["new_wake_events_on_replay"] = 1
        self.assertEqual(lab_kit.evaluate_all_snapshots(s)["live_cross_machine"], "FAIL")

        s = _valid_snapshots()
        s["cleanup"]["no_concurrent_daemon_writers"] = False
        self.assertEqual(lab_kit.evaluate_all_snapshots(s)["live_cross_machine"], "FAIL")

        s = _valid_snapshots()
        s["modes"] = ["bad", None, 123]
        s["cleanup"] = "oops"
        s["relay_ack_vs_board"] = []
        self.assertEqual(lab_kit.evaluate_all_snapshots(s)["live_cross_machine"], "FAIL")

    def test_redaction_strips_secrets_paths_ssh_keys_and_tunnel_hosts(self) -> None:
        fake_pem = (
            "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n"
            + "SYNTHETICDATA\n"
            + "-----END " + "OPENSSH PRIVATE KEY-----"
        )
        fake_ssh = "ssh-" + "ed25519 " + ("A" * 44) + " lab@host"
        fake_tunnel = "https://demo-ephem." + "try" + "cloudflare.com/path"
        fake_gh = "gh" + "p_" + "SYNTHETIC123456"
        fake_auth = "Auth" + "orization: " + "Bea" + "rer " + "synthetic-val-999"
        payload = {
            "msg": f"{fake_pem} {fake_ssh} {fake_tunnel} {fake_gh} {fake_auth}",
            "relay_token": "secret-relay",
            "host_key": "secret-host-key",
            "tunnel_url": fake_tunnel,
            "linux_path": "/home/bob/state",
            "win_path": "C:\\Users\\Bob\\state",
            "manifest_sha256": DIG_1,
            "commit": lab_kit.TARGET_COMMIT,
            "tree": lab_kit.TARGET_TREE,
            "release_approval": "BLOCKED",
        }
        redacted = lab_kit.redact_obj(payload)
        out = json.dumps(redacted)
        for forbidden in (
            "SYNTHETICDATA",
            "AAAA",
            "demo-ephem",
            fake_gh,
            "synthetic-val-999",
            "secret-relay",
            "secret-host-key",
            "/home/bob",
            "C:\\\\Users\\\\Bob",
        ):
            self.assertNotIn(forbidden, out)
        self.assertEqual(redacted["manifest_sha256"], DIG_1)
        self.assertEqual(redacted["commit"], lab_kit.TARGET_COMMIT)
        self.assertEqual(redacted["tree"], lab_kit.TARGET_TREE)
        self.assertEqual(redacted["release_approval"], "BLOCKED")


class CliTests(unittest.TestCase):
    def _run(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = lab_kit.run_cli(argv)
        return code, out.getvalue(), err.getvalue()

    def test_preflight_only_and_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mp, sha, pkg = _make_manifest_fixture(root, target_os="linux")
            state = root / "empty"
            state.mkdir()
            code, out, err = self._run(
                [
                    "--preflight-only",
                    "--role",
                    "linux-relay-preflight",
                    "--manifest",
                    str(mp),
                    "--manifest-sha256",
                    sha,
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
                    "pp-mixed-lab-02",
                ]
            )
            self.assertEqual(code, 0, err)
            data = json.loads(out)
            self.assertEqual(data["live_cross_machine"], lab_kit.NOT_RUN_STATUS)
            self.assertEqual(data["release_approval"], "BLOCKED")
            self.assertEqual(data["manifest_kind"], "test-only")
            self.assertNotIn(str(root), out)

        code, _, err = self._run(["--role", "linux-relay-preflight"])
        self.assertEqual(code, 1)
        self.assertIn("approved-endpoint", err)

        for flag in ("--run-wake-wait", "--invoke-adapter", "--call-model", "--allow-tcp-nodelay", "--relabel-rc"):
            code, _, err = self._run(["--preflight-only", flag])
            self.assertEqual(code, 1, flag)
            self.assertIn("forbidden action", err)

    def test_linux_plan_and_windows_readonly_execute_and_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lmp, lsha, lpkg = _make_manifest_fixture(root / "lnx", target_os="linux")
            empty_state = root / "empty-relay"
            empty_state.mkdir()
            code, out, err = self._run(
                [
                    "--role",
                    "linux-relay-preflight",
                    "--approved-endpoint",
                    "http://127.0.0.1:18888",
                    "--shiro-route-ref",
                    "SHIRO-ROUTE-CONFIRMED-01",
                    "--manifest",
                    str(lmp),
                    "--manifest-sha256",
                    lsha,
                    "--package-dir",
                    str(lpkg),
                    "--expect-os",
                    "linux",
                    "--expect-arch",
                    "x86_64",
                    "--state-dir",
                    str(empty_state),
                    "--bind",
                    "127.0.0.1",
                    "--port",
                    "18888",
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["live_execution"], "NOT_EXECUTED_PLAN_ONLY")
            self.assertNotIn(str(empty_state), out)

            # linux-relay-preflight refuses --execute (never spawns relay)
            code, _, _ = self._run(
                [
                    "--role",
                    "linux-relay-preflight",
                    "--approved-endpoint",
                    "http://127.0.0.1:18888",
                    "--shiro-route-ref",
                    "SHIRO-ROUTE-CONFIRMED-01",
                    "--manifest",
                    str(lmp),
                    "--manifest-sha256",
                    lsha,
                    "--package-dir",
                    str(lpkg),
                    "--expect-os",
                    "linux",
                    "--expect-arch",
                    "x86_64",
                    "--state-dir",
                    str(empty_state),
                    "--execute",
                ]
            )
            self.assertEqual(code, 1)

            # windows-client-preflight --execute permits non-empty running lab dir read-only
            wmp, wsha, wpkg = _make_manifest_fixture(root / "win", target_os="windows")
            win_state = root / "win-running"
            win_state.mkdir()
            (win_state / "replica.db").write_bytes(b"sqlite")
            tok = win_state / "control.token"
            tok.write_text("synthetic-tok-value", encoding="utf-8")
            fake_env = _envelope("hybrid", 1, ["http://127.0.0.1:19888"])
            with patch.object(lab_kit, "fetch_loopback_json", return_value=fake_env) as mock_get:
                code, out, err = self._run(
                    [
                        "--role",
                        "windows-client-preflight",
                        "--approved-endpoint",
                        "http://127.0.0.1:19888",
                        "--shiro-route-ref",
                        "SHIRO-ROUTE-CONFIRMED-01",
                        "--manifest",
                        str(wmp),
                        "--manifest-sha256",
                        wsha,
                        "--package-dir",
                        str(wpkg),
                        "--expect-os",
                        "windows",
                        "--expect-arch",
                        "x86_64",
                        "--state-dir",
                        str(win_state),
                        "--project-id",
                        "pp-mixed-lab-02",
                        "--mcp-base-url",
                        "http://127.0.0.1:18787",
                        "--control-token-file",
                        str(tok),
                        "--execute",
                    ]
                )
            self.assertEqual(code, 0, err)
            self.assertEqual(mock_get.call_count, 2)
            self.assertNotIn("synthetic-tok-value", out)

            # Verifier CLI pass + fail
            snap_file = root / "snaps.json"
            snap_file.write_text(json.dumps(_valid_snapshots()), encoding="utf-8")
            code, out, err = self._run(
                [
                    "--role",
                    "verifier",
                    "--approved-endpoint",
                    "http://127.0.0.1:19888",
                    "--shiro-route-ref",
                    "SHIRO-ROUTE-CONFIRMED-01",
                    "--snapshots-json",
                    str(snap_file),
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["live_cross_machine"], "PASS")

    def test_target_commit_and_tree_parameterization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            alt_commit = "7" * 40
            alt_tree = "6" * 40
            mp, sha, pkg = _make_manifest_fixture(
                root / "alt", target_os="linux", commit=alt_commit, tree=alt_tree
            )
            with patch.dict(
                os.environ,
                {"PEERPACT_TARGET_COMMIT": alt_commit, "PEERPACT_TARGET_TREE": alt_tree},
            ):
                res = lab_kit.verify_test_only_manifest(
                    mp, sha, package_dir=pkg, expect_os="linux", expect_arch="x86_64"
                )
            self.assertEqual(res["commit"], alt_commit)
            self.assertEqual(res["tree"], alt_tree)


if __name__ == "__main__":
    unittest.main()
