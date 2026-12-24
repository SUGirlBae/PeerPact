#!/usr/bin/env python3
"""Offline unit tests for PP-REMOTE-02 QA02-M2b mixed_lab_c7915/lab_kit.py."""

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
    wake_wait_executed: bool = False,
    root_adapter: bool = True,
    with_baseline_ref: bool = True,
    node_bytes: bytes | None = None,
    relay_bytes: bytes | None = None,
    adapter_bytes: bytes | None = None,
    raw_override: bytes | None = None,
) -> tuple[Path, str, Path]:
    pkg = root / "pkg"
    adapter_dir = pkg if root_adapter else pkg / "plugin" / "scripts"
    adapter_dir.mkdir(parents=True, exist_ok=True)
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
        adapter_bytes = b"// wake_wait wake_wait /v1/wake/wait synthetic-adapter\n"

    node_path = pkg / f"peerpact-node{suffix}"
    relay_path = pkg / f"peerpact-relay{suffix}"
    adapter_path = adapter_dir / "wake-wait-mcp.mjs"
    node_path.write_bytes(node_bytes)
    relay_path.write_bytes(relay_bytes)
    adapter_path.write_bytes(adapter_bytes)

    manifest_obj: dict = {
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
        "wake_wait_executed": wake_wait_executed,
    }
    if with_baseline_ref:
        base_raw = b'{"schema":1,"kind":"baseline"}\n'
        (pkg / "LAB-TEST-CANDIDATE.json").write_bytes(base_raw)
        manifest_obj["baseline_manifest_ref"] = "LAB-TEST-CANDIDATE.json"
        manifest_obj["baseline_manifest_sha256"] = hashlib.sha256(base_raw).hexdigest()

    raw = (
        raw_override
        if raw_override is not None
        else json.dumps(manifest_obj, indent=2).encode("utf-8")
    )
    mp = pkg / "TEST-ONLY-MANIFEST.json"
    mp.write_bytes(raw)
    return mp, hashlib.sha256(raw).hexdigest(), pkg


def _envelope(mode: str, revision: int, relays: list[str]) -> dict:
    return {
        "ok": True,
        "data": {
            "transport_state": "connected",
            "transport_policy": {
                "project_id": "pp-mixed-c7915-01",
                "mode": mode,
                "revision": revision,
                "approved_relays": relays,
            },
        },
    }


def _valid_snapshots() -> dict:
    base = "http://127.0.0.1:19888"
    return {
        "identity_pre": {"device_fp": FP_WIN, "project_id": "pp-mixed-c7915-01", "pins": {FP_LNX: PUB_LNX}},
        "identity_post": {"device_fp": FP_WIN, "project_id": "pp-mixed-c7915-01", "pins": {FP_LNX: PUB_LNX}},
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
            "second_writer_same_state_refused": True,
            "production_untouched": True,
            "historical_trial_untouched": True,
        },
    }


class GuardrailTests(unittest.TestCase):
    def test_c7915_manifest_locks_commit_and_rejects_prior_commits_and_rc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mp, sha, pkg = _make_manifest_fixture(root, target_os="linux")
            res = lab_kit.verify_test_only_manifest(
                mp, sha, package_dir=pkg, expect_os="linux", expect_arch="x86_64"
            )
            self.assertEqual(res["commit"], lab_kit.TARGET_COMMIT)
            self.assertEqual(res["tree"], lab_kit.TARGET_TREE)
            self.assertEqual(res["kind"], "test-only")
            self.assertEqual(res["release_approval"], "BLOCKED")
            self.assertFalse(res["wake_wait_executed"])
            self.assertEqual(res["static_markers"]["node"]["/v1/wake/wait"]["count"], 1)
            self.assertEqual(res["static_markers"]["wake_wait"]["wake_wait"]["count"], 2)

            # Windows PE fixture passes
            wmp, wsha, wpkg = _make_manifest_fixture(
                root / "win", target_os="windows", root_adapter=False, with_baseline_ref=False
            )
            self.assertEqual(
                lab_kit.verify_test_only_manifest(
                    wmp, wsha, package_dir=wpkg, expect_os="windows", expect_arch="x86_64"
                )["os"],
                "windows",
            )

            # Rejects d665383a, 7bbe64df, c2a3eaab, fb8e8f4f
            for bad_commit in (
                "d665383a7886ac6344d842a2df9da5d9de5d5e63",
                "7bbe64df96850e4728c48aff3d2acc0e88d058b1",
                "c2a3eaab" + "0" * 32,
                "fb8e8f4f32b71f421406d30cdbd41e1557c50383",
            ):
                cmp, csha, cpkg = _make_manifest_fixture(
                    root / bad_commit[:8], commit=bad_commit
                )
                with self.assertRaises(lab_kit.GuardrailError, msg=bad_commit):
                    lab_kit.verify_test_only_manifest(cmp, csha, package_dir=cpkg)

            # Rejects kind='rc', release_approval != BLOCKED, wake_wait_executed=True, wrong tree
            rmp, rsha, rpkg = _make_manifest_fixture(root / "rc", kind="rc")
            with self.assertRaises(lab_kit.GuardrailError):
                lab_kit.verify_test_only_manifest(rmp, rsha, package_dir=rpkg)

            amp, asha, apkg = _make_manifest_fixture(
                root / "app", release_approval="APPROVED"
            )
            with self.assertRaises(lab_kit.GuardrailError):
                lab_kit.verify_test_only_manifest(amp, asha, package_dir=apkg)

            wemp, wesha, wepkg = _make_manifest_fixture(
                root / "we", wake_wait_executed=True
            )
            with self.assertRaises(lab_kit.GuardrailError):
                lab_kit.verify_test_only_manifest(wemp, wesha, package_dir=wepkg)

            tmp_m, tsha, tpkg = _make_manifest_fixture(root / "badtree", tree="1" * 40)
            with self.assertRaises(lab_kit.GuardrailError):
                lab_kit.verify_test_only_manifest(tmp_m, tsha, package_dir=tpkg)

            # Tampered baseline manifest detected
            (pkg / "LAB-TEST-CANDIDATE.json").write_bytes(b'{"tampered":true}')
            with self.assertRaises(lab_kit.GuardrailError):
                lab_kit.verify_test_only_manifest(mp, sha, package_dir=pkg)

    def test_route_endpoint_bind_state_and_forbidden_actions(self) -> None:
        with self.assertRaises(lab_kit.GuardrailError):
            lab_kit.validate_live_approval(None, "SHIRO-ROUTE-01")
        with self.assertRaises(lab_kit.GuardrailError):
            lab_kit.validate_live_approval("http://127.0.0.1:18888", None)
        with self.assertRaises(lab_kit.GuardrailError):
            lab_kit.validate_shiro_route_ref("HUNG-ONLY-ROUTE-01")
        with self.assertRaises(lab_kit.GuardrailError):
            lab_kit.validate_shiro_route_ref("shiro-bad." + "try" + "cloudflare.com")
        lab_kit.validate_live_approval("http://127.0.0.1:19888", "Shiro route #101")

        for bad_ip, bad_port in (
            ("0.0.0.0", 18888),
            ("::", 18888),
            ("127.0.0.1", 8787),
            ("127.0.0.1", 8788),
            ("127.0.0.1", 8789),
            ("127.0.0.1", 8790),
        ):
            with self.assertRaises(lab_kit.GuardrailError):
                lab_kit.validate_relay_bind(bad_ip, bad_port)
        with self.assertRaises(lab_kit.GuardrailError):
            lab_kit.validate_loopback_mcp_url("http://127.0.0.1:8787")
        with self.assertRaises(lab_kit.GuardrailError):
            lab_kit.validate_approved_endpoint("http://127.0.0.1:8788")
        for action in ("wake_wait", "invoke_adapter", "call_model", "allow_tcp_nodelay", "relabel_rc"):
            with self.assertRaises(lab_kit.GuardrailError):
                lab_kit.refuse_forbidden_action(action)


class EvaluatorAndRedactionTests(unittest.TestCase):
    def test_writer_fence_and_four_level_relay_ack_separation(self) -> None:
        res = lab_kit.evaluate_all_snapshots(_valid_snapshots())
        self.assertEqual(res["live_cross_machine"], "PASS")
        self.assertEqual(res["release_approval"], "BLOCKED")
        self.assertEqual(res["target_source_commit"], lab_kit.TARGET_COMMIT)
        self.assertTrue(res["checks"]["relay_ack_vs_board"]["offline_gap_observed"])
        self.assertFalse(res["checks"]["relay_ack_vs_board"]["evidence_levels"]["signed_receipt_verified"])

        # Fails if P0 writer-fence check not proven
        bad_fence = _valid_snapshots()
        bad_fence["cleanup"]["second_writer_same_state_refused"] = False
        self.assertEqual(lab_kit.evaluate_all_snapshots(bad_fence)["live_cross_machine"], "FAIL")

        # Fails if offline recipient had rows while relay ACK 200
        bad_gap = _valid_snapshots()
        bad_gap["relay_ack_vs_board"]["recipient_sqlite_rows_while_offline"] = 1
        self.assertEqual(lab_kit.evaluate_all_snapshots(bad_gap)["live_cross_machine"], "FAIL")

        # Handles non-dict entries safely
        bad_types = _valid_snapshots()
        bad_types["modes"] = ["x", None, 1]
        bad_types["cleanup"] = []
        self.assertEqual(lab_kit.evaluate_all_snapshots(bad_types)["live_cross_machine"], "FAIL")

    def test_redaction_strips_secrets_paths_ssh_keys_and_tunnel_hosts(self) -> None:
        fake_ssh = "ssh-" + "ed25519 " + ("A" * 44) + " lab@host"
        fake_tunnel = "demo-sub." + "try" + "cloudflare.com"
        fake_gh = "gh" + "p_" + "SYNTHETIC123456"
        redacted = lab_kit.redact_obj(
            {
                "text": f"{fake_ssh} {fake_tunnel} {fake_gh}",
                "relay_token": "tok-secret",
                "path": "/home/alice/state",
                "baseline_manifest_sha256": DIG_1,
                "commit": lab_kit.TARGET_COMMIT,
            }
        )
        s = json.dumps(redacted)
        for bad in ("AAAA", "demo-sub", fake_gh, "tok-secret", "/home/alice"):
            self.assertNotIn(bad, s)
        self.assertEqual(redacted["baseline_manifest_sha256"], DIG_1)
        self.assertEqual(redacted["commit"], lab_kit.TARGET_COMMIT)


class CliTests(unittest.TestCase):
    def _run(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = lab_kit.run_cli(argv)
        return code, out.getvalue(), err.getvalue()

    def test_preflight_default_ports_and_windows_readonly_execute(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mp, sha, pkg = _make_manifest_fixture(root / "lnx", target_os="linux")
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
                ]
            )
            self.assertEqual(code, 0, err)
            data = json.loads(out)
            self.assertEqual(data["live_cross_machine"], lab_kit.NOT_RUN_STATUS)
            self.assertEqual(data["planned_loopback_ports"]["remote_linux_relay"], 18888)
            self.assertEqual(data["planned_loopback_ports"]["windows_ssh_forward"], 19888)
            self.assertFalse(data["planned_loopback_ports"]["started"])
            self.assertNotIn(str(root), out)

            wmp, wsha, wpkg = _make_manifest_fixture(root / "win", target_os="windows")
            win_state = root / "win-run"
            win_state.mkdir()
            (win_state / "replica.db").write_bytes(b"db")
            tok = win_state / "control.token"
            tok.write_text("synthetic-ctrl-tok", encoding="utf-8")
            with patch.object(
                lab_kit,
                "fetch_loopback_json",
                return_value=_envelope("hybrid", 1, ["http://127.0.0.1:19888"]),
            ) as mock_get:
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
                        "pp-mixed-c7915-01",
                        "--mcp-base-url",
                        "http://127.0.0.1:18787",
                        "--control-token-file",
                        str(tok),
                        "--execute",
                    ]
                )
            self.assertEqual(code, 0, err)
            self.assertEqual(mock_get.call_count, 2)
            self.assertNotIn("synthetic-ctrl-tok", out)

    def test_target_commit_and_tree_parameterization_via_cli_and_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            alt_commit = "9" * 40
            alt_tree = "8" * 40
            mp, sha, pkg = _make_manifest_fixture(
                root / "alt",
                target_os="linux",
                commit=alt_commit,
                tree=alt_tree,
                with_baseline_ref=False,
            )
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
                    "--target-commit",
                    alt_commit,
                    "--target-tree",
                    alt_tree,
                ]
            )
            self.assertEqual(code, 0, err)
            data = json.loads(out)
            self.assertEqual(data["target_source_commit"], alt_commit)
            self.assertEqual(data["tree"], alt_tree)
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
