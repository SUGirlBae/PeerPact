"""Offline unit tests for QA02-M4 2048 MiB artifact endurance harness."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ARTIFACT_2G_DIR = Path(__file__).resolve().parent
if str(ARTIFACT_2G_DIR) not in sys.path:
    sys.path.insert(0, str(ARTIFACT_2G_DIR))

import run_artifact_2g as qa  # noqa: E402


class TestGuardrailsAndValidators(unittest.TestCase):
    def test_default_2gib_guardrails(self) -> None:
        bounds = qa.validate_guardrails(
            size_bytes=qa.TWO_GIB_BYTES,
            interrupt_fraction=0.60,
            min_free_gib=10.0,
            max_rss_gib=2.0,
            wall_timeout_s=5400.0,
        )
        self.assertEqual(bounds["total_chunks"], 32768)
        self.assertEqual(bounds["interrupt_target"], 19660)

    def test_rejects_oversize_and_weak_guards(self) -> None:
        with self.assertRaises(qa.QaFailure):
            qa.validate_guardrails(qa.TWO_GIB_BYTES + 1, 0.60, 10.0, 2.0, 5400.0)
        with self.assertRaises(qa.QaFailure):
            qa.validate_guardrails(qa.TWO_GIB_BYTES, 0.60, 9.9, 2.0, 5400.0)
        with self.assertRaises(qa.QaFailure):
            qa.validate_guardrails(qa.TWO_GIB_BYTES, 0.60, 10.0, 2.1, 5400.0)
        with self.assertRaises(qa.QaFailure):
            qa.validate_guardrails(qa.TWO_GIB_BYTES, 0.60, 10.0, 2.0, 5401.0)
        with self.assertRaises(qa.QaFailure):
            qa.validate_guardrails(1024, 0.60, 10.0, 2.0, 60.0)  # 1 chunk -> target cannot be < total

    def test_loopback_and_forbidden_paths(self) -> None:
        self.assertEqual(qa.validate_loopback_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(qa.validate_loopback_url("http://127.0.0.1:19123"), "http://127.0.0.1:19123")
        for bad_host in ("0.0.0.0", "localhost", "::", "10.0.0.5"):
            with self.assertRaises(qa.QaFailure):
                qa.validate_loopback_host(bad_host)
        for bad_url in ("https://example.com:443", "http://127.0.0.1:8788", "http://0.0.0.0:19123"):
            with self.assertRaises(qa.QaFailure):
                qa.validate_loopback_url(bad_url)
        with self.assertRaises(qa.QaFailure):
            qa.check_safe_path(Path("/tmp/old-2f72f9d1-data"))
        with self.assertRaises(qa.QaFailure):
            qa.check_safe_path(Path("/tmp/WakeTrial-dir"))
        qa.check_safe_path(Path("/tmp/clean-qa02-dir"))


class TestRedactionAndHelpers(unittest.TestCase):
    def test_redaction_strips_secrets_tunnels_ssh_and_home(self) -> None:
        fake_tok = "deadbeef" * 6
        fake_sha = "a" * 64
        sample = {
            "source_sha256": fake_sha,
            "authorization": f"Bearer {fake_tok}",
            "host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI1234567890",
            "tunnel_url": "https://fake-host.trycloudflare.com",
            "log": (
                f"Authorization: Bearer {fake_tok} "
                "https://sample-abc.trycloudflare.com "
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyMaterial1234567890 "
                "ghp_1234567890abcdef "
                "/home/antigravity/peerpact-qa-02/x"
            ),
            "pem": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
        }
        redacted = qa.redact_value(sample, (fake_tok,))
        self.assertEqual(redacted["source_sha256"], fake_sha)
        self.assertEqual(redacted["authorization"], "[REDACTED]")
        self.assertEqual(redacted["host_key"], "[REDACTED]")
        self.assertEqual(redacted["tunnel_url"], "[REDACTED]")
        self.assertNotIn(fake_tok, redacted["log"])
        self.assertNotIn("trycloudflare.com", redacted["log"])
        self.assertNotIn("AAAAIFakeKeyMaterial", redacted["log"])
        self.assertNotIn("ghp_1234567890abcdef", redacted["log"])
        self.assertNotIn("/home/antigravity", redacted["log"])
        self.assertIn("<HOME>", redacted["log"])
        self.assertIn("[REDACTED_PRIVATE_KEY]", redacted["pem"])

    def test_deterministic_nonzero_payload_invariant_to_chunk_size(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "a.bin"
            p2 = Path(td) / "b.bin"
            i1 = qa.write_deterministic_payload(p1, 200_000, chunk_bytes=32_768)
            i2 = qa.write_deterministic_payload(p2, 200_000, chunk_bytes=65_536)
            self.assertEqual(i1["sha256"], i2["sha256"])
            raw = p1.read_bytes()
            self.assertNotIn(0, raw)
            self.assertNotIn(255, raw)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), i1["sha256"])

    def test_parse_b3sum_and_missing_rlib_fallback(self) -> None:
        digest, length = qa.parse_b3sum_output(f"{qa.OFFICIAL_BLAKE3_EMPTY} 0\n")
        self.assertEqual(digest, qa.OFFICIAL_BLAKE3_EMPTY)
        self.assertEqual(length, 0)
        with self.assertRaises(qa.QaFailure):
            qa.parse_b3sum_output("not-a-hash 10\n")
        with tempfile.TemporaryDirectory() as td:
            fake_wt = Path(td) / "wt"
            fake_sc = Path(td) / "scratch"
            fake_wt.mkdir()
            fake_sc.mkdir()
            info = qa.compile_standalone_blake3_helper(fake_wt, fake_sc, allow_pure_rust_fallback=False)
            self.assertFalse(info["available"])
            self.assertIn("libblake3", info["fallback_reason"])
            with self.assertRaises(qa.QaFailure):
                qa.compile_standalone_blake3_helper(fake_wt, fake_wt / "inside")

    def test_proc_rss_and_progress_sample(self) -> None:
        rss, hwm = qa.parse_proc_rss_kib("Name:\tpeerpact\nVmHWM:\t   51200 kB\nVmRSS:\t   40960 kB\n")
        self.assertEqual((rss, hwm), (40960, 51200))
        sample = qa.compute_progress_sample(
            phase="pre_interrupt",
            elapsed_s=130.0,
            received_chunks=1000,
            prev_elapsed_s=65.0,
            prev_chunks=500,
            rss_a_kib=40000,
            rss_b_kib=30000,
            hwm_a_kib=45000,
            hwm_b_kib=35000,
            free_gib=78.5,
            scratch_bytes=123456,
            db_bytes_a=1000,
            wal_bytes_a=2000,
            db_bytes_b=3000,
            wal_bytes_b=4000,
        )
        self.assertEqual(sample["window_chunks"], 500)
        self.assertAlmostEqual(sample["window_ms_per_chunk"], 130.0, delta=0.1)
        self.assertEqual(sample["free_disk_gib"], 78.5)

    def test_receipts_cap_and_binary_tamper(self) -> None:
        raw_ok = json.dumps([{"kind": "chunk", "counter": i} for i in range(256)])
        r_ok = qa.analyze_committed_receipts_raw(raw_ok)
        self.assertEqual(r_ok["count"], 256)
        self.assertTrue(r_ok["within_cap_256"])
        raw_over = json.dumps([{"kind": "chunk", "counter": i} for i in range(257)])
        self.assertFalse(qa.analyze_committed_receipts_raw(raw_over)["within_cap_256"])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bin"
            p.write_bytes(b"v1")
            before = qa.binary_fingerprint(p)
            qa.verify_binary_unchanged(before, p)
            p.write_bytes(b"v2")
            with self.assertRaises(qa.QaFailure):
                qa.verify_binary_unchanged(before, p)


if __name__ == "__main__":
    unittest.main()
