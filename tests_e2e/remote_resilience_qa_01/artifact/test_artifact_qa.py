"""Offline unit tests for M2 artifact QA harness, pure-Python BLAKE3, and relay proxy."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

ARTIFACT_DIR = Path(__file__).resolve().parent
if str(ARTIFACT_DIR) not in sys.path:
    sys.path.insert(0, str(ARTIFACT_DIR))

import blake3_ref  # noqa: E402
import relay_proxy  # noqa: E402
import run_artifact_qa as qa  # noqa: E402


class TestBlake3Ref(unittest.TestCase):
    def test_empty_vector(self) -> None:
        # Official BLAKE3 test vector for empty input (32-byte digest).
        self.assertEqual(
            blake3_ref.hash_bytes(b""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        )

    def test_input_len_3_official_vector(self) -> None:
        # Official BLAKE3 test vector input_len=3: bytes([0, 1, 2]).
        self.assertEqual(
            blake3_ref.hash_bytes(bytes([0, 1, 2])),
            "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f",
        )

    def test_multi_chunk_vectors(self) -> None:
        # Official BLAKE3-team/BLAKE3 test_vectors.json pattern: byte[i] = i % 251.
        cases = [
            (1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"),
            (1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"),
            (2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"),
            (2049, "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"),
            (3072, "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2"),
            (102400, "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085"),
        ]
        for length, expected in cases:
            vec = bytes(i % 251 for i in range(length))
            self.assertEqual(blake3_ref.hash_bytes(vec), expected, f"length={length}")

    def test_streaming_matches_oneshot(self) -> None:
        data = bytes((i * 37 + 13) % 251 for i in range(70_000))
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.bin"
            p.write_bytes(data)
            self.assertEqual(blake3_ref.hash_file(p), blake3_ref.hash_bytes(data))


class TestQaHelpers(unittest.TestCase):
    def test_loopback_validators(self) -> None:
        self.assertEqual(qa.validate_loopback_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(qa.validate_loopback_url("http://127.0.0.1:18080"), "http://127.0.0.1:18080")
        for bad_host in ("0.0.0.0", "localhost", "192.168.1.10", "::"):
            with self.assertRaises(qa.QaFailure):
                qa.validate_loopback_host(bad_host)
        for bad_url in ("https://relay.example.com", "http://0.0.0.0:8788", "http://127.0.0.1:0"):
            with self.assertRaises(qa.QaFailure):
                qa.validate_loopback_url(bad_url)

    def test_forbidden_marker_rejected(self) -> None:
        with self.assertRaises(qa.QaFailure):
            qa.check_safe_path(Path("/tmp/old-2f72f9d1-dir"))
        qa.check_safe_path(Path("/tmp/clean-qa-dir"))

    def test_secret_redaction_preserves_hashes(self) -> None:
        fake_bearer = "a1b2c3d4e5f6" * 3
        fake_sha = "f" * 64
        sample = {
            "source_sha256": fake_sha,
            "authorization": f"Bearer {fake_bearer}",
            "relay_token": fake_bearer,
            "log": f"Authorization: Bearer {fake_bearer} PEERPACT_RELAY_TOKEN={fake_bearer} ghp_1234567890abcdef",
            "pem": "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
        }
        redacted = qa.redact_value(sample, (fake_bearer,))
        self.assertEqual(redacted["source_sha256"], fake_sha)
        self.assertEqual(redacted["authorization"], "[REDACTED]")
        self.assertEqual(redacted["relay_token"], "[REDACTED]")
        self.assertNotIn(fake_bearer, redacted["log"])
        self.assertNotIn("ghp_1234567890abcdef", redacted["log"])
        self.assertIn("[REDACTED_PRIVATE_KEY]", redacted["pem"])

    def test_deterministic_nonzero_payload(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "a.bin"
            p2 = Path(td) / "b.bin"
            i1 = qa.write_deterministic_payload(p1, 200_000, chunk_bytes=32_768)
            i2 = qa.write_deterministic_payload(p2, 200_000, chunk_bytes=65_536)
            self.assertEqual(i1["sha256"], i2["sha256"])
            self.assertEqual(i1["size_bytes"], 200_000)
            data = p1.read_bytes()
            self.assertNotIn(0, data)
            self.assertEqual(hashlib.sha256(data).hexdigest(), i1["sha256"])

    def test_binary_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bin"
            p.write_bytes(b"hello")
            before = qa.binary_fingerprint(p)
            qa.verify_binary_unchanged(before, p)
            p.write_bytes(b"world")
            with self.assertRaises(qa.QaFailure):
                qa.verify_binary_unchanged(before, p)

    def test_vm_hwm_and_receipt_analysis(self) -> None:
        self.assertEqual(qa.parse_vm_hwm_kib("Name:\ttest\nVmHWM:\t   42128 kB\nVmRSS:\t 100 kB\n"), 42128)
        self.assertIsNone(qa.parse_vm_hwm_kib("Name:\ttest\n"))
        raw = json.dumps([
            {"kind": "chunk", "counter": 10},
            {"kind": "chunk", "counter": 11},
            {"kind": "heartbeat", "counter": 12},
        ])
        res = qa.analyze_committed_receipts_raw(raw)
        self.assertEqual(res["count"], 3)
        self.assertTrue(res["within_cap_256"])
        self.assertEqual(res["frame_kinds"], {"chunk": 2, "heartbeat": 1})
        self.assertEqual((res["min_counter"], res["max_counter"]), (10, 12))
        over = json.dumps([{"kind": "chunk", "counter": i} for i in range(257)])
        self.assertFalse(qa.analyze_committed_receipts_raw(over)["within_cap_256"])

    def test_extrapolation_gate_2gib(self) -> None:
        fast = qa.extrapolate_2gib(64 * 1024 * 1024, 1024, 30.0, downtime_s=0.0, free_gib=20.0)
        self.assertTrue(fast["eligible_for_2gib"])
        self.assertAlmostEqual(fast["extrapolated_2gib_seconds"], 960.0, delta=0.5)
        slow = qa.extrapolate_2gib(64 * 1024 * 1024, 1024, 60.0, downtime_s=0.0, free_gib=20.0)
        self.assertFalse(slow["gate_time_ok"])
        self.assertFalse(slow["eligible_for_2gib"])
        low_disk = qa.extrapolate_2gib(64 * 1024 * 1024, 1024, 30.0, downtime_s=0.0, free_gib=5.0)
        self.assertFalse(low_disk["gate_disk_ok"])
        self.assertFalse(low_disk["eligible_for_2gib"])


class TestRelayProxy(unittest.TestCase):
    def test_proxy_forwards_and_drops_one_data_submit(self) -> None:
        received: list[tuple[str, int]] = []
        import threading

        ready = threading.Event()
        holder: dict[str, object] = {}

        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            head = await reader.readuntil(b"\r\n\r\n")
            first = head.split(b"\r\n", 1)[0].decode("latin1")
            method, target, _ = first.split(" ", 2)
            headers: dict[str, str] = {}
            for line in head[:-4].decode("latin1").split("\r\n")[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            cl = int(headers.get("content-length", "0"))
            body = await reader.readexactly(cl) if cl > 0 else b""
            received.append((f"{method} {target.split('?', 1)[0]}", len(body)))
            resp_body = json.dumps({"ok": True, "forwarded": True}).encode("utf-8")
            writer.write(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n"
                + f"content-length: {len(resp_body)}\r\nconnection: close\r\n\r\n".encode("ascii")
                + resp_body
            )
            await writer.drain()
            writer.close()

        async def run_upstream() -> None:
            stop = asyncio.Event()
            server = await asyncio.start_server(handle, "127.0.0.1", 0)
            holder["port"] = server.sockets[0].getsockname()[1]
            holder["loop"] = asyncio.get_running_loop()
            holder["stop"] = stop
            ready.set()
            await stop.wait()
            server.close()
            await server.wait_closed()

        t = threading.Thread(target=lambda: asyncio.run(run_upstream()), daemon=True)
        t.start()
        self.assertTrue(ready.wait(5))
        proxy = relay_proxy.LoopbackRelayProxy(
            upstream_port=int(holder["port"]),  # type: ignore[arg-type]
            data_submit_threshold=200,
        )
        base_url = proxy.start()
        try:
            # Normal health GET forwarded.
            with urllib.request.urlopen(f"{base_url}/health?x=1", timeout=5) as r:
                self.assertEqual(json.loads(r.read())["forwarded"], True)

            # Arm drop; small submit should pass through, large Data submit dropped once.
            proxy.arm_drop_next_data_submit()
            small = json.dumps({"watermark": 1, "ciphertext": "aa"}).encode("utf-8")
            req_s = urllib.request.Request(f"{base_url}/v1/relay/submit", data=small, method="POST")
            with urllib.request.urlopen(req_s, timeout=5) as r:
                self.assertEqual(json.loads(r.read())["forwarded"], True)

            big_ct = "ab" * 200
            big = json.dumps({"watermark": 2, "ciphertext": big_ct}).encode("utf-8")
            req_b = urllib.request.Request(f"{base_url}/v1/relay/submit", data=big, method="POST")
            with urllib.request.urlopen(req_b, timeout=5) as r:
                ack = json.loads(r.read())
                self.assertTrue(ack["ok"])
                self.assertEqual(ack["watermark"], 2)
                self.assertEqual(ack["ciphertext_len"], 200)
                self.assertEqual(ack["ciphertext_hash"], blake3_ref.hash_bytes(bytes.fromhex(big_ct)))
            self.assertTrue(proxy.wait_for_drop(1.0))

            # Second large submit must be forwarded (one-shot drop).
            big2 = json.dumps({"watermark": 3, "ciphertext": big_ct}).encode("utf-8")
            req_b2 = urllib.request.Request(f"{base_url}/v1/relay/submit", data=big2, method="POST")
            with urllib.request.urlopen(req_b2, timeout=5) as r:
                self.assertEqual(json.loads(r.read())["forwarded"], True)

            stats = proxy.stats()
            self.assertEqual(stats["drop_count"], 1)
            self.assertEqual(stats["dropped_watermarks"], [2])
            self.assertEqual(stats["data_submits_seen"], 2)
            self.assertEqual(stats["request_histogram"], {"GET /health": 1, "POST /v1/relay/submit": 3})
            self.assertEqual(len(received), 3)
        finally:
            proxy.stop()
            holder["loop"].call_soon_threadsafe(holder["stop"].set)  # type: ignore[union-attr]
            t.join(5)

    def test_proxy_rejects_non_loopback(self) -> None:
        with self.assertRaises(ValueError):
            relay_proxy.LoopbackRelayProxy(upstream_port=8788, bind_host="0.0.0.0")
        with self.assertRaises(ValueError):
            relay_proxy.LoopbackRelayProxy(upstream_port=8788, upstream_host="10.0.0.1")


if __name__ == "__main__":
    unittest.main()
