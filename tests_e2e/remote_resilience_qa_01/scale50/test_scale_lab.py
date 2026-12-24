#!/usr/bin/env python3
"""Offline unit tests for PeerPact Milestone 3 scale50 lab harness.

Does NOT launch peerpact-node or peerpact-relay binaries, does NOT bind public
ports, does NOT install TLS certs, and does NOT touch old trial data.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import run_scale_lab as lab  # noqa: E402


def _make_passing_metrics() -> dict:
    return {
        "nodes_total": 50,
        "nodes_connected_wss": 50,
        "idle_window_s": 28.1,
        "idle_drain_requests": 0,
        "idle_drain_report_delta": 0,
        "offline_expected": 8,
        "offline_delivered_exact_once": 8,
        "duplicate_messages": 0,
        "lost_messages": 0,
        "stuck_outbox_rows": 0,
        "graph": {
            "applicable": True,
            "authorized_expected": 16,
            "authorized_received_both_phases": 16,
            "unauthorized_metadata_leaks": 0,
            "body_leaks_on_observers": 0,
            "over_bound_test_applicable": True,
            "over_bound_policy_rejected": True,
        },
        "wake": {
            "plain_delta": 0,
            "prose_at_delta": 0,
            "unauth_sender_tested": True,
            "unauth_sender_delta": 0,
            "authorized_target_delta": 1,
            "wake_next_api_count": 1,
            "wake_next_matches_msg_id": True,
            "replay_frames_captured": 1,
            "replay_injected": True,
            "replay_delta": 0,
            "revoked_delta": 0,
            "wrong_agent_wakes": 0,
        },
        "resources": {
            "aggregate_peak_rss_bytes": 1500 * 1024 * 1024,
            "min_free_disk_bytes": 10 * 1024 * 1024 * 1024,
        },
        "cleanup": {
            "children_stopped": True,
            "lingering_processes": 0,
            "scratch_removed": True,
        },
    }


class RedactorTests(unittest.TestCase):
    def test_scrubs_secrets_and_preserves_route_paths(self) -> None:
        tok = "s" * 40
        r = lab.Redactor([tok])
        sample = (
            f"GET /v1/relay/ws?peer=abcd&sig=deadbeef&pubkey=1234&ts=999 "
            f"Authorization: Bearer abcdef1234567890 tok={tok} "
            f"ghp_{'A' * 30} github_pat_{'B' * 30} "
            "-----BEGIN EC PRIVATE KEY-----\nSECRET\n-----END EC PRIVATE KEY----- "
            '{"claimNonce":"0123456789abcdef0123456789abcdef"}'
        )
        out = r.scrub_text(sample)
        self.assertIn("GET /v1/relay/ws?peer=abcd", out)
        self.assertNotIn("deadbeef", out)
        self.assertNotIn("1234", out)
        self.assertNotIn("999", out)
        self.assertNotIn("abcdef1234567890", out)
        self.assertNotIn(tok, out)
        self.assertNotIn("ghp_", out)
        self.assertNotIn("github_pat_", out)
        self.assertNotIn("SECRET", out)
        self.assertNotIn("0123456789abcdef0123456789abcdef", out)

    def test_scrub_obj_nested(self) -> None:
        r = lab.Redactor(["my-ephemeral-token-12345"])
        obj = {"a": ["Bearer my-ephemeral-token-12345", {"k": "sig=abcdef"}]}
        clean = r.scrub_obj(obj)
        self.assertNotIn("my-ephemeral-token-12345", json.dumps(clean))


class PortAllocatorTests(unittest.TestCase):
    def test_excludes_reserved_ports_and_returns_unique(self) -> None:
        alloc = lab.PortAllocator(start=8785, end=9200)
        ports = [alloc.alloc() for _ in range(202)]
        self.assertEqual(len(ports), len(set(ports)))
        self.assertTrue(lab.RESERVED_PORTS.isdisjoint(ports))


class TopologyTests(unittest.TestCase):
    def test_topology_n2_n8_n50(self) -> None:
        for n in (2, 8, 50):
            topo = lab.select_topology(n)
            self.assertEqual(topo.n, n)
            self.assertEqual(topo.sender_a, 0)
            self.assertEqual(topo.receiver_b, 1)
            self.assertGreaterEqual(len(topo.offline_nodes), 1)
            # Every offline node must have at least one online paired neighbor.
            off_set = set(topo.offline_nodes)
            adj: dict[int, set[int]] = {i: set() for i in range(n)}
            for u, v in topo.pair_edges:
                self.assertNotEqual(u, v)
                adj[u].add(v)
                adj[v].add(u)
            for off in topo.offline_nodes:
                online_neighbors = [p for p in adj[off] if p not in off_set]
                self.assertTrue(online_neighbors, f"offline node {off} has no online neighbor for N={n}")

        t50 = lab.select_topology(50)
        self.assertEqual(len(t50.auth_observers), 16)
        self.assertIsNotNone(t50.extra_obs_17)
        self.assertIsNotNone(t50.unauth_sender)
        self.assertIsNotNone(t50.revoked_sender)
        roles = (
            [t50.sender_a, t50.receiver_b]
            + t50.auth_observers
            + [t50.extra_obs_17, t50.unauth_sender, t50.revoked_sender]
            + t50.bystanders
        )
        self.assertEqual(sorted(roles), list(range(50)))


class CertGenerationTests(unittest.TestCase):
    def test_ephemeral_ca_and_san_cert(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tls_dir = Path(td) / "tls"
            paths = lab.generate_ephemeral_ca_and_cert(tls_dir)
            self.assertEqual(stat.S_IMODE(tls_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(paths["ca_key"].stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(paths["server_key"].stat().st_mode), 0o600)

            res = subprocess.run(
                ["openssl", "x509", "-in", str(paths["server_crt"]), "-noout", "-text"],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("IP Address:127.0.0.1", res.stdout)
            self.assertIn("DNS:localhost", res.stdout)


class WsFrameCodecTests(unittest.TestCase):
    def test_roundtrip_and_partial_feed(self) -> None:
        payloads = [b"hello", b"x" * 300, b"y" * 70000]
        wire = b"".join(lab.encode_ws_frame(0x1, p, mask=(i % 2 == 1)) for i, p in enumerate(payloads))
        parser = lab.WsFrameParser()
        got: list[bytes] = []
        # Feed in awkward small chunks to test incremental reassembly.
        for pos in range(0, len(wire), 17):
            for frame in parser.feed(wire[pos : pos + 17]):
                self.assertEqual(frame.opcode, 0x1)
                got.append(frame.payload)
        self.assertEqual(got, payloads)


class _FakeUpstream:
    """Minimal loopback HTTP + WS server for unit-testing LoopbackTlsProxy."""

    def __init__(self) -> None:
        self.port = lab.PortAllocator().alloc()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._stop: asyncio.Event | None = None
        self.ws_received: list[bytes] = []

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout=5):
            raise RuntimeError("fake upstream failed to start")

    def stop(self) -> None:
        if self._loop and self._stop and not self._loop.is_closed():
            self._loop.call_soon_threadsafe(self._stop.set)
        if self._thread:
            self._thread.join(timeout=5)

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)
        loop.run_until_complete(self._serve())
        loop.close()

    async def _serve(self) -> None:
        self._stop = asyncio.Event()
        srv = await asyncio.start_server(self._handle, "127.0.0.1", self.port, reuse_address=True)
        self._ready.set()
        await self._stop.wait()
        srv.close()
        await srv.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                text = head.decode("latin-1")
                lines = text.split("\r\n")
                method, target, _ver = lines[0].split(" ", 2)
                hdrs = {}
                for ln in lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                if hdrs.get("upgrade", "").lower() == "websocket":
                    key = hdrs["sec-websocket-key"]
                    accept = base64.b64encode(
                        hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0C5DC85B").encode()).digest()
                    ).decode()
                    writer.write(
                        (
                            "HTTP/1.1 101 Switching Protocols\r\n"
                            "Upgrade: websocket\r\n"
                            "Connection: Upgrade\r\n"
                            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                        ).encode()
                    )
                    await writer.drain()
                    # Push one initial frame from upstream -> client.
                    writer.write(lab.encode_ws_frame(0x1, b'{"seq":1,"opaque":"abc"}', mask=False))
                    await writer.drain()
                    parser = lab.WsFrameParser()
                    while True:
                        chunk = await reader.read(4096)
                        if not chunk:
                            return
                        for frame in parser.feed(chunk):
                            if frame.opcode == 0x1:
                                self.ws_received.append(frame.payload)
                elif "transfer-encoding" in hdrs and "chunked" in hdrs["transfer-encoding"].lower():
                    body = bytearray()
                    while True:
                        sz_line = await reader.readline()
                        sz = int(sz_line.split(b";", 1)[0].strip(), 16)
                        if sz == 0:
                            await reader.readline()
                            break
                        body.extend(await reader.readexactly(sz))
                        await reader.readexactly(2)
                    resp = json.dumps({"echo": body.decode()}).encode()
                    writer.write(
                        f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(resp)}\r\n\r\n".encode()
                        + resp
                    )
                    await writer.drain()
                else:
                    path = lab.strip_query(target)
                    resp = json.dumps({"method": method, "path": path}).encode()
                    writer.write(
                        f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(resp)}\r\n\r\n".encode()
                        + resp
                    )
                    await writer.drain()
                    if "close" in hdrs.get("connection", "").lower():
                        return
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            return
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class LoopbackTlsProxyTests(unittest.TestCase):
    def test_tls_trust_histogram_and_ws_replay(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            certs = lab.generate_ephemeral_ca_and_cert(Path(td) / "tls")
            upstream = _FakeUpstream()
            upstream.start()
            tls_port = lab.PortAllocator(start=upstream.port + 1).alloc()
            proxy = lab.LoopbackTlsProxy(tls_port, upstream.port, certs["server_crt"], certs["server_key"])
            proxy.start()
            try:
                # 1. Untrusted client (no lab CA) must fail TLS verification.
                bad_ctx = ssl.create_default_context()
                with self.assertRaises(urllib.error.URLError):
                    urllib.request.urlopen(f"https://127.0.0.1:{tls_port}/health", context=bad_ctx, timeout=5)

                # 2. Trusted client using ephemeral lab CA succeeds & records clean histogram.
                good_ctx = ssl.create_default_context(cafile=str(certs["ca_crt"]))
                proxy.reset_idle_window()
                with urllib.request.urlopen(
                    f"https://127.0.0.1:{tls_port}/v1/relay/drain?project_id=p&sig=SECRETVAL",
                    context=good_ctx,
                    timeout=5,
                ) as resp:
                    self.assertEqual(resp.status, 200)
                idle = proxy.stop_idle_window()
                self.assertEqual(idle["drain_requests"], 1)
                self.assertEqual(idle["http_histogram"], {"GET /v1/relay/drain": 1})
                self.assertNotIn("SECRETVAL", json.dumps(idle))

                # 3. WS capture + replay injects exact frame cleanly.
                proxy.arm_ws_capture("proj-x", "aabbccdd")
                raw_sock = __import__("socket").create_connection(("127.0.0.1", tls_port), timeout=5)
                tls_sock = good_ctx.wrap_socket(raw_sock, server_hostname="127.0.0.1")
                try:
                    key = base64.b64encode(os.urandom(16)).decode()
                    tls_sock.sendall(
                        (
                            "GET /v1/relay/ws?project_id=proj-x&peer=aabbccdd&sig=TOPSCRET HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{tls_port}\r\n"
                            "Upgrade: websocket\r\n"
                            "Connection: Upgrade\r\n"
                            f"Sec-WebSocket-Key: {key}\r\n"
                            "Sec-WebSocket-Version: 13\r\n\r\n"
                        ).encode()
                    )
                    buf = b""
                    while b"\r\n\r\n" not in buf:
                        buf += tls_sock.recv(4096)
                    self.assertIn(b"101 Switching Protocols", buf)
                    after_hdr = buf.split(b"\r\n\r\n", 1)[1]
                    parser = lab.WsFrameParser()
                    frames = parser.feed(after_hdr)
                    while not frames:
                        frames = parser.feed(tls_sock.recv(4096))
                    self.assertEqual(frames[0].payload, b'{"seq":1,"opaque":"abc"}')
                    self.assertTrue(proxy.replay_last_ws_frame("proj-x", "aabbccdd"))
                    replayed = parser.feed(tls_sock.recv(4096))
                    self.assertEqual(replayed[0].payload, b'{"seq":1,"opaque":"abc"}')
                finally:
                    tls_sock.close()
                proxy.disarm_ws_capture()
            finally:
                proxy.stop()
                upstream.stop()


class DbInspectionTests(unittest.TestCase):
    def test_inspect_node_db_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "replica.db"
            con = sqlite3.connect(db)
            con.executescript(
                """
                CREATE TABLE messages (
                  msg_id TEXT PRIMARY KEY, project_id TEXT, channel_id TEXT,
                  seq INTEGER, author_fp TEXT, kind TEXT, body_json TEXT,
                  ref_seq INTEGER, created_at INTEGER, received_at INTEGER
                );
                CREATE TABLE outbox (
                  msg_id TEXT PRIMARY KEY, project_id TEXT, peer_fp TEXT,
                  frame_blob BLOB, attempts INTEGER, next_attempt_at INTEGER,
                  acked_at INTEGER, created_at INTEGER
                );
                CREATE TABLE telemetry_events (
                  event_id TEXT PRIMARY KEY, project_id TEXT, kind TEXT,
                  severity TEXT, peer_fp TEXT, detail_json TEXT, created_at INTEGER
                );
                CREATE TABLE direct_wake_projections (
                  projection_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                  grant_id TEXT, project_id TEXT, msg_id TEXT UNIQUE,
                  author_fp TEXT, status TEXT
                );
                INSERT INTO messages VALUES ('m1','p','p:g',1,'a','board','{"text":"hello"}',NULL,1,1);
                INSERT INTO messages VALUES ('m2','p','p:g',2,'a','board','{"text":"hello"}',NULL,2,2);
                INSERT INTO outbox VALUES ('o1','p','b',X'01',1,1,NULL,1);
                INSERT INTO telemetry_events VALUES ('e1','p','graph.board.observe.v1','info','a','{"phase":"local_persisted"}',1);
                INSERT INTO telemetry_events VALUES ('e2','p','graph.board.observe.v1','info','b','{"phase":"recipient_persisted"}',2);
                INSERT INTO direct_wake_projections(grant_id,project_id,msg_id,author_fp,status) VALUES ('g1','p','m1','a','pending');
                """
            )
            con.commit()
            con.close()

            info = lab.inspect_node_db(db, "p", ["secret-canary"])
            self.assertEqual(info["messages_count"], 2)
            self.assertEqual(info["duplicate_msg_ids"], 0)
            self.assertEqual(info["duplicate_message_bodies"], 1)
            self.assertEqual(info["stuck_outbox_rows"], 1)
            self.assertEqual(info["graph_obs_rows"], 2)
            self.assertEqual(info["graph_obs_phases"], {"local_persisted": 1, "recipient_persisted": 1})
            self.assertEqual(info["wake_projection_count"], 1)
            self.assertEqual(info["canary_hits_messages"], 0)


class ThresholdEvaluationTests(unittest.TestCase):
    def test_all_pass(self) -> None:
        v = lab.evaluate_thresholds(_make_passing_metrics())
        self.assertTrue(v["all_passed"], v["checks"])

    def test_failures_detected(self) -> None:
        cases = [
            ("wss_connected_all", lambda m: m.__setitem__("nodes_connected_wss", 49)),
            ("idle_window_duration", lambda m: m.__setitem__("idle_window_s", 20.0)),
            ("idle_zero_drain_proxy", lambda m: m.__setitem__("idle_drain_requests", 1)),
            ("idle_zero_drain_node_report_delta", lambda m: m.__setitem__("idle_drain_report_delta", 2)),
            ("offline_recovery_across_relay_restart", lambda m: m.__setitem__("offline_delivered_exact_once", 7)),
            ("zero_duplicate_messages", lambda m: m.__setitem__("duplicate_messages", 1)),
            ("zero_lost_messages", lambda m: m.__setitem__("lost_messages", 1)),
            ("zero_stuck_outbox_rows", lambda m: m.__setitem__("stuck_outbox_rows", 1)),
            ("graph_authorized_fanout", lambda m: m["graph"].__setitem__("authorized_received_both_phases", 15)),
            ("graph_zero_unauthorized_metadata_leaks", lambda m: m["graph"].__setitem__("unauthorized_metadata_leaks", 1)),
            ("graph_zero_body_leaks", lambda m: m["graph"].__setitem__("body_leaks_on_observers", 1)),
            ("graph_max_peers_16_bound_rejected", lambda m: m["graph"].__setitem__("over_bound_policy_rejected", False)),
            ("wake_plain_zero", lambda m: m["wake"].__setitem__("plain_delta", 1)),
            ("wake_prose_at_zero", lambda m: m["wake"].__setitem__("prose_at_delta", 1)),
            ("wake_unauth_sender_zero", lambda m: m["wake"].__setitem__("unauth_sender_delta", 1)),
            ("wake_authorized_target_exact_one", lambda m: m["wake"].__setitem__("authorized_target_delta", 0)),
            ("wake_next_api_matches_target", lambda m: m["wake"].__setitem__("wake_next_matches_msg_id", False)),
            ("wake_replay_frame_injected", lambda m: m["wake"].__setitem__("replay_injected", False)),
            ("wake_replay_zero", lambda m: m["wake"].__setitem__("replay_delta", 1)),
            ("wake_revoked_grant_zero", lambda m: m["wake"].__setitem__("revoked_delta", 1)),
            ("wake_zero_wrong_agent_wakes", lambda m: m["wake"].__setitem__("wrong_agent_wakes", 1)),
            ("aggregate_rss_under_6gib", lambda m: m["resources"].__setitem__("aggregate_peak_rss_bytes", 6 * 1024**3)),
            ("free_disk_ge_1_5gib", lambda m: m["resources"].__setitem__("min_free_disk_bytes", 1024**3)),
            ("zero_lingering_child_processes", lambda m: m["cleanup"].__setitem__("lingering_processes", 1)),
            ("scratch_cleaned", lambda m: m["cleanup"].__setitem__("scratch_removed", False)),
        ]
        for expected_check, mutator in cases:
            m = _make_passing_metrics()
            mutator(m)
            v = lab.evaluate_thresholds(m)
            self.assertFalse(v["all_passed"], f"expected fail for {expected_check}")
            self.assertFalse(v["checks"][expected_check]["pass"], f"check {expected_check} should fail")


if __name__ == "__main__":
    unittest.main()
