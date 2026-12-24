#!/usr/bin/env python3
"""Offline unit tests for PeerPact PP-REMOTE-02 QA02-M3 durable E2E harness.

Never launches peerpact-node or peerpact-relay, never binds non-loopback ports,
never touches historical trials or live tunnels.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import run_durable_e2e as lab  # noqa: E402


def _passing_metrics() -> dict:
    return {
        "bidirectional": {
            "a_to_b": {
                "relay_ack_200": True,
                "sender_outbox_acked": True,
                "recipient_board_persisted": True,
            },
            "b_to_a": {
                "relay_ack_200": True,
                "sender_outbox_acked": True,
                "recipient_board_persisted": True,
                "reply_linkage_ok": True,
            },
        },
        "offline_recovery": {
            "pre_restart": {"relay_ack_200": True, "recipient_rows_while_offline": 0},
            "post_restart": {"relay_ack_200": True, "recipient_rows_while_offline": 0},
            "expected": 2,
            "delivered_exact_once": 2,
            "reply_after_recovery_ok": True,
        },
        "exactly_once": {
            "lost_ack_drop_injected": True,
            "lost_ack_submit_count": 2,
            "lost_ack_recipient_count": 1,
            "ws_replay_injected": True,
            "ws_replay_msg_count": 1,
            "ws_replay_wake_delta": 0,
        },
        "duplicate_messages": 0,
        "lost_messages": 0,
        "stuck_outbox_rows": 0,
        "graph": {
            "authorized_c_both_phases": True,
            "unauthorized_d_obs_rows": 0,
            "unauthorized_d_has_edge": False,
            "body_leaks": 0,
        },
        "wake": {
            "plain_delta": 0,
            "prose_at_delta": 0,
            "unauth_sender_delta": 0,
            "authorized_target_delta": 1,
            "wake_next_matches_msg_id": True,
            "revoked_delta": 0,
            "wrong_agent_wakes": 0,
        },
        "resources": {"min_free_disk_bytes": 20 * 1024**3},
        "cleanup": {"lingering_processes": 0, "scratch_removed": True},
    }


class RedactorTests(unittest.TestCase):
    def test_scrubs_secrets_ansi_home_and_tunnel(self) -> None:
        tok = "t" * 40
        fake_home = Path("/tmp/qa02-fake-home-user")
        r = lab.Redactor([tok], home_dir=fake_home)
        tunnel_host = "alpha-beta." + "try" + "cloudflare.com"
        pem_hdr = "-----BEGIN " + "PRIVATE KEY-----"
        pem_ftr = "-----END " + "PRIVATE KEY-----"
        raw = (
            f"\x1b[32mINFO\x1b[0m {fake_home}/dir host={tunnel_host} "
            f"Authorization: Bearer xyz123456789 tok={tok} "
            f"GET /v1/relay/ws?peer=abcd&sig=deadbeef&pubkey=1122&ts=333 "
            f"{pem_hdr}\nSECRET\n{pem_ftr} "
            '{"claimNonce":"0123456789abcdef0123456789abcdef"}'
        )
        out = r.scrub_text(raw)
        self.assertNotIn("\x1b[", out)
        self.assertNotIn(str(fake_home), out)
        self.assertIn("<HOME>/dir", out)
        self.assertNotIn(tunnel_host, out)
        self.assertNotIn("xyz123456789", out)
        self.assertNotIn(tok, out)
        self.assertNotIn("deadbeef", out)
        self.assertNotIn("1122", out)
        self.assertNotIn("SECRET", out)
        self.assertNotIn("0123456789abcdef0123456789abcdef", out)
        self.assertIn("peer=abcd", out)


class PortAllocatorTests(unittest.TestCase):
    def test_disjoint_and_excludes_reserved(self) -> None:
        alloc = lab.PortAllocator(start=8785, end=8900)
        ports = [alloc.alloc() for _ in range(25)]
        self.assertEqual(len(ports), len(set(ports)))
        self.assertTrue(lab.RESERVED_PORTS.isdisjoint(ports))


class WsCodecTests(unittest.TestCase):
    def test_roundtrip_partial(self) -> None:
        payloads = [b"short", b"m" * 400, b"L" * 70000]
        wire = b"".join(lab.encode_ws_frame(0x1, p, mask=(i == 1)) for i, p in enumerate(payloads))
        parser = lab.WsFrameParser()
        got = []
        for idx in range(0, len(wire), 13):
            for f in parser.feed(wire[idx : idx + 13]):
                got.append(f.payload)
        self.assertEqual(got, payloads)


class _FakeRelayUpstream:
    def __init__(self) -> None:
        self.port = lab.PortAllocator().alloc()
        self.submit_hits = 0
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._stop: asyncio.Event | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout=5):
            raise RuntimeError("fake relay failed to start")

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
                lines = head.decode("latin-1").split("\r\n")
                method, target, _ = lines[0].split(" ", 2)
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
                            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                        ).encode()
                    )
                    writer.write(lab.encode_ws_frame(0x1, b'{"seq":7,"ct":"aa"}', mask=False))
                    await writer.drain()
                    while await reader.read(4096):
                        pass
                    return
                if "content-length" in hdrs:
                    await reader.readexactly(int(hdrs["content-length"]))
                if method == "POST" and lab.strip_query(target) == "/v1/relay/submit":
                    self.submit_hits += 1
                    body = json.dumps({"ok": True, "watermark": self.submit_hits, "delivery_seq": self.submit_hits, "ciphertext_len": 4}).encode()
                else:
                    body = b'{"ok":true}'
                writer.write(
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode()
                    + body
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


class LoopbackRelayProxyTests(unittest.TestCase):
    def test_lost_ack_drop_and_ws_replay(self) -> None:
        upstream = _FakeRelayUpstream()
        upstream.start()
        proxy_port = lab.PortAllocator(start=upstream.port + 1).alloc()
        proxy = lab.LoopbackRelayProxy(proxy_port, upstream.port)
        proxy.start()
        try:
            proxy.arm_drop_next_submit_ack()
            req = urllib.request.Request(
                f"http://127.0.0.1:{proxy_port}/v1/relay/submit",
                data=b'{"ciphertext":"aa"}',
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, 502)
            self.assertEqual(upstream.submit_hits, 1)
            self.assertEqual(len(proxy.get_dropped_submit_events()), 1)
            self.assertEqual(proxy.submit_200_count(), 1)

            # Retry gets normal 200 ACK.
            req2 = urllib.request.Request(
                f"http://127.0.0.1:{proxy_port}/v1/relay/submit",
                data=b'{"ciphertext":"aa"}',
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req2, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
            self.assertEqual(upstream.submit_hits, 2)
            self.assertEqual(proxy.submit_200_count(), 2)

            # WS capture + replay.
            proxy.arm_ws_capture("proj", "deadbeef")
            sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
            try:
                key = base64.b64encode(os.urandom(16)).decode()
                sock.sendall(
                    (
                        "GET /v1/relay/ws?project_id=proj&peer=deadbeef HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{proxy_port}\r\n"
                        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                    ).encode()
                )
                buf = b""
                while b"\r\n\r\n" not in buf:
                    buf += sock.recv(4096)
                parser = lab.WsFrameParser()
                frames = parser.feed(buf.split(b"\r\n\r\n", 1)[1])
                while not frames:
                    frames = parser.feed(sock.recv(4096))
                self.assertEqual(frames[0].payload, b'{"seq":7,"ct":"aa"}')
                self.assertTrue(proxy.replay_last_ws_frame("proj", "deadbeef"))
                replayed = parser.feed(sock.recv(4096))
                self.assertEqual(replayed[0].payload, b'{"seq":7,"ct":"aa"}')
            finally:
                sock.close()
            proxy.disarm_ws_capture()
        finally:
            proxy.stop()
            upstream.stop()


class DbInspectionTests(unittest.TestCase):
    def test_read_only_inspection(self) -> None:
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
                INSERT INTO messages VALUES ('m1','p','p:g',1,'a','board','{"text":"ok"}',NULL,1,1);
                INSERT INTO outbox VALUES ('m1','p','b',X'01',2,1,100,1);
                INSERT INTO outbox VALUES ('m2','p','b',X'02',1,2,NULL,2);
                INSERT INTO telemetry_events VALUES ('e1','p','graph.board.observe.v1','info','a','{"phase":"local_persisted"}',1);
                INSERT INTO direct_wake_projections(grant_id,project_id,msg_id,author_fp,status) VALUES ('g','p','m1','a','pending');
                """
            )
            con.commit()
            con.close()

            info = lab.inspect_node_db(db, "p", ["canary"])
            self.assertEqual(info["messages_count"], 1)
            self.assertEqual(info["stuck_outbox_rows"], 1)
            self.assertEqual(info["outbox_by_id"]["m1"]["attempts"], 2)
            self.assertEqual(info["graph_obs_phases"], {"local_persisted": 1})
            self.assertEqual(info["wake_projection_count"], 1)
            self.assertEqual(info["canary_hits_messages"], 0)


class ThresholdTests(unittest.TestCase):
    def test_pass_and_all_fail_modes(self) -> None:
        self.assertTrue(lab.evaluate_thresholds(_passing_metrics())["all_passed"])
        cases = [
            ("bidi_a_to_b_relay_ack_200", lambda m: m["bidirectional"]["a_to_b"].__setitem__("relay_ack_200", False)),
            ("bidi_reply_linkage_verified", lambda m: m["bidirectional"]["b_to_a"].__setitem__("reply_linkage_ok", False)),
            ("offline_pre_restart_relay_ack_while_b_zero", lambda m: m["offline_recovery"]["pre_restart"].__setitem__("recipient_rows_while_offline", 1)),
            ("offline_post_restart_relay_ack_while_b_zero", lambda m: m["offline_recovery"]["post_restart"].__setitem__("relay_ack_200", False)),
            ("offline_delivered_exact_once", lambda m: m["offline_recovery"].__setitem__("delivered_exact_once", 1)),
            ("lost_ack_drop_and_retry_observed", lambda m: m["exactly_once"].__setitem__("lost_ack_submit_count", 1)),
            ("lost_ack_exact_once_board_row", lambda m: m["exactly_once"].__setitem__("lost_ack_recipient_count", 2)),
            ("ws_replay_zero_extra_wakes", lambda m: m["exactly_once"].__setitem__("ws_replay_wake_delta", 1)),
            ("graph_authorized_c_both_phases", lambda m: m["graph"].__setitem__("authorized_c_both_phases", False)),
            ("graph_unauthorized_d_zero_rows", lambda m: m["graph"].__setitem__("unauthorized_d_obs_rows", 1)),
            ("graph_zero_body_leaks", lambda m: m["graph"].__setitem__("body_leaks", 1)),
            ("wake_unauth_sender_d_zero", lambda m: m["wake"].__setitem__("unauth_sender_delta", 1)),
            ("wake_authorized_target_exact_one", lambda m: m["wake"].__setitem__("authorized_target_delta", 0)),
            ("wake_zero_wrong_agent_wakes", lambda m: m["wake"].__setitem__("wrong_agent_wakes", 1)),
            ("free_disk_ge_10gib", lambda m: m["resources"].__setitem__("min_free_disk_bytes", 9 * 1024**3)),
            ("zero_lingering_lab_processes", lambda m: m["cleanup"].__setitem__("lingering_processes", 1)),
        ]
        for check_name, mutator in cases:
            m = _passing_metrics()
            mutator(m)
            verdict = lab.evaluate_thresholds(m)
            self.assertFalse(verdict["all_passed"], f"expected fail for {check_name}")
            self.assertFalse(verdict["checks"][check_name]["pass"], check_name)

    def test_target_commit_and_evidence_dir_parameterization(self) -> None:
        self.assertEqual(lab.resolve_target_commit(), lab.SOURCE_COMMIT)
        alt = "a" * 40
        self.assertEqual(lab.resolve_target_commit(target_commit=alt), alt)
        with patch.dict(os.environ, {"PEERPACT_TARGET_COMMIT": alt}):
            self.assertEqual(lab.resolve_target_commit(), alt)
        self.assertEqual(
            lab.resolve_scope_label(alt),
            f"single_host_loopback_durable_{alt[:8]}",
        )
        ev = lab.resolve_evidence_dir(alt)
        self.assertNotIn("evidence/d665383a", ev.as_posix())
        self.assertIn(f"qa02-evidence/{alt[:8]}/durable_e2e", ev.as_posix())
        head = lab.resolve_target_commit(target_ref="HEAD")
        self.assertRegex(head, r"^[0-9a-f]{40}$")


if __name__ == "__main__":
    unittest.main()
