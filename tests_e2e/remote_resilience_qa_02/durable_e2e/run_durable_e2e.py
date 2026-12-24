#!/usr/bin/env python3
"""PeerPact PP-REMOTE-02 / QA02-M3: durable loopback E2E acceptance harness.

Scope: single_host_loopback_durable_d665383a (TEST-ONLY, release_approval=BLOCKED).
Drives 4 isolated `peerpact-node` processes (A, B, authorized observer C,
unauthorized observer/sender D) against one local durable `peerpact-relay server`
bound strictly to `127.0.0.1`, behind a loopback HTTP/WS observation proxy
(`http://127.0.0.1:<proxy_port>` -> `http://127.0.0.1:<relay_port>`).

NOT cross-machine, NOT WAN, NOT public relay, NO real AI model calls, NO live
wake-wait adapter execution.
"""

from __future__ import annotations

import argparse
import asyncio
from collections import Counter
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
try:
    import resource
except ImportError:  # Windows unit-test environments
    resource = None  # type: ignore[assignment]
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request
import uuid

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_BIN_DIR = REPO_ROOT / "target" / "release"
DEFAULT_EVIDENCE_DIR = (
    REPO_ROOT
    / "tests_e2e"
    / "remote_resilience_qa_02"
    / "evidence"
    / "d665383a"
    / "durable_e2e"
)
DEFAULT_SCRATCH_DIR = Path.home() / "pp-remote-qa-02-scratch" / "durable_e2e"

SOURCE_COMMIT = "d665383a7886ac6344d842a2df9da5d9de5d5e63"
SCOPE_LABEL = "single_host_loopback_durable_d665383a"
COMMIT_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
PROJECT_ID = "pp-remote-qa-02-durable"


def resolve_target_commit(
    target_commit: str | None = None,
    target_ref: str | None = None,
    repo_root: Path = REPO_ROOT,
) -> str:
    """Resolve target commit via CLI or env (PEERPACT_TARGET_COMMIT / PEERPACT_TARGET_REF)."""
    raw_commit = (
        target_commit
        if target_commit is not None
        else os.environ.get("PEERPACT_TARGET_COMMIT", "")
    ).strip()
    raw_ref = (
        target_ref if target_ref is not None else os.environ.get("PEERPACT_TARGET_REF", "")
    ).strip()
    candidate = raw_commit or raw_ref
    if not candidate:
        return SOURCE_COMMIT
    if COMMIT_HEX40_RE.match(candidate):
        return candidate
    resolved = subprocess.check_output(
        ["git", "rev-parse", "--verify", f"{candidate}^{{commit}}"],
        cwd=repo_root,
        text=True,
    ).strip()
    if not COMMIT_HEX40_RE.match(resolved):
        raise ValueError(f"resolved target ref is not a 40-hex commit: {resolved}")
    return resolved


def resolve_scope_label(target_commit: str, scope_label: str | None = None) -> str:
    explicit = (
        scope_label if scope_label is not None else os.environ.get("PEERPACT_SCOPE_LABEL", "")
    ).strip()
    if explicit:
        return explicit
    if target_commit == SOURCE_COMMIT:
        return SCOPE_LABEL
    return f"single_host_loopback_durable_{target_commit[:8]}"


def resolve_evidence_dir(target_commit: str, evidence_dir: str | None = None) -> Path:
    if evidence_dir:
        return Path(evidence_dir).resolve()
    if target_commit == SOURCE_COMMIT:
        return DEFAULT_EVIDENCE_DIR.resolve()
    return (REPO_ROOT / "target" / "qa02-evidence" / target_commit[:8] / "durable_e2e").resolve()
DEFAULT_CHANNEL = "general"
RESERVED_PORTS = frozenset({8787, 8788, 8789, 8790})
MIN_FREE_DISK_BYTES = 10 * 1024 * 1024 * 1024  # 10 GiB guard

PREDEFINED_THRESHOLDS: dict[str, Any] = {
    "kind": "test-only",
    "scope": SCOPE_LABEL,
    "release_approval": "BLOCKED",
    "bidirectional_relay_ack_200": True,
    "bidirectional_sender_outbox_acked": True,
    "bidirectional_recipient_board_persisted": True,
    "bidirectional_reply_linkage_verified": True,
    "offline_pre_restart_relay_ack_while_recipient_zero_rows": True,
    "offline_post_restart_relay_ack_while_recipient_zero_rows": True,
    "offline_delivered_exact_once_ratio": 1.0,
    "lost_ack_submit_drop_and_retry_observed": True,
    "lost_ack_exact_once_board_rows": True,
    "ws_replay_injected": True,
    "ws_replay_zero_dup_board_rows": True,
    "ws_replay_zero_extra_wakes": True,
    "max_duplicate_messages": 0,
    "max_lost_messages": 0,
    "max_stuck_outbox_rows": 0,
    "graph_authorized_c_both_phases": True,
    "graph_unauthorized_d_zero_rows": True,
    "graph_zero_body_leaks": 0,
    "wake_plain_delta": 0,
    "wake_prose_at_delta": 0,
    "wake_unauth_sender_delta": 0,
    "wake_authorized_target_delta": 1,
    "wake_api_matches_msg_id": True,
    "wake_revoked_delta": 0,
    "max_wrong_agent_wakes": 0,
    "min_free_disk_bytes": MIN_FREE_DISK_BYTES,
    "max_lingering_lab_processes": 0,
    "require_scratch_cleaned": True,
}


class Redactor:
    """Scrubs tokens, auth params, PEM keys, tunnel hosts, ANSI escapes, and HOME paths."""

    _RE_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
    _RE_BEARER = re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+")
    _RE_BEARER_SHORT = re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{12,}")
    _RE_PEM = re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        re.DOTALL,
    )
    _RE_GH = re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
    _RE_TUNNEL = re.compile(
        r"(?i)[a-z0-9-]+\." + "try" + r"cloudflare\.com"
    )
    _RE_QUERY_SECRET = re.compile(
        r"([?&](?:sig|pubkey|ts|token|control_token|authorization|bearer|ticket)=)[^&\s\"']+",
        re.IGNORECASE,
    )
    _RE_TOKEN_KV = re.compile(
        r"(?i)((?:PEERPACT_RELAY_TOKEN|PEERPACT_CONTROL_TOKEN|control_token|bearer_token|capability|claimNonce)"
        r"[\"'=:\s]+)([A-Za-z0-9._~+/=-]{16,})"
    )

    def __init__(self, secrets: list[str] | None = None, home_dir: Path | None = None) -> None:
        self._secrets: list[str] = []
        base_home = home_dir or Path.home()
        self._homes: list[str] = []
        for candidate in (str(base_home.resolve()), str(base_home)):
            if candidate and candidate != "/" and candidate not in self._homes:
                self._homes.append(candidate)
        if secrets:
            for item in secrets:
                self.add(item)

    def add(self, secret: str) -> None:
        if secret and len(secret) >= 8 and secret not in self._secrets:
            self._secrets.append(secret)

    def scrub_text(self, text: str) -> str:
        out = self._RE_ANSI.sub("", text)
        out = self._RE_PEM.sub("[REDACTED_PRIVATE_KEY]", out)
        for secret in self._secrets:
            out = out.replace(secret, "[REDACTED]")
        for home in self._homes:
            out = out.replace(home, "<HOME>")
        out = self._RE_BEARER.sub(r"\1[REDACTED]", out)
        out = self._RE_BEARER_SHORT.sub(r"\1[REDACTED]", out)
        out = self._RE_GH.sub("[REDACTED_GH_TOKEN]", out)
        out = self._RE_TUNNEL.sub("[REDACTED_TUNNEL_HOST]", out)
        out = self._RE_QUERY_SECRET.sub(r"\1[REDACTED]", out)
        out = self._RE_TOKEN_KV.sub(r"\1[REDACTED]", out)
        return out

    def scrub_obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.scrub_text(value)
        if isinstance(value, list):
            return [self.scrub_obj(v) for v in value]
        if isinstance(value, dict):
            return {self.scrub_text(str(k)): self.scrub_obj(v) for k, v in value.items()}
        return value


def sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def free_disk_bytes(path: Path) -> int:
    probe = path
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    return shutil.disk_usage(probe).free


class PortAllocator:
    """Allocates disjoint loopback TCP ports on 127.0.0.1 excluding 8787..8790."""

    def __init__(self, start: int = 26000, end: int = 39999) -> None:
        self._next = start
        self._end = end
        self._allocated: set[int] = set()

    def alloc(self) -> int:
        while self._next <= self._end:
            port = self._next
            self._next += 1
            if port in RESERVED_PORTS or port in self._allocated:
                continue
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    sock.bind(("127.0.0.1", port))
                except OSError:
                    continue
            self._allocated.add(port)
            return port
        raise RuntimeError("exhausted loopback port range")


def strip_query(target: str) -> str:
    return target.split("?", 1)[0].split("#", 1)[0]


def extract_query_param(target: str, name: str) -> str | None:
    if "?" not in target:
        return None
    qs = target.split("?", 1)[1].split("#", 1)[0]
    vals = urllib.parse.parse_qs(qs).get(name)
    return vals[0] if vals else None


def encode_ws_frame(opcode: int, payload: bytes, mask: bool = False) -> bytes:
    header = bytearray([0x80 | (opcode & 0x0F)])
    length = len(payload)
    mask_bit = 0x80 if mask else 0x00
    if length < 126:
        header.append(mask_bit | length)
    elif length <= 0xFFFF:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", length))
    if mask:
        mask_key = os.urandom(4)
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        return bytes(header) + masked
    return bytes(header) + payload


@dataclass
class WsFrame:
    fin: bool
    opcode: int
    payload: bytes
    raw: bytes


class WsFrameParser:
    """Incremental RFC 6455 parser preserving raw wire bytes."""

    def __init__(self) -> None:
        self._buf = bytearray()

    def feed(self, data: bytes) -> list[WsFrame]:
        self._buf.extend(data)
        frames: list[WsFrame] = []
        while len(self._buf) >= 2:
            b0, b1 = self._buf[0], self._buf[1]
            fin = bool(b0 & 0x80)
            opcode = b0 & 0x0F
            masked = bool(b1 & 0x80)
            length = b1 & 0x7F
            idx = 2
            if length == 126:
                if len(self._buf) < 4:
                    break
                length = struct.unpack("!H", self._buf[2:4])[0]
                idx = 4
            elif length == 127:
                if len(self._buf) < 10:
                    break
                length = struct.unpack("!Q", self._buf[2:10])[0]
                idx = 10
            if masked:
                if len(self._buf) < idx + 4:
                    break
                mask_key = bytes(self._buf[idx : idx + 4])
                idx += 4
            else:
                mask_key = b""
            total = idx + length
            if len(self._buf) < total:
                break
            raw = bytes(self._buf[:total])
            payload = bytes(self._buf[idx:total])
            del self._buf[:total]
            if masked:
                payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
            frames.append(WsFrame(fin=fin, opcode=opcode, payload=payload, raw=raw))
        return frames


class _WsConn:
    def __init__(self, peer_fp: str, project_id: str, writer: asyncio.StreamWriter) -> None:
        self.peer_fp = peer_fp
        self.project_id = project_id
        self.writer = writer
        self.write_lock = asyncio.Lock()

    async def write_raw(self, data: bytes) -> None:
        async with self.write_lock:
            self.writer.write(data)
            await self.writer.drain()


class LoopbackRelayProxy:
    """Loopback-only HTTP/WS reverse proxy observing relay ACKs and simulating lost ACK/replay."""

    def __init__(self, listen_port: int, upstream_port: int) -> None:
        self.listen_port = listen_port
        self.upstream_port = upstream_port
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._startup_error: BaseException | None = None
        self._stop_event: asyncio.Event | None = None
        self._server: asyncio.AbstractServer | None = None

        self._lock = threading.Lock()
        self.http_total: Counter[str] = Counter()
        self.submit_acks: list[dict[str, Any]] = []
        self.ws_upgrades_total = 0
        self.ws_active = 0
        self.upstream_connect_errors = 0

        self._drop_next_submit_ack = False
        self.dropped_submit_events: list[dict[str, Any]] = []

        self._ws_conns: list[_WsConn] = []
        self._capture_target: tuple[str, str] | None = None
        self._captured_ws_payloads: list[bytes] = []

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run_thread, name="relay-proxy", daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout=15):
            raise RuntimeError("LoopbackRelayProxy timed out starting")
        if self._startup_error is not None:
            raise RuntimeError(f"LoopbackRelayProxy failed to start: {self._startup_error}")

    def stop(self) -> None:
        if self._loop is not None and self._stop_event is not None and not self._loop.is_closed():
            self._loop.call_soon_threadsafe(self._stop_event.set)
        if self._thread is not None:
            self._thread.join(timeout=15)

    def submit_200_count(self) -> int:
        with self._lock:
            return len(self.submit_acks)

    def recent_submit_acks(self, since_index: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            return list(self.submit_acks[since_index:])

    def arm_drop_next_submit_ack(self) -> None:
        with self._lock:
            self._drop_next_submit_ack = True

    def get_dropped_submit_events(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self.dropped_submit_events)

    def arm_ws_capture(self, project_id: str, peer_fp: str) -> None:
        with self._lock:
            self._capture_target = (project_id, peer_fp.lower())
            self._captured_ws_payloads.clear()

    def disarm_ws_capture(self) -> int:
        with self._lock:
            self._capture_target = None
            return len(self._captured_ws_payloads)

    def replay_last_ws_frame(self, project_id: str, peer_fp: str, timeout: float = 5.0) -> bool:
        with self._lock:
            if not self._captured_ws_payloads:
                return False
            payload = self._captured_ws_payloads[-1]
            conns = [
                c
                for c in self._ws_conns
                if c.project_id == project_id and c.peer_fp == peer_fp.lower()
            ]
        if not conns or self._loop is None or self._loop.is_closed():
            return False
        raw = encode_ws_frame(opcode=0x1, payload=payload, mask=False)
        fut = asyncio.run_coroutine_threadsafe(conns[-1].write_raw(raw), self._loop)
        fut.result(timeout=timeout)
        return True

    def snapshot_stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "http_total": dict(sorted(self.http_total.items())),
                "submit_200_acks": len(self.submit_acks),
                "dropped_submit_acks": len(self.dropped_submit_events),
                "ws_upgrades_total": self.ws_upgrades_total,
                "ws_active": self.ws_active,
                "upstream_connect_errors": self.upstream_connect_errors,
            }

    def _run_thread(self) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(self._serve())
        except BaseException as exc:  # pragma: no cover
            self._startup_error = exc
            self._ready.set()
        finally:
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.close()

    async def _serve(self) -> None:
        self._stop_event = asyncio.Event()
        self._server = await asyncio.start_server(
            self._handle_client,
            host="127.0.0.1",
            port=self.listen_port,
            backlog=128,
            reuse_address=True,
        )
        self._ready.set()
        await self._stop_event.wait()
        self._server.close()
        await self._server.wait_closed()

    @staticmethod
    async def _read_headers(reader: asyncio.StreamReader) -> bytes | None:
        try:
            return await reader.readuntil(b"\r\n\r\n")
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, OSError):
            return None

    @staticmethod
    def _parse_head(raw_head: bytes) -> tuple[str, str, str, dict[str, str]]:
        lines = raw_head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ", 2)
        if len(parts) < 3:
            raise ValueError("malformed HTTP start line")
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                lk = k.strip().lower()
                headers[lk] = f"{headers[lk]}, {v.strip()}" if lk in headers else v.strip()
        return parts[0], parts[1], parts[2], headers

    @staticmethod
    async def _read_body_bytes(
        reader: asyncio.StreamReader,
        headers: dict[str, str],
    ) -> tuple[bytes, bytes]:
        """Return (raw_wire_bytes, decoded_body_bytes)."""
        te = headers.get("transfer-encoding", "").lower()
        raw = bytearray()
        decoded = bytearray()
        if "chunked" in te:
            while True:
                line = await reader.readline()
                if not line:
                    raise ConnectionError("truncated chunk header")
                raw.extend(line)
                size = int(line.split(b";", 1)[0].strip(), 16)
                if size == 0:
                    while True:
                        trailer = await reader.readline()
                        raw.extend(trailer)
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    return bytes(raw), bytes(decoded)
                chunk_and_crlf = await reader.readexactly(size + 2)
                raw.extend(chunk_and_crlf)
                decoded.extend(chunk_and_crlf[:-2])
        if "content-length" in headers:
            remaining = int(headers["content-length"])
            while remaining > 0:
                piece = await reader.read(min(remaining, 65536))
                if not piece:
                    raise ConnectionError("truncated fixed body")
                raw.extend(piece)
                decoded.extend(piece)
                remaining -= len(piece)
        return bytes(raw), bytes(decoded)

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        up_reader: asyncio.StreamReader | None = None
        up_writer: asyncio.StreamWriter | None = None
        try:
            while True:
                req_head = await self._read_headers(client_reader)
                if req_head is None:
                    return
                method, target, version, req_headers = self._parse_head(req_head)
                path = strip_query(target)
                with self._lock:
                    self.http_total[f"{method.upper()} {path}"] += 1

                is_upgrade = (
                    req_headers.get("upgrade", "").lower() == "websocket"
                    and "upgrade" in req_headers.get("connection", "").lower()
                )
                is_submit = method.upper() == "POST" and path == "/v1/relay/submit"

                if up_writer is None or up_writer.is_closing():
                    try:
                        up_reader, up_writer = await asyncio.open_connection(
                            "127.0.0.1", self.upstream_port
                        )
                    except OSError:
                        with self._lock:
                            self.upstream_connect_errors += 1
                        client_writer.write(
                            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        await client_writer.drain()
                        return

                assert up_reader is not None and up_writer is not None
                up_writer.write(req_head)
                req_wire = b""
                if (
                    method.upper() not in ("GET", "HEAD")
                    or "content-length" in req_headers
                    or "transfer-encoding" in req_headers
                ):
                    req_wire, _ = await self._read_body_bytes(client_reader, req_headers)
                    if req_wire:
                        up_writer.write(req_wire)
                await up_writer.drain()

                resp_head = await self._read_headers(up_reader)
                if resp_head is None:
                    return
                resp_lines = resp_head.decode("latin-1").split("\r\n")
                status_parts = resp_lines[0].split(" ", 2)
                status_code = int(status_parts[1]) if len(status_parts) >= 2 else 502
                resp_headers: dict[str, str] = {}
                for line in resp_lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        resp_headers[k.strip().lower()] = v.strip()

                if is_upgrade and status_code == 101:
                    client_writer.write(resp_head)
                    await client_writer.drain()
                    peer_fp = (extract_query_param(target, "peer") or "").lower()
                    project_id = extract_query_param(target, "project_id") or "default"
                    await self._tunnel_websocket(
                        project_id, peer_fp, client_reader, client_writer, up_reader, up_writer
                    )
                    return

                resp_wire = b""
                resp_body = b""
                if status_code not in (101, 204, 304) and method.upper() != "HEAD":
                    if (
                        "chunked" in resp_headers.get("transfer-encoding", "").lower()
                        or "content-length" in resp_headers
                    ):
                        resp_wire, resp_body = await self._read_body_bytes(up_reader, resp_headers)
                    else:
                        chunks = bytearray()
                        while True:
                            piece = await up_reader.read(65536)
                            if not piece:
                                break
                            chunks.extend(piece)
                        resp_wire = bytes(chunks)
                        resp_body = resp_wire

                if is_submit and status_code == 200:
                    meta: dict[str, Any] = {"status": 200, "ts_ms": int(time.time() * 1000)}
                    try:
                        parsed = json.loads(resp_body.decode("utf-8"))
                        meta["watermark"] = parsed.get("watermark")
                        meta["delivery_seq"] = parsed.get("delivery_seq")
                        meta["ciphertext_len"] = parsed.get("ciphertext_len")
                    except (ValueError, UnicodeDecodeError):
                        pass
                    drop_now = False
                    with self._lock:
                        self.submit_acks.append(meta)
                        if self._drop_next_submit_ack:
                            self._drop_next_submit_ack = False
                            drop_now = True
                            self.dropped_submit_events.append(
                                {
                                    "upstream_status": 200,
                                    "injected_client_status": 502,
                                    "watermark": meta.get("watermark"),
                                    "delivery_seq": meta.get("delivery_seq"),
                                    "ts_ms": meta["ts_ms"],
                                }
                            )
                    if drop_now:
                        client_writer.write(
                            b"HTTP/1.1 502 Bad Gateway\r\n"
                            b"Content-Type: application/json\r\n"
                            b'Content-Length: 39\r\nConnection: close\r\n\r\n'
                            b'{"ok":false,"error":"simulated_lost_ack"}'
                        )
                        await client_writer.drain()
                        return

                client_writer.write(resp_head)
                if resp_wire:
                    client_writer.write(resp_wire)
                await client_writer.drain()

                req_close = (
                    "close" in req_headers.get("connection", "").lower() or version == "HTTP/1.0"
                )
                resp_close = "close" in resp_headers.get("connection", "").lower()
                if req_close or resp_close:
                    return
        except (ConnectionError, OSError, ValueError, asyncio.IncompleteReadError):
            return
        finally:
            for writer in (up_writer, client_writer):
                if writer is not None:
                    try:
                        writer.close()
                        await writer.wait_closed()
                    except Exception:
                        pass

    async def _tunnel_websocket(
        self,
        project_id: str,
        peer_fp: str,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        up_reader: asyncio.StreamReader,
        up_writer: asyncio.StreamWriter,
    ) -> None:
        conn = _WsConn(peer_fp=peer_fp, project_id=project_id, writer=client_writer)
        with self._lock:
            self.ws_upgrades_total += 1
            self.ws_active += 1
            self._ws_conns.append(conn)

        async def c2u() -> None:
            try:
                while True:
                    data = await client_reader.read(65536)
                    if not data:
                        return
                    up_writer.write(data)
                    await up_writer.drain()
            except (ConnectionError, OSError):
                return

        async def u2c() -> None:
            parser = WsFrameParser()
            try:
                while True:
                    data = await up_reader.read(65536)
                    if not data:
                        return
                    for frame in parser.feed(data):
                        if frame.opcode == 0x1:
                            with self._lock:
                                if self._capture_target == (project_id, peer_fp):
                                    self._captured_ws_payloads.append(frame.payload)
                        await conn.write_raw(frame.raw)
            except (ConnectionError, OSError):
                return

        try:
            t1 = asyncio.create_task(c2u())
            t2 = asyncio.create_task(u2c())
            _done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        finally:
            with self._lock:
                self.ws_active = max(0, self.ws_active - 1)
                if conn in self._ws_conns:
                    self._ws_conns.remove(conn)


def inspect_node_db(
    db_path: Path,
    project_id: str,
    canary_strings: list[str] | None = None,
) -> dict[str, Any]:
    """Read-only SQLite inspection separating messages, outbox ACK, graph rows, and wakes."""
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
    try:
        cur = con.cursor()
        msg_rows = cur.execute(
            "SELECT msg_id, seq, author_fp, ref_seq, body_json FROM messages WHERE project_id = ?",
            (project_id,),
        ).fetchall()
        msg_by_id: dict[str, dict[str, Any]] = {}
        msg_ids: list[str] = []
        body_counter = Counter()
        for mid, seq, author_fp, ref_seq, body_json in msg_rows:
            msg_ids.append(mid)
            body_counter[(author_fp, body_json)] += 1
            msg_by_id[mid] = {
                "msg_id": mid,
                "seq": seq,
                "author_fp": author_fp,
                "ref_seq": ref_seq,
                "body_json": body_json,
            }

        outbox_rows = cur.execute(
            "SELECT msg_id, peer_fp, attempts, acked_at FROM outbox WHERE project_id = ?",
            (project_id,),
        ).fetchall()
        stuck_outbox = sum(1 for _m, _p, _a, ack in outbox_rows if ack is None)
        outbox_by_id = {
            mid: {"peer_fp": peer_fp, "attempts": int(att), "acked_at": ack}
            for mid, peer_fp, att, ack in outbox_rows
        }

        obs_rows = cur.execute(
            "SELECT detail_json FROM telemetry_events WHERE project_id = ? AND kind = ?",
            (project_id, "graph.board.observe.v1"),
        ).fetchall()
        obs_phases: Counter[str] = Counter()
        for (detail_json,) in obs_rows:
            try:
                obs_phases[json.loads(detail_json or "{}").get("phase", "unknown")] += 1
            except json.JSONDecodeError:
                obs_phases["invalid"] += 1

        wake_rows = cur.execute(
            "SELECT msg_id FROM direct_wake_projections WHERE project_id = ? ORDER BY projection_seq",
            (project_id,),
        ).fetchall()

        canary_hits_messages = 0
        canary_hits_telemetry = 0
        if canary_strings:
            for _m, _s, _a, _r, body_json in msg_rows:
                if any(c in (body_json or "") for c in canary_strings):
                    canary_hits_messages += 1
            tel_rows = cur.execute(
                "SELECT detail_json FROM telemetry_events WHERE project_id = ?",
                (project_id,),
            ).fetchall()
            for (detail_json,) in tel_rows:
                if any(c in (detail_json or "") for c in canary_strings):
                    canary_hits_telemetry += 1

        return {
            "messages_count": len(msg_rows),
            "msg_ids": msg_ids,
            "messages_by_id": msg_by_id,
            "duplicate_msg_ids": len(msg_ids) - len(set(msg_ids)),
            "duplicate_message_bodies": sum(c - 1 for c in body_counter.values() if c > 1),
            "stuck_outbox_rows": stuck_outbox,
            "total_outbox_rows": len(outbox_rows),
            "outbox_by_id": outbox_by_id,
            "graph_obs_rows": len(obs_rows),
            "graph_obs_phases": dict(obs_phases),
            "wake_projection_count": len(wake_rows),
            "wake_projection_msg_ids": [r[0] for r in wake_rows],
            "canary_hits_messages": canary_hits_messages,
            "canary_hits_telemetry": canary_hits_telemetry,
        }
    finally:
        con.close()


def evaluate_thresholds(
    metrics: dict[str, Any],
    thresholds: dict[str, Any] = PREDEFINED_THRESHOLDS,
) -> dict[str, Any]:
    """Evaluate every predefined QA02-M3 quantitative criterion."""
    checks: dict[str, dict[str, Any]] = {}

    def check(name: str, passed: bool, actual: Any, expected: Any) -> None:
        checks[name] = {"pass": bool(passed), "actual": actual, "expected": expected}

    bi = metrics["bidirectional"]
    check("bidi_a_to_b_relay_ack_200", bool(bi["a_to_b"]["relay_ack_200"]), bi["a_to_b"]["relay_ack_200"], True)
    check("bidi_a_to_b_sender_outbox_acked", bool(bi["a_to_b"]["sender_outbox_acked"]), bi["a_to_b"]["sender_outbox_acked"], True)
    check("bidi_a_to_b_recipient_board_persisted", bool(bi["a_to_b"]["recipient_board_persisted"]), bi["a_to_b"]["recipient_board_persisted"], True)
    check("bidi_b_to_a_relay_ack_200", bool(bi["b_to_a"]["relay_ack_200"]), bi["b_to_a"]["relay_ack_200"], True)
    check("bidi_b_to_a_sender_outbox_acked", bool(bi["b_to_a"]["sender_outbox_acked"]), bi["b_to_a"]["sender_outbox_acked"], True)
    check("bidi_b_to_a_recipient_board_persisted", bool(bi["b_to_a"]["recipient_board_persisted"]), bi["b_to_a"]["recipient_board_persisted"], True)
    check("bidi_reply_linkage_verified", bool(bi["b_to_a"]["reply_linkage_ok"]), bi["b_to_a"]["reply_linkage_ok"], True)

    off = metrics["offline_recovery"]
    check(
        "offline_pre_restart_relay_ack_while_b_zero",
        bool(off["pre_restart"]["relay_ack_200"]) and off["pre_restart"]["recipient_rows_while_offline"] == 0,
        f"ack={off['pre_restart']['relay_ack_200']},b_rows={off['pre_restart']['recipient_rows_while_offline']}",
        "ack=True,b_rows=0",
    )
    check(
        "offline_post_restart_relay_ack_while_b_zero",
        bool(off["post_restart"]["relay_ack_200"]) and off["post_restart"]["recipient_rows_while_offline"] == 0,
        f"ack={off['post_restart']['relay_ack_200']},b_rows={off['post_restart']['recipient_rows_while_offline']}",
        "ack=True,b_rows=0",
    )
    ratio = off["delivered_exact_once"] / float(off["expected"]) if off["expected"] > 0 else 0.0
    check(
        "offline_delivered_exact_once",
        off["expected"] > 0 and ratio >= thresholds["offline_delivered_exact_once_ratio"],
        f"{off['delivered_exact_once']}/{off['expected']}",
        "100%",
    )
    check("offline_reply_b_to_a_persisted", bool(off["reply_after_recovery_ok"]), off["reply_after_recovery_ok"], True)

    dedup = metrics["exactly_once"]
    check(
        "lost_ack_drop_and_retry_observed",
        bool(dedup["lost_ack_drop_injected"]) and dedup["lost_ack_submit_count"] >= 2,
        f"dropped={dedup['lost_ack_drop_injected']},submits={dedup['lost_ack_submit_count']}",
        "dropped=True,submits>=2",
    )
    check("lost_ack_exact_once_board_row", dedup["lost_ack_recipient_count"] == 1, dedup["lost_ack_recipient_count"], 1)
    check("ws_replay_injected", bool(dedup["ws_replay_injected"]), dedup["ws_replay_injected"], True)
    check("ws_replay_zero_dup_board_rows", dedup["ws_replay_msg_count"] == 1, dedup["ws_replay_msg_count"], 1)
    check("ws_replay_zero_extra_wakes", dedup["ws_replay_wake_delta"] == 0, dedup["ws_replay_wake_delta"], 0)

    check("zero_duplicate_messages", metrics["duplicate_messages"] <= thresholds["max_duplicate_messages"], metrics["duplicate_messages"], 0)
    check("zero_lost_messages", metrics["lost_messages"] <= thresholds["max_lost_messages"], metrics["lost_messages"], 0)
    check("zero_stuck_outbox_rows", metrics["stuck_outbox_rows"] <= thresholds["max_stuck_outbox_rows"], metrics["stuck_outbox_rows"], 0)

    g = metrics["graph"]
    check("graph_authorized_c_both_phases", bool(g["authorized_c_both_phases"]), g["authorized_c_both_phases"], True)
    check("graph_unauthorized_d_zero_rows", g["unauthorized_d_obs_rows"] == 0 and not g["unauthorized_d_has_edge"], f"rows={g['unauthorized_d_obs_rows']},edge={g['unauthorized_d_has_edge']}", "rows=0,edge=False")
    check("graph_zero_body_leaks", g["body_leaks"] <= thresholds["graph_zero_body_leaks"], g["body_leaks"], 0)

    w = metrics["wake"]
    check("wake_plain_zero", w["plain_delta"] == 0, w["plain_delta"], 0)
    check("wake_prose_at_zero", w["prose_at_delta"] == 0, w["prose_at_delta"], 0)
    check("wake_unauth_sender_d_zero", w["unauth_sender_delta"] == 0, w["unauth_sender_delta"], 0)
    check("wake_authorized_target_exact_one", w["authorized_target_delta"] == 1, w["authorized_target_delta"], 1)
    check("wake_api_matches_msg_id", bool(w["wake_next_matches_msg_id"]), w["wake_next_matches_msg_id"], True)
    check("wake_revoked_zero", w["revoked_delta"] == 0, w["revoked_delta"], 0)
    check("wake_zero_wrong_agent_wakes", w["wrong_agent_wakes"] <= thresholds["max_wrong_agent_wakes"], w["wrong_agent_wakes"], 0)

    check("free_disk_ge_10gib", metrics["resources"]["min_free_disk_bytes"] >= thresholds["min_free_disk_bytes"], metrics["resources"]["min_free_disk_bytes"], f">= {thresholds['min_free_disk_bytes']}")
    check("zero_lingering_lab_processes", metrics["cleanup"]["lingering_processes"] == 0, metrics["cleanup"]["lingering_processes"], 0)
    check("scratch_cleaned", bool(metrics["cleanup"]["scratch_removed"]), metrics["cleanup"]["scratch_removed"], True)

    return {"all_passed": all(c["pass"] for c in checks.values()), "checks": checks}


@dataclass
class NodeProc:
    label: str
    data_dir: Path
    db_path: Path
    mcp_port: int
    peer_port: int
    metrics_port: int
    ingress_port: int
    control_token: str
    log_path: Path
    log_file: Any = None
    proc: subprocess.Popen[bytes] | None = None
    fp: str = ""
    signing_key: str = ""
    static_key: str = ""
    peak_rss_bytes: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def public_identity(self) -> dict[str, str]:
        return {"signing_key": self.signing_key, "static_key": self.static_key, "fingerprint": self.fp}

    def full_key_camel(self) -> dict[str, str]:
        return {"signingKey": self.signing_key, "staticKey": self.static_key}

    def update_rss(self) -> None:
        if self.proc is None or self.proc.poll() is not None:
            return
        try:
            for line in Path(f"/proc/{self.proc.pid}/status").read_text(encoding="utf-8").splitlines():
                if line.startswith("VmHWM:") or line.startswith("VmRSS:"):
                    val = int(line.split()[1]) * 1024
                    with self._lock:
                        self.peak_rss_bytes = max(self.peak_rss_bytes, val)
        except OSError:
            pass

    def http_json(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        timeout: float = 15.0,
    ) -> tuple[int, dict[str, Any]]:
        url = f"http://127.0.0.1:{self.mcp_port}{path}"
        headers = {
            "Host": f"127.0.0.1:{self.mcp_port}",
            "Authorization": f"Bearer {self.control_token}",
        }
        data: bytes | None = None
        if method.upper() == "POST":
            headers["Content-Type"] = "application/json"
            data = json.dumps(body if body is not None else {}).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return resp.status, json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw.strip() else {}
            except json.JSONDecodeError:
                parsed = {"raw_error": raw[:300]}
            return err.code, parsed

    def call_tool(self, name: str, args: dict[str, Any], timeout: float = 20.0) -> dict[str, Any]:
        status, payload = self.http_json("POST", f"/v1/tools/{name}", args, timeout=timeout)
        if status != 200 or not payload.get("ok"):
            raise RuntimeError(f"node[{self.label}] {name} failed status={status}: {payload}")
        return payload.get("data", {})


def wait_http_ok(url: str, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                if resp.status == 200:
                    return
        except Exception as err:
            last_err = err
        time.sleep(0.1)
    raise RuntimeError(f"timed out waiting for {url}: {last_err}")


def stop_process(proc: subprocess.Popen[bytes] | None, timeout: float = 10.0) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.send_signal(signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            pass


def start_relay(
    relay_bin: Path,
    relay_port: int,
    state_dir: Path,
    relay_token: str,
    log_path: Path,
) -> tuple[subprocess.Popen[bytes], Any]:
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    log_file = log_path.open("ab")
    env = os.environ.copy()
    env["PEERPACT_RELAY_TOKEN"] = relay_token
    env["PEERPACT_LOG_LEVEL"] = "info"
    proc = subprocess.Popen(
        [
            str(relay_bin),
            "server",
            "--bind", "127.0.0.1",
            "--port", str(relay_port),
            "--state-dir", str(state_dir),
        ],
        env=env,
        stdout=log_file,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    wait_http_ok(f"http://127.0.0.1:{relay_port}/health", timeout=20.0)
    return proc, log_file


def start_node(
    node_bin: Path,
    node: NodeProc,
    relay_url: str,
    relay_token: str,
) -> None:
    node.data_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(node.data_dir, 0o700)
    if node.log_file is None or node.log_file.closed:
        node.log_file = node.log_path.open("ab")
    env = os.environ.copy()
    env["PEERPACT_RELAY_URL"] = relay_url
    env["PEERPACT_RELAY_TOKEN"] = relay_token
    env["PEERPACT_CONTROL_TOKEN"] = node.control_token
    env["PEERPACT_DIRECT_WAKE_ENABLED"] = "1"
    env["PEERPACT_PROBE_INTERVAL_S"] = "0"
    env["PEERPACT_LOG_LEVEL"] = "warn"
    for key in (
        "PEERPACT_RELAY_POLL_ONLY",
        "PEERPACT_RELAY_WS_ONLY",
        "PEERPACT_RELAY_MANAGED_RENEWAL",
        "PEERPACT_RELAY_PROJECT_ID",
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
        "http_proxy", "https_proxy", "all_proxy",
    ):
        env.pop(key, None)
    node.proc = subprocess.Popen(
        [
            str(node_bin),
            "serve",
            "--data-dir", str(node.data_dir),
            "--mcp-port", str(node.mcp_port),
            "--peer-port", str(node.peer_port),
            "--metrics-port", str(node.metrics_port),
            "--tunnel-ingress-port", str(node.ingress_port),
        ],
        env=env,
        stdout=node.log_file,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    wait_http_ok(f"http://127.0.0.1:{node.metrics_port}/health", timeout=30.0)


def pair_bound_v2(opener: NodeProc, responder: NodeProc, project_id: str) -> None:
    open_data = opener.call_tool(
        "peerpact_auth_export",
        {
            "format": "json",
            "bound_mode": "open",
            "project_id": project_id,
            "display_name": f"node-{opener.label}",
            "ttl_secs": 600,
        },
    )
    opening_card = open_data["card"]["card"]
    if not opener.fp:
        opener.fp = opening_card["fingerprint"]
        opener.signing_key = opening_card["signing_key"]
        opener.static_key = opening_card["static_key"]

    reply_data = responder.call_tool(
        "peerpact_auth_export",
        {
            "format": "json",
            "bound_mode": "reply",
            "project_id": project_id,
            "bound_opening": open_data["content"],
            "role": "collaborator",
            "display_name": f"node-{responder.label}",
            "ttl_secs": 600,
        },
    )
    responder_card = reply_data["card"]["responder"]
    if not responder.fp:
        responder.fp = responder_card["fingerprint"]
        responder.signing_key = responder_card["signing_key"]
        responder.static_key = responder_card["static_key"]

    opener.call_tool(
        "peerpact_auth_import",
        {
            "bound_mode": "reply",
            "project_id": project_id,
            "content": reply_data["content"],
            "role": "collaborator",
        },
    )


def wait_ws_connected(nodes: list[NodeProc], project_id: str, timeout: float = 45.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ready = 0
        for nd in nodes:
            st, payload = nd.http_json("GET", f"/v1/connection/report?project_id={urllib.parse.quote(project_id)}")
            if st == 200 and payload.get("ok"):
                relays = payload.get("data", {}).get("relays", [])
                if any(
                    r.get("project_id") == project_id
                    and r.get("route") == "shared_relay"
                    and r.get("mode") in ("ws", "wss")
                    for r in relays
                ):
                    ready += 1
        if ready == len(nodes):
            return
        time.sleep(0.25)
    raise RuntimeError(f"timed out waiting for {len(nodes)} nodes to connect WS on {project_id}")


def outbox_keys(sender: NodeProc, project_id: str) -> set[str]:
    return set(inspect_node_db(sender.db_path, project_id)["outbox_by_id"].keys())


def wait_outbox_acked(
    sender: NodeProc,
    project_id: str,
    prev_keys: set[str],
    recipient_fp: str,
    timeout: float = 20.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    target = recipient_fp.lower()
    while time.monotonic() < deadline:
        try:
            ob = inspect_node_db(sender.db_path, project_id)["outbox_by_id"]
            new_rows = [
                row
                for key, row in ob.items()
                if key not in prev_keys and str(row.get("peer_fp") or "").lower() == target
            ]
            if new_rows and all(r["acked_at"] is not None for r in new_rows):
                return new_rows[-1]
        except sqlite3.Error:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"timed out waiting for new outbox ACK toward {recipient_fp} on {sender.label}")


def wait_msg_persisted(recipient: NodeProc, project_id: str, msg_id: str, timeout: float = 25.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            info = inspect_node_db(recipient.db_path, project_id)
            if msg_id in info["messages_by_id"]:
                return info["messages_by_id"][msg_id]
        except sqlite3.Error:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"timed out waiting for msg_id={msg_id} on {recipient.label}")


def verify_board_read_msg(
    node: NodeProc,
    project_id: str,
    msg_id: str,
    expected_author_fp: str,
    expected_text_substring: str,
    expected_ref_seq: int | None = None,
) -> dict[str, Any]:
    data = node.call_tool(
        "peerpact_board_read",
        {"project_id": project_id, "channel": DEFAULT_CHANNEL, "limit": 200},
    )
    matches = [m for m in data.get("messages", []) if m.get("msg_id") == msg_id]
    if len(matches) != 1:
        raise RuntimeError(f"board_read on {node.label} expected 1 row for {msg_id}, got {len(matches)}")
    msg = matches[0]
    author_ok = msg.get("author_fp") == expected_author_fp
    body_ok = expected_text_substring in str(msg.get("body", ""))
    ref_ok = True if expected_ref_seq is None else (msg.get("ref_seq") == expected_ref_seq)
    return {
        "seq": msg.get("seq"),
        "ref_seq": msg.get("ref_seq"),
        "author_ok": author_ok,
        "body_ok": body_ok,
        "ref_ok": ref_ok,
    }


def check_lingering_lab_processes(run_dir: Path) -> list[str]:
    hits: list[str] = []
    marker = str(run_dir)
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            cmdline = (entry / "cmdline").read_bytes().decode("utf-8", errors="replace").replace("\x00", " ")
        except OSError:
            continue
        if ("peerpact-node" in cmdline or "peerpact-relay" in cmdline) and marker in cmdline:
            hits.append(f"pid={entry.name}")
    return hits


def run_lab(args: argparse.Namespace) -> int:
    target_commit = resolve_target_commit(
        getattr(args, "target_commit", None), getattr(args, "target_ref", None)
    )
    scope_label = resolve_scope_label(target_commit, getattr(args, "scope_label", None))
    thresholds = dict(PREDEFINED_THRESHOLDS, scope=scope_label)

    bin_dir = Path(args.bin_dir).resolve()
    scratch_root = Path(args.scratch_dir).resolve()
    evidence_dir = resolve_evidence_dir(target_commit, getattr(args, "evidence_dir", None))
    node_bin = bin_dir / "peerpact-node"
    relay_bin = bin_dir / "peerpact-relay"
    if not node_bin.is_file() or not relay_bin.is_file():
        raise FileNotFoundError("missing release binaries in bin_dir")

    evidence_dir.mkdir(parents=True, exist_ok=True)
    scratch_root.mkdir(parents=True, exist_ok=True)
    os.chmod(scratch_root, 0o700)
    (evidence_dir / "thresholds.json").write_text(
        json.dumps(thresholds, indent=2) + "\n", encoding="utf-8"
    )

    node_sha, node_size = sha256_file(node_bin)
    relay_sha, relay_size = sha256_file(relay_bin)

    run_id = uuid.uuid4().hex[:12]
    run_dir = scratch_root / f"run-{run_id}"
    run_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(run_dir, 0o700)

    relay_token = uuid.uuid4().hex + uuid.uuid4().hex
    redactor = Redactor([relay_token])
    ports = PortAllocator()
    t_start = time.monotonic()
    stage_times: dict[str, float] = {}

    relay_proc: subprocess.Popen[bytes] | None = None
    relay_log_file: Any = None
    proxy: LoopbackRelayProxy | None = None
    nodes: dict[str, NodeProc] = {}
    min_free_disk = free_disk_bytes(scratch_root)
    relay_peak_rss = 0
    expected_msgs: dict[str, set[str]] = {lbl: set() for lbl in ("A", "B", "C", "D")}
    log_excerpt: list[str] = []
    result: dict[str, Any] = {}

    def sample_rss_disk() -> None:
        nonlocal min_free_disk, relay_peak_rss
        min_free_disk = min(min_free_disk, free_disk_bytes(scratch_root))
        if min_free_disk < MIN_FREE_DISK_BYTES:
            raise RuntimeError("free disk fell below 10 GiB guard")
        for nd in nodes.values():
            nd.update_rss()
        if relay_proc is not None and relay_proc.poll() is None:
            try:
                for line in Path(f"/proc/{relay_proc.pid}/status").read_text(encoding="utf-8").splitlines():
                    if line.startswith("VmHWM:") or line.startswith("VmRSS:"):
                        relay_peak_rss = max(relay_peak_rss, int(line.split()[1]) * 1024)
            except OSError:
                pass

    try:
        # Stage 1: Durable relay + observation proxy + 4 isolated nodes (A, B, C, D)
        t0 = time.monotonic()
        relay_port = ports.alloc()
        proxy_port = ports.alloc()
        relay_state_dir = run_dir / "relay-state"
        relay_log_path = run_dir / "relay.log"
        relay_url = f"http://127.0.0.1:{proxy_port}"

        relay_proc, relay_log_file = start_relay(
            relay_bin, relay_port, relay_state_dir, relay_token, relay_log_path
        )
        proxy = LoopbackRelayProxy(listen_port=proxy_port, upstream_port=relay_port)
        proxy.start()

        for lbl in ("A", "B", "C", "D"):
            ctok = uuid.uuid4().hex + uuid.uuid4().hex
            redactor.add(ctok)
            nd_dir = run_dir / f"node-{lbl}"
            nd = NodeProc(
                label=lbl,
                data_dir=nd_dir,
                db_path=nd_dir / "replica.db",
                mcp_port=ports.alloc(),
                peer_port=ports.alloc(),
                metrics_port=ports.alloc(),
                ingress_port=ports.alloc(),
                control_token=ctok,
                log_path=run_dir / f"node-{lbl}.log",
            )
            nodes[lbl] = nd
            start_node(node_bin, nd, relay_url, relay_token)

        node_a, node_b, node_c, node_d = nodes["A"], nodes["B"], nodes["C"], nodes["D"]
        # Bound-v2 pairs: (A,B), (A,C), (B,C), (D,B) — D is paired with B as unauthorized wake sender,
        # never authorized for graph or wake.
        pair_bound_v2(node_a, node_b, PROJECT_ID)
        pair_bound_v2(node_a, node_c, PROJECT_ID)
        pair_bound_v2(node_b, node_c, PROJECT_ID)
        pair_bound_v2(node_d, node_b, PROJECT_ID)
        wait_ws_connected([node_a, node_b, node_c, node_d], PROJECT_ID)
        sample_rss_disk()
        stage_times["setup_s"] = round(time.monotonic() - t0, 3)

        # Stage 2: Bidirectional delivery (A->B, B->A) with 3-way ACK/persistence separation
        t0 = time.monotonic()
        sub_idx = proxy.submit_200_count()
        prev_ob = outbox_keys(node_a, PROJECT_ID)
        txt_ab = f"bidi-a-to-b-{uuid.uuid4().hex[:8]}"
        m_ab = node_a.call_tool("peerpact_board_post", {
            "project_id": PROJECT_ID, "to": node_b.fp, "channel": DEFAULT_CHANNEL,
            "text": txt_ab, "observe_graph": False,
        })["msg_id"]
        expected_msgs["B"].add(m_ab)
        outbox_ab = wait_outbox_acked(node_a, PROJECT_ID, prev_ob, node_b.fp)
        acks_ab = proxy.recent_submit_acks(sub_idx)
        wait_msg_persisted(node_b, PROJECT_ID, m_ab)
        read_ab = verify_board_read_msg(node_b, PROJECT_ID, m_ab, node_a.fp, txt_ab)

        sub_idx = proxy.submit_200_count()
        prev_ob = outbox_keys(node_b, PROJECT_ID)
        txt_ba = f"bidi-b-to-a-reply-{uuid.uuid4().hex[:8]}"
        m_ba = node_b.call_tool("peerpact_board_post", {
            "project_id": PROJECT_ID, "to": node_a.fp, "channel": DEFAULT_CHANNEL,
            "text": txt_ba, "ref_seq": read_ab["seq"], "observe_graph": False,
        })["msg_id"]
        expected_msgs["A"].add(m_ba)
        outbox_ba = wait_outbox_acked(node_b, PROJECT_ID, prev_ob, node_a.fp)
        acks_ba = proxy.recent_submit_acks(sub_idx)
        wait_msg_persisted(node_a, PROJECT_ID, m_ba)
        a_seq_ab = inspect_node_db(node_a.db_path, PROJECT_ID)["messages_by_id"][m_ab]["seq"]
        read_ba = verify_board_read_msg(node_a, PROJECT_ID, m_ba, node_b.fp, txt_ba, expected_ref_seq=a_seq_ab)

        bidi_result = {
            "a_to_b": {
                "relay_ack_200": len(acks_ab) >= 1,
                "relay_ack_delivery_seq": acks_ab[-1].get("delivery_seq") if acks_ab else None,
                "sender_outbox_acked": outbox_ab["acked_at"] is not None,
                "sender_outbox_attempts": outbox_ab["attempts"],
                "recipient_board_persisted": read_ab["author_ok"] and read_ab["body_ok"],
                "recipient_seq": read_ab["seq"],
            },
            "b_to_a": {
                "relay_ack_200": len(acks_ba) >= 1,
                "relay_ack_delivery_seq": acks_ba[-1].get("delivery_seq") if acks_ba else None,
                "sender_outbox_acked": outbox_ba["acked_at"] is not None,
                "sender_outbox_attempts": outbox_ba["attempts"],
                "recipient_board_persisted": read_ba["author_ok"] and read_ba["body_ok"],
                "reply_linkage_ok": read_ba["ref_ok"],
                "recipient_seq": read_ba["seq"],
                "recipient_ref_seq": read_ba["ref_seq"],
                "expected_ref_seq": a_seq_ab,
            },
        }
        stage_times["bidirectional_s"] = round(time.monotonic() - t0, 3)

        # Stage 3: Offline B + durable relay restart (prove Relay ACK != B Board persistence)
        t0 = time.monotonic()
        stop_process(node_b.proc)
        node_b.proc = None
        if node_b.log_file is not None and not node_b.log_file.closed:
            node_b.log_file.close()

        sub_idx = proxy.submit_200_count()
        prev_ob = outbox_keys(node_a, PROJECT_ID)
        txt_pre = f"offline-pre-restart-{uuid.uuid4().hex[:8]}"
        m_pre = node_a.call_tool("peerpact_board_post", {
            "project_id": PROJECT_ID, "to": node_b.fp, "channel": DEFAULT_CHANNEL,
            "text": txt_pre, "observe_graph": False,
        })["msg_id"]
        expected_msgs["B"].add(m_pre)
        outbox_pre = wait_outbox_acked(node_a, PROJECT_ID, prev_ob, node_b.fp)
        acks_pre = proxy.recent_submit_acks(sub_idx)
        b_rows_pre_offline = inspect_node_db(node_b.db_path, PROJECT_ID)["msg_ids"].count(m_pre)
        relay_state_file = relay_state_dir / "state.v1"
        relay_state_size_pre = relay_state_file.stat().st_size if relay_state_file.exists() else 0

        # Restart durable peerpact-relay server on exact same state dir, port, bearer token.
        stop_process(relay_proc)
        relay_proc = None
        if relay_log_file is not None:
            relay_log_file.close()
            relay_log_file = None
        time.sleep(0.4)
        relay_proc, relay_log_file = start_relay(
            relay_bin, relay_port, relay_state_dir, relay_token, relay_log_path
        )
        wait_ws_connected([node_a, node_c, node_d], PROJECT_ID)

        sub_idx = proxy.submit_200_count()
        prev_ob = outbox_keys(node_a, PROJECT_ID)
        txt_post = f"offline-post-restart-{uuid.uuid4().hex[:8]}"
        m_post = node_a.call_tool("peerpact_board_post", {
            "project_id": PROJECT_ID, "to": node_b.fp, "channel": DEFAULT_CHANNEL,
            "text": txt_post, "observe_graph": False,
        })["msg_id"]
        expected_msgs["B"].add(m_post)
        outbox_post = wait_outbox_acked(node_a, PROJECT_ID, prev_ob, node_b.fp)
        acks_post = proxy.recent_submit_acks(sub_idx)
        b_rows_post_offline = inspect_node_db(node_b.db_path, PROJECT_ID)["msg_ids"].count(m_post)

        # Restart B with exact same state dir, identity, pins, and ports.
        start_node(node_bin, node_b, relay_url, relay_token)
        wait_ws_connected([node_a, node_b, node_c, node_d], PROJECT_ID)

        delivered_exact = 0
        for mid, txt in ((m_pre, txt_pre), (m_post, txt_post)):
            wait_msg_persisted(node_b, PROJECT_ID, mid)
            rd = verify_board_read_msg(node_b, PROJECT_ID, mid, node_a.fp, txt)
            if rd["author_ok"] and rd["body_ok"] and inspect_node_db(node_b.db_path, PROJECT_ID)["msg_ids"].count(mid) == 1:
                delivered_exact += 1

        b_post_seq = inspect_node_db(node_b.db_path, PROJECT_ID)["messages_by_id"][m_post]["seq"]
        prev_ob = outbox_keys(node_b, PROJECT_ID)
        txt_off_reply = f"offline-recovery-reply-{uuid.uuid4().hex[:8]}"
        m_off_reply = node_b.call_tool("peerpact_board_post", {
            "project_id": PROJECT_ID, "to": node_a.fp, "channel": DEFAULT_CHANNEL,
            "text": txt_off_reply, "ref_seq": b_post_seq, "observe_graph": False,
        })["msg_id"]
        expected_msgs["A"].add(m_off_reply)
        wait_outbox_acked(node_b, PROJECT_ID, prev_ob, node_a.fp)
        wait_msg_persisted(node_a, PROJECT_ID, m_off_reply)
        a_post_seq = inspect_node_db(node_a.db_path, PROJECT_ID)["messages_by_id"][m_post]["seq"]
        rd_off_reply = verify_board_read_msg(node_a, PROJECT_ID, m_off_reply, node_b.fp, txt_off_reply, expected_ref_seq=a_post_seq)

        offline_result = {
            "pre_restart": {
                "relay_ack_200": len(acks_pre) >= 1,
                "sender_outbox_acked": outbox_pre["acked_at"] is not None,
                "recipient_rows_while_offline": b_rows_pre_offline,
                "relay_state_bytes_before_restart": relay_state_size_pre,
            },
            "post_restart": {
                "relay_ack_200": len(acks_post) >= 1,
                "sender_outbox_acked": outbox_post["acked_at"] is not None,
                "recipient_rows_while_offline": b_rows_post_offline,
            },
            "expected": 2,
            "delivered_exact_once": delivered_exact,
            "reply_after_recovery_ok": rd_off_reply["author_ok"] and rd_off_reply["body_ok"] and rd_off_reply["ref_ok"],
        }
        sample_rss_disk()
        stage_times["offline_relay_restart_s"] = round(time.monotonic() - t0, 3)

        # Stage 4: Lost-ACK submit drop + automatic outbox retry -> exactly-once Board row
        t0 = time.monotonic()
        sub_idx = proxy.submit_200_count()
        prev_ob = outbox_keys(node_a, PROJECT_ID)
        proxy.arm_drop_next_submit_ack()
        txt_la = f"lost-ack-{uuid.uuid4().hex[:8]}"
        m_la = node_a.call_tool("peerpact_board_post", {
            "project_id": PROJECT_ID, "to": node_b.fp, "channel": DEFAULT_CHANNEL,
            "text": txt_la, "observe_graph": False,
        })["msg_id"]
        expected_msgs["B"].add(m_la)
        outbox_la = wait_outbox_acked(node_a, PROJECT_ID, prev_ob, node_b.fp, timeout=25.0)
        wait_msg_persisted(node_b, PROJECT_ID, m_la, timeout=20.0)
        time.sleep(0.5)
        la_acks = proxy.recent_submit_acks(sub_idx)
        dropped_events = proxy.get_dropped_submit_events()
        la_b_count = inspect_node_db(node_b.db_path, PROJECT_ID)["msg_ids"].count(m_la)
        stage_times["lost_ack_s"] = round(time.monotonic() - t0, 3)

        # Stage 5: Graph observation — C authorized (metadata-only), D unauthorized (0 rows)
        t0 = time.monotonic()
        canary_body = f"PRIVATE_DURABLE_CANARY_{uuid.uuid4().hex}"
        canary_thread = f"private-durable-thread-{uuid.uuid4().hex[:12]}"
        for ep in (node_a, node_b):
            st_p, body_p = ep.http_json("POST", "/v1/graph/observation-policy", {
                "project_id": PROJECT_ID,
                "share_board_edges": True,
                "share_with": [node_c.public_identity()],
                "accept_from": [],
            })
            if st_p != 200:
                raise RuntimeError(f"install share policy on {ep.label} failed status={st_p}: {body_p}")
        st_c, body_c = node_c.http_json("POST", "/v1/graph/observation-policy", {
            "project_id": PROJECT_ID,
            "share_board_edges": False,
            "share_with": [],
            "accept_from": [node_a.public_identity(), node_b.public_identity()],
        })
        if st_c != 200:
            raise RuntimeError(f"install observer policy on C failed status={st_c}: {body_c}")

        m_graph = node_a.call_tool("peerpact_board_post", {
            "project_id": PROJECT_ID, "to": node_b.fp, "channel": DEFAULT_CHANNEL,
            "text": f"{canary_body} private durable message",
            "thread_id": canary_thread,
            "observe_graph": True,
        })["msg_id"]
        expected_msgs["B"].add(m_graph)
        wait_msg_persisted(node_b, PROJECT_ID, m_graph)

        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            ph = inspect_node_db(node_c.db_path, PROJECT_ID)["graph_obs_phases"]
            if ph.get("local_persisted", 0) >= 1 and ph.get("recipient_persisted", 0) >= 1:
                break
            time.sleep(0.2)

        info_c = inspect_node_db(node_c.db_path, PROJECT_ID, [canary_body, canary_thread])
        info_d = inspect_node_db(node_d.db_path, PROJECT_ID, [canary_body, canary_thread])
        st_gc, graph_c = node_c.http_json("GET", f"/v1/graph?project_id={urllib.parse.quote(PROJECT_ID)}")
        st_gd, graph_d = node_d.http_json("GET", f"/v1/graph?project_id={urllib.parse.quote(PROJECT_ID)}")
        c_edges = graph_c.get("data", {}).get("edges", []) if st_gc == 200 else []
        d_edges = graph_d.get("data", {}).get("edges", []) if st_gd == 200 else []
        c_has_edge = any(str(e.get("id", "")).startswith("observed:") and e.get("state") == "recipient_reported" for e in c_edges)
        d_has_edge = any(str(e.get("id", "")).startswith("observed:") for e in d_edges)
        gc_text = json.dumps(graph_c)
        body_leaks = (
            info_c["canary_hits_messages"]
            + info_c["canary_hits_telemetry"]
            + info_d["canary_hits_messages"]
            + info_d["canary_hits_telemetry"]
            + (1 if (canary_body in gc_text or canary_thread in gc_text) else 0)
        )
        graph_result = {
            "authorized_c_phases": info_c["graph_obs_phases"],
            "authorized_c_has_observed_edge": c_has_edge,
            "authorized_c_both_phases": (
                info_c["graph_obs_phases"].get("local_persisted", 0) >= 1
                and info_c["graph_obs_phases"].get("recipient_persisted", 0) >= 1
                and c_has_edge
            ),
            "unauthorized_d_obs_rows": info_d["graph_obs_rows"],
            "unauthorized_d_has_edge": d_has_edge,
            "body_leaks": body_leaks,
        }
        stage_times["graph_s"] = round(time.monotonic() - t0, 3)

        # Stage 6: Passive direct-wake projections + WS replay (NO real models / NO live adapter)
        t0 = time.monotonic()
        grant_id = f"qa02-wake-grant-{uuid.uuid4().hex[:8]}"
        session_id = f"qa02-wake-session-{uuid.uuid4().hex[:8]}"
        st_g, body_g = node_b.http_json("POST", "/v1/wake/grant", {
            "schema": 1,
            "enabled": True,
            "grantId": grant_id,
            "projectId": PROJECT_ID,
            "sessionId": session_id,
            "local": node_b.full_key_camel(),
            "senders": [node_a.full_key_camel()],
            "scope": "board-read-only",
            "expiresAtMs": int(time.time() * 1000) + 3_600_000,
        })
        if st_g != 200:
            raise RuntimeError(f"install wake grant failed status={st_g}: {body_g}")

        def b_wakes() -> int:
            return inspect_node_db(node_b.db_path, PROJECT_ID)["wake_projection_count"]

        w0 = b_wakes()

        m_plain = node_a.call_tool("peerpact_board_post", {
            "project_id": PROJECT_ID, "to": node_b.fp, "channel": DEFAULT_CHANNEL,
            "text": f"wake-plain-{uuid.uuid4().hex[:8]}", "observe_graph": False,
        })["msg_id"]
        expected_msgs["B"].add(m_plain)
        wait_msg_persisted(node_b, PROJECT_ID, m_plain)
        time.sleep(0.25)
        w1 = b_wakes()

        m_prose = node_a.call_tool("peerpact_board_post", {
            "project_id": PROJECT_ID, "to": node_b.fp, "channel": DEFAULT_CHANNEL,
            "text": f"prose @{node_b.signing_key} no wake {uuid.uuid4().hex[:8]}", "observe_graph": False,
        })["msg_id"]
        expected_msgs["B"].add(m_prose)
        wait_msg_persisted(node_b, PROJECT_ID, m_prose)
        time.sleep(0.25)
        w2 = b_wakes()

        m_unauth = node_d.call_tool("peerpact_board_post", {
            "project_id": PROJECT_ID, "to": node_b.fp, "channel": DEFAULT_CHANNEL,
            "text": f"wake-unauth-d-{uuid.uuid4().hex[:8]}",
            "wake_target": f"@{node_b.signing_key}",
            "observe_graph": False,
        })["msg_id"]
        expected_msgs["B"].add(m_unauth)
        wait_msg_persisted(node_b, PROJECT_ID, m_unauth)
        time.sleep(0.25)
        w3 = b_wakes()

        proxy.arm_ws_capture(PROJECT_ID, node_b.fp)
        m_auth = node_a.call_tool("peerpact_board_post", {
            "project_id": PROJECT_ID, "to": node_b.fp, "channel": DEFAULT_CHANNEL,
            "text": f"wake-auth-{uuid.uuid4().hex[:8]}",
            "wake_target": f"@{node_b.signing_key}",
            "observe_graph": False,
        })["msg_id"]
        expected_msgs["B"].add(m_auth)
        wait_msg_persisted(node_b, PROJECT_ID, m_auth)
        time.sleep(0.4)
        captured = proxy.disarm_ws_capture()
        w4 = b_wakes()

        st_wn, wn = node_b.http_json(
            "GET",
            f"/v1/wake/next?grantId={urllib.parse.quote(grant_id)}&sessionId={urllib.parse.quote(session_id)}&after=0&waitMs=0",
        )
        candidates = wn.get("data", []) if st_wn == 200 else []

        replay_injected = proxy.replay_last_ws_frame(PROJECT_ID, node_b.fp) if captured > 0 else False
        time.sleep(0.8)
        w5 = b_wakes()
        replay_msg_count = inspect_node_db(node_b.db_path, PROJECT_ID)["msg_ids"].count(m_auth)

        st_rev, body_rev = node_b.http_json("POST", "/v1/wake/revoke", {
            "grantId": grant_id, "sessionId": session_id,
        })
        if st_rev != 200:
            raise RuntimeError(f"revoke wake grant failed status={st_rev}: {body_rev}")
        m_rev = node_a.call_tool("peerpact_board_post", {
            "project_id": PROJECT_ID, "to": node_b.fp, "channel": DEFAULT_CHANNEL,
            "text": f"wake-revoked-{uuid.uuid4().hex[:8]}",
            "wake_target": f"@{node_b.signing_key}",
            "observe_graph": False,
        })["msg_id"]
        expected_msgs["B"].add(m_rev)
        wait_msg_persisted(node_b, PROJECT_ID, m_rev)
        time.sleep(0.3)
        w6 = b_wakes()

        wrong_wakes = sum(
            inspect_node_db(nodes[lbl].db_path, PROJECT_ID)["wake_projection_count"]
            for lbl in ("A", "C", "D")
        )
        wake_result = {
            "plain_delta": w1 - w0,
            "prose_at_delta": w2 - w1,
            "unauth_sender_delta": w3 - w2,
            "authorized_target_delta": w4 - w3,
            "wake_next_api_count": len(candidates),
            "wake_next_matches_msg_id": len(candidates) == 1 and candidates[0].get("messageId") == m_auth,
            "replay_delta": w5 - w4,
            "revoked_delta": w6 - w5,
            "wrong_agent_wakes": wrong_wakes,
        }
        dedup_result = {
            "lost_ack_drop_injected": len(dropped_events) >= 1,
            "lost_ack_submit_count": len(la_acks),
            "lost_ack_outbox_attempts": outbox_la["attempts"],
            "lost_ack_recipient_count": la_b_count,
            "ws_replay_frames_captured": captured,
            "ws_replay_injected": replay_injected,
            "ws_replay_msg_count": replay_msg_count,
            "ws_replay_wake_delta": w5 - w4,
        }
        stage_times["wake_and_replay_s"] = round(time.monotonic() - t0, 3)

        # Stage 7: Final DB audit across all 4 nodes
        t0 = time.monotonic()
        deadline = time.monotonic() + 15.0
        stuck_total = 1
        while time.monotonic() < deadline:
            stuck_total = sum(
                inspect_node_db(nd.db_path, PROJECT_ID)["stuck_outbox_rows"] for nd in nodes.values()
            )
            if stuck_total == 0:
                break
            time.sleep(0.2)

        dup_total = 0
        lost_total = 0
        for lbl, nd in nodes.items():
            info = inspect_node_db(nd.db_path, PROJECT_ID)
            dup_total += info["duplicate_msg_ids"] + info["duplicate_message_bodies"]
            lost_total += len(expected_msgs[lbl] - set(info["msg_ids"]))

        sample_rss_disk()
        proxy_stats = proxy.snapshot_stats()
        stage_times["audit_s"] = round(time.monotonic() - t0, 3)

        if relay_log_path.exists():
            for ln in relay_log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-30:]:
                log_excerpt.append(f"[relay] {redactor.scrub_text(ln)}")
        for lbl in ("A", "B", "C", "D"):
            lp = nodes[lbl].log_path
            if lp.exists():
                for ln in lp.read_text(encoding="utf-8", errors="replace").splitlines()[-10:]:
                    log_excerpt.append(f"[node-{lbl}] {redactor.scrub_text(ln)}")

        # Clean shutdown
        for nd in nodes.values():
            nd.update_rss()
            stop_process(nd.proc)
            nd.proc = None
            if nd.log_file is not None and not nd.log_file.closed:
                nd.log_file.close()
        proxy.stop()
        proxy = None
        stop_process(relay_proc)
        relay_proc = None
        if relay_log_file is not None and not relay_log_file.closed:
            relay_log_file.close()

        lingering = check_lingering_lab_processes(run_dir)
        scratch_removed = False
        if not args.keep_scratch:
            shutil.rmtree(run_dir, ignore_errors=False)
            scratch_removed = not run_dir.exists()

        node_peaks = {lbl: nd.peak_rss_bytes for lbl, nd in nodes.items()}
        ctrl_rss = (
            int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * 1024
            if resource is not None
            else 0
        )
        metrics = {
            "bidirectional": bidi_result,
            "offline_recovery": offline_result,
            "exactly_once": dedup_result,
            "duplicate_messages": dup_total,
            "lost_messages": lost_total,
            "stuck_outbox_rows": stuck_total,
            "graph": graph_result,
            "wake": wake_result,
            "resources": {
                "node_peak_rss_bytes": node_peaks,
                "relay_peak_rss_bytes": relay_peak_rss,
                "controller_and_proxy_peak_rss_bytes": ctrl_rss,
                "aggregate_peak_rss_bytes": sum(node_peaks.values()) + relay_peak_rss + ctrl_rss,
                "min_free_disk_bytes": min_free_disk,
            },
            "cleanup": {
                "children_stopped": True,
                "lingering_processes": len(lingering),
                "lingering_pids": lingering,
                "scratch_removed": scratch_removed,
            },
        }
        verdict = evaluate_thresholds(metrics, thresholds)
        result = {
            "milestone": "QA02-M3",
            "kind": "test-only",
            "scope": scope_label,
            "release_approval": "BLOCKED",
            "source_commit": target_commit,
            "binaries": {
                "peerpact_node": {"sha256": node_sha, "bytes": node_size},
                "peerpact_relay": {"sha256": relay_sha, "bytes": relay_size},
            },
            "lab_config": {
                "project_id": PROJECT_ID,
                "nodes": ["A", "B", "C (authorized observer)", "D (unauthorized observer/sender)"],
                "relay_profile": "private_durable_server",
                "bind": "127.0.0.1",
                "probe_interval_s": 0,
                "ports_reserved_excluded": sorted(RESERVED_PORTS),
            },
            "thresholds": thresholds,
            "stage_times_s": stage_times,
            "total_elapsed_s": round(time.monotonic() - t_start, 3),
            "proxy_stats": proxy_stats,
            "metrics": metrics,
            "verdict": verdict,
            "status": "PASS" if verdict["all_passed"] else "FAIL",
        }
    finally:
        for nd in nodes.values():
            stop_process(nd.proc)
            if nd.log_file is not None and not nd.log_file.closed:
                nd.log_file.close()
        if proxy is not None:
            proxy.stop()
        if relay_proc is not None:
            stop_process(relay_proc)
        if relay_log_file is not None and not relay_log_file.closed:
            relay_log_file.close()
        if not args.keep_scratch and run_dir.exists():
            shutil.rmtree(run_dir, ignore_errors=True)

    redacted = redactor.scrub_obj(result)
    out_json = evidence_dir / "durable-e2e-result.json"
    out_log = evidence_dir / "durable-e2e-filtered.log"
    out_json.write_text(json.dumps(redacted, indent=2) + "\n", encoding="utf-8")
    out_log.write_text("\n".join(log_excerpt) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": redacted["status"],
        "output": out_json.name,
        "checks_passed": sum(1 for c in redacted["verdict"]["checks"].values() if c["pass"]),
        "checks_total": len(redacted["verdict"]["checks"]),
    }, indent=2))
    return 0 if redacted["verdict"]["all_passed"] else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="PeerPact QA02-M3 durable loopback E2E harness")
    p.add_argument("--bin-dir", default=str(DEFAULT_BIN_DIR))
    p.add_argument("--scratch-dir", default=str(DEFAULT_SCRATCH_DIR))
    p.add_argument("--evidence-dir", default=None)
    p.add_argument("--target-commit", default=None)
    p.add_argument("--target-ref", default=None)
    p.add_argument("--scope-label", default=None)
    p.add_argument("--keep-scratch", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    return run_lab(build_parser().parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
