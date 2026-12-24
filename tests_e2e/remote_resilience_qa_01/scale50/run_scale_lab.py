#!/usr/bin/env python3
"""PeerPact PP-REMOTE-QA-01 Milestone 3: N-node single-host loopback WSS lab.

Scope: SYNTHETIC N-PROCESS SINGLE-HOST LOOPBACK WSS LAB.
This harness spawns N local `peerpact-node` processes against one local durable
`peerpact-relay server` behind an ephemeral loopback TLS terminator proxy
(`wss://127.0.0.1:<tls_port>` -> `http://127.0.0.1:<relay_port>`).

It is NOT 50 real machines, NOT a WAN test, NOT a public relay test, and makes
NO real AI model calls (passive wake-projection inspection only).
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
import resource
import shutil
import signal
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request
import uuid

PROJECT_ID = "pp-remote-qa-01-scale"
DEFAULT_CHANNEL = "general"
MAX_GRAPH_PEERS = 16
RESERVED_PORTS = frozenset({8787, 8788, 8789, 8790})
MIN_FREE_DISK_BYTES = int(1.5 * 1024 * 1024 * 1024)  # 1.5 GiB
MAX_AGGREGATE_RSS_BYTES = 6 * 1024 * 1024 * 1024     # 6 GiB
MIN_IDLE_WINDOW_S = 25.0
SOURCE_COMMIT = "7bbe64df96850e4728c48aff3d2acc0e88d058b1"
SCOPE_LABEL = (
    "synthetic N-process single-host loopback WSS lab "
    "(NOT 50 real machines, NOT WAN, NOT public relay, NO real model calls)"
)

PREDEFINED_THRESHOLDS: dict[str, Any] = {
    "scope": SCOPE_LABEL,
    "min_connected_ratio": 1.0,
    "min_idle_window_s": MIN_IDLE_WINDOW_S,
    "max_idle_drain_requests": 0,
    "min_offline_recovery_ratio": 1.0,
    "max_duplicate_messages": 0,
    "max_lost_messages": 0,
    "max_stuck_outbox_rows": 0,
    "max_graph_peers_bound": MAX_GRAPH_PEERS,
    "require_over_bound_policy_rejected_when_applicable": True,
    "max_graph_metadata_leaks": 0,
    "max_graph_body_leaks": 0,
    "expected_target_wakes_on_authorized_mention": 1,
    "expected_target_wakes_on_plain": 0,
    "expected_target_wakes_on_prose_at": 0,
    "expected_target_wakes_on_unauth_sender": 0,
    "expected_target_wakes_on_revoked_grant": 0,
    "expected_target_wakes_on_replay": 0,
    "require_replay_injected": True,
    "require_wake_api_match": True,
    "max_wrong_agent_wakes": 0,
    "max_aggregate_rss_bytes": MAX_AGGREGATE_RSS_BYTES,
    "min_free_disk_bytes": MIN_FREE_DISK_BYTES,
    "max_lingering_child_processes": 0,
    "require_scratch_cleaned": True,
}


class Redactor:
    """Scrubs tokens, credentials, signatures, and private keys from logs/JSON."""

    _RE_BEARER = re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+")
    _RE_BEARER_SHORT = re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{12,}")
    _RE_PEM = re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        re.DOTALL,
    )
    _RE_GH = re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
    _RE_QUERY_SECRET = re.compile(
        r"([?&](?:sig|pubkey|ts|token|control_token|authorization|bearer|ticket)=)[^&\s\"']+",
        re.IGNORECASE,
    )
    _RE_TOKEN_KV = re.compile(
        r"(?i)((?:PEERPACT_RELAY_TOKEN|PEERPACT_CONTROL_TOKEN|control_token|bearer_token|capability|claimNonce)"
        r"[\"'=:\s]+)([A-Za-z0-9._~+/=-]{16,})"
    )

    def __init__(self, secrets: list[str] | None = None) -> None:
        self._secrets: list[str] = []
        if secrets:
            for item in secrets:
                self.add(item)

    def add(self, secret: str) -> None:
        if secret and len(secret) >= 8 and secret not in self._secrets:
            self._secrets.append(secret)

    def scrub_text(self, text: str) -> str:
        out = self._RE_PEM.sub("[REDACTED_PRIVATE_KEY]", text)
        for secret in self._secrets:
            out = out.replace(secret, "[REDACTED]")
        out = self._RE_BEARER.sub(r"\1[REDACTED]", out)
        out = self._RE_BEARER_SHORT.sub(r"\1[REDACTED]", out)
        out = self._RE_GH.sub("[REDACTED_GH_TOKEN]", out)
        out = self._RE_QUERY_SECRET.sub(r"\1[REDACTED]", out)
        out = self._RE_TOKEN_KV.sub(r"\1[REDACTED]", out)
        return out

    def scrub_obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.scrub_text(value)
        if isinstance(value, list):
            return [self.scrub_obj(v) for v in value]
        if isinstance(value, dict):
            return {
                self.scrub_text(str(k)): self.scrub_obj(v) for k, v in value.items()
            }
        return value


def raise_nofile_limit(target: int = 4096) -> dict[str, int]:
    """Raise soft RLIMIT_NOFILE up to min(target, hard) inside this process."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    new_soft = soft
    if hard == resource.RLIM_INFINITY:
        new_soft = max(soft, target)
    else:
        new_soft = max(soft, min(target, hard))
    if new_soft != soft:
        resource.setrlimit(resource.RLIMIT_NOFILE, (new_soft, hard))
    after_soft, after_hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    return {
        "before_soft": int(soft),
        "before_hard": int(hard),
        "after_soft": int(after_soft),
        "after_hard": int(after_hard),
    }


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


def dir_size_bytes(path: Path) -> int:
    if not path.exists():
        return 0
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    return total


class PortAllocator:
    """Allocates disjoint loopback TCP ports strictly outside 8787..8790."""

    def __init__(self, start: int = 21000, end: int = 39999) -> None:
        self._next = start
        self._end = end
        self._allocated: set[int] = set()

    def alloc(self) -> int:
        while self._next <= self._end:
            port = self._next
            self._next += 1
            if port in RESERVED_PORTS or port in self._allocated:
                continue
            if self._is_free(port):
                self._allocated.add(port)
                return port
        raise RuntimeError("exhausted loopback port range")

    @staticmethod
    def _is_free(port: int) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                return False
        return True

    @property
    def allocated(self) -> frozenset[int]:
        return frozenset(self._allocated)


def generate_ephemeral_ca_and_cert(tls_dir: Path) -> dict[str, Path]:
    """Generate ephemeral EC P-256 lab CA + SAN server cert using openssl CLI.

    Nothing is installed system-wide; callers pass `ca.crt` via SSL_CERT_FILE
    exclusively to child lab processes.
    """
    tls_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(tls_dir, 0o700)

    ca_key = tls_dir / "ca.key"
    ca_crt = tls_dir / "ca.crt"
    ca_srl = tls_dir / "ca.srl"
    ca_cnf = tls_dir / "ca.cnf"
    srv_key = tls_dir / "server.key"
    srv_csr = tls_dir / "server.csr"
    srv_crt = tls_dir / "server.crt"
    srv_ext = tls_dir / "server.ext"

    ca_cnf.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "x509_extensions=v3_ca\n"
        "prompt=no\n"
        "[dn]\n"
        "CN=PeerPact-QA-01-Ephemeral-Lab-CA\n"
        "[v3_ca]\n"
        "basicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n",
        encoding="utf-8",
    )
    srv_ext.write_text(
        "[v3_req]\n"
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n",
        encoding="utf-8",
    )

    def run_openssl(args: list[str]) -> None:
        res = subprocess.run(
            ["openssl", *args],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res.returncode != 0:
            raise RuntimeError(f"openssl failed ({args[0]}): {res.stderr.strip()}")

    run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)])
    os.chmod(ca_key, 0o600)
    run_openssl([
        "req", "-x509", "-new", "-nodes",
        "-key", str(ca_key),
        "-sha256", "-days", "2",
        "-config", str(ca_cnf),
        "-extensions", "v3_ca",
        "-out", str(ca_crt),
    ])
    run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(srv_key)])
    os.chmod(srv_key, 0o600)
    run_openssl([
        "req", "-new",
        "-key", str(srv_key),
        "-subj", "/CN=127.0.0.1",
        "-out", str(srv_csr),
    ])
    run_openssl([
        "x509", "-req",
        "-in", str(srv_csr),
        "-CA", str(ca_crt),
        "-CAkey", str(ca_key),
        "-CAcreateserial",
        "-CAserial", str(ca_srl),
        "-out", str(srv_crt),
        "-days", "2",
        "-sha256",
        "-extfile", str(srv_ext),
        "-extensions", "v3_req",
    ])
    run_openssl(["verify", "-CAfile", str(ca_crt), str(srv_crt)])

    return {"ca_crt": ca_crt, "ca_key": ca_key, "server_crt": srv_crt, "server_key": srv_key}


def encode_ws_frame(opcode: int, payload: bytes, mask: bool = False) -> bytes:
    """Encode a single unfragmented RFC 6455 WebSocket frame."""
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
    """Incremental RFC 6455 frame parser preserving exact raw wire bytes."""

    def __init__(self) -> None:
        self._buf = bytearray()

    def feed(self, data: bytes) -> list[WsFrame]:
        self._buf.extend(data)
        frames: list[WsFrame] = []
        while len(self._buf) >= 2:
            b0 = self._buf[0]
            b1 = self._buf[1]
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


def strip_query(target: str) -> str:
    """Return path portion only (drops query strings containing auth params)."""
    return target.split("?", 1)[0].split("#", 1)[0]


def extract_query_param(target: str, name: str) -> str | None:
    if "?" not in target:
        return None
    qs = target.split("?", 1)[1].split("#", 1)[0]
    vals = urllib.parse.parse_qs(qs).get(name)
    return vals[0] if vals else None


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


class LoopbackTlsProxy:
    """Asyncio loopback TLS terminator proxy (127.0.0.1 only) with HTTP telemetry.

    Supports HTTP/1.1 keep-alive, chunked transfer encoding, WebSocket upgrades,
    idle-window HTTP request histograms (method + path only, never query/auth/body),
    and optional single-target in-memory WS frame capture/replay for QA tests.
    """

    def __init__(
        self,
        listen_port: int,
        upstream_port: int,
        cert_file: Path,
        key_file: Path,
    ) -> None:
        self.listen_port = listen_port
        self.upstream_port = upstream_port
        self.cert_file = cert_file
        self.key_file = key_file

        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._startup_error: BaseException | None = None
        self._stop_event: asyncio.Event | None = None
        self._server: asyncio.AbstractServer | None = None

        self._lock = threading.Lock()
        self.http_total: Counter[str] = Counter()
        self.http_idle: Counter[str] = Counter()
        self.idle_window_active = False
        self.idle_drain_requests = 0
        self.ws_upgrades_total = 0
        self.ws_active = 0
        self.upstream_connect_errors = 0

        self._ws_conns: list[_WsConn] = []
        self._capture_target: tuple[str, str] | None = None
        self._captured_ws_payloads: list[bytes] = []

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run_thread, name="tls-proxy", daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout=15):
            raise RuntimeError("LoopbackTlsProxy timed out starting")
        if self._startup_error is not None:
            raise RuntimeError(f"LoopbackTlsProxy failed to start: {self._startup_error}")

    def stop(self) -> None:
        loop = self._loop
        stop_ev = self._stop_event
        if loop is not None and stop_ev is not None and not loop.is_closed():
            loop.call_soon_threadsafe(stop_ev.set)
        if self._thread is not None:
            self._thread.join(timeout=15)

    def reset_idle_window(self) -> None:
        with self._lock:
            self.http_idle.clear()
            self.idle_drain_requests = 0
            self.idle_window_active = True

    def stop_idle_window(self) -> dict[str, Any]:
        with self._lock:
            self.idle_window_active = False
            return {
                "http_histogram": dict(sorted(self.http_idle.items())),
                "drain_requests": self.idle_drain_requests,
                "ws_active": self.ws_active,
            }

    def snapshot_stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "http_total": dict(sorted(self.http_total.items())),
                "ws_upgrades_total": self.ws_upgrades_total,
                "ws_active": self.ws_active,
                "upstream_connect_errors": self.upstream_connect_errors,
            }

    def arm_ws_capture(self, project_id: str, peer_fp: str) -> None:
        with self._lock:
            self._capture_target = (project_id, peer_fp.lower())
            self._captured_ws_payloads.clear()

    def disarm_ws_capture(self) -> int:
        with self._lock:
            self._capture_target = None
            return len(self._captured_ws_payloads)

    def captured_ws_count(self) -> int:
        with self._lock:
            return len(self._captured_ws_payloads)

    def replay_last_ws_frame(self, project_id: str, peer_fp: str, timeout: float = 5.0) -> bool:
        """Re-inject the last captured relay->client WS TEXT frame onto an active socket."""
        with self._lock:
            if not self._captured_ws_payloads:
                return False
            payload = self._captured_ws_payloads[-1]
            conns = [
                c for c in self._ws_conns
                if c.project_id == project_id and c.peer_fp == peer_fp.lower()
            ]
        if not conns or self._loop is None or self._loop.is_closed():
            return False
        raw = encode_ws_frame(opcode=0x1, payload=payload, mask=False)
        fut = asyncio.run_coroutine_threadsafe(conns[-1].write_raw(raw), self._loop)
        fut.result(timeout=timeout)
        return True

    def _run_thread(self) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(self._serve())
        except BaseException as exc:  # pragma: no cover - surfaced via _startup_error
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
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(self.cert_file), keyfile=str(self.key_file))
        self._stop_event = asyncio.Event()
        self._server = await asyncio.start_server(
            self._handle_client,
            host="127.0.0.1",
            port=self.listen_port,
            ssl=ctx,
            backlog=256,
            reuse_address=True,
        )
        self._ready.set()
        await self._stop_event.wait()
        self._server.close()
        await self._server.wait_closed()

    def _record_request(self, method: str, raw_target: str) -> None:
        path = strip_query(raw_target)
        key = f"{method.upper()} {path}"
        with self._lock:
            self.http_total[key] += 1
            if self.idle_window_active:
                self.http_idle[key] += 1
                if method.upper() == "GET" and path == "/v1/relay/drain":
                    self.idle_drain_requests += 1

    @staticmethod
    async def _read_headers(reader: asyncio.StreamReader) -> bytes | None:
        try:
            data = await reader.readuntil(b"\r\n\r\n")
            return data
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, OSError):
            return None

    @staticmethod
    def _parse_start_and_headers(raw_head: bytes) -> tuple[str, str, str, dict[str, str]]:
        text = raw_head.decode("latin-1")
        lines = text.split("\r\n")
        parts = lines[0].split(" ", 2)
        if len(parts) < 3:
            raise ValueError("malformed HTTP start line")
        method, target, version = parts[0], parts[1], parts[2]
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if not line:
                continue
            if ":" in line:
                k, v = line.split(":", 1)
                lk = k.strip().lower()
                if lk in headers:
                    headers[lk] = f"{headers[lk]}, {v.strip()}"
                else:
                    headers[lk] = v.strip()
        return method, target, version, headers

    @staticmethod
    async def _forward_body(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        headers: dict[str, str],
    ) -> None:
        te = headers.get("transfer-encoding", "").lower()
        if "chunked" in te:
            while True:
                line = await reader.readline()
                if not line:
                    raise ConnectionError("truncated chunk header")
                writer.write(line)
                size_str = line.split(b";", 1)[0].strip()
                chunk_size = int(size_str, 16)
                if chunk_size == 0:
                    while True:
                        trailer = await reader.readline()
                        writer.write(trailer)
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    await writer.drain()
                    return
                chunk = await reader.readexactly(chunk_size + 2)
                writer.write(chunk)
        elif "content-length" in headers:
            remaining = int(headers["content-length"])
            while remaining > 0:
                piece = await reader.read(min(remaining, 65536))
                if not piece:
                    raise ConnectionError("truncated fixed body")
                writer.write(piece)
                remaining -= len(piece)
            await writer.drain()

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
                method, target, version, req_headers = self._parse_start_and_headers(req_head)
                self._record_request(method, target)
                is_upgrade = (
                    req_headers.get("upgrade", "").lower() == "websocket"
                    and "upgrade" in req_headers.get("connection", "").lower()
                )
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
                await up_writer.drain()
                if method.upper() not in ("GET", "HEAD") or "content-length" in req_headers or "transfer-encoding" in req_headers:
                    await self._forward_body(client_reader, up_writer, req_headers)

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

                client_writer.write(resp_head)
                await client_writer.drain()

                if is_upgrade and status_code == 101:
                    peer_fp = (extract_query_param(target, "peer") or "").lower()
                    project_id = extract_query_param(target, "project_id") or "default"
                    await self._tunnel_websocket(
                        project_id, peer_fp, client_reader, client_writer, up_reader, up_writer
                    )
                    return

                if status_code not in (101, 204, 304) and method.upper() != "HEAD":
                    if "chunked" in resp_headers.get("transfer-encoding", "").lower():
                        await self._forward_body(up_reader, client_writer, resp_headers)
                    elif "content-length" in resp_headers:
                        await self._forward_body(up_reader, client_writer, resp_headers)
                    else:
                        while True:
                            chunk = await up_reader.read(65536)
                            if not chunk:
                                break
                            client_writer.write(chunk)
                            await client_writer.drain()
                        return

                req_close = "close" in req_headers.get("connection", "").lower() or version == "HTTP/1.0"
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
                    frames = parser.feed(data)
                    for frame in frames:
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


@dataclass
class Topology:
    n: int
    sender_a: int
    receiver_b: int
    auth_observers: list[int]
    extra_obs_17: int | None
    unauth_sender: int | None
    revoked_sender: int | None
    bystanders: list[int]
    offline_nodes: list[int]
    pair_edges: list[tuple[int, int]]
    ring_edges: list[tuple[int, int]]


def select_topology(n: int) -> Topology:
    """Assign disjoint QA roles and pairing graph for any N >= 2."""
    if n < 2:
        raise ValueError(f"nodes must be >= 2, got {n}")
    sender_a = 0
    receiver_b = 1
    next_idx = 2

    auth_obs_count = min(MAX_GRAPH_PEERS, max(0, n - 3)) if n >= 4 else 0
    auth_observers = list(range(next_idx, next_idx + auth_obs_count))
    next_idx += auth_obs_count

    extra_obs_17: int | None = None
    if n >= 19 and next_idx < n:
        extra_obs_17 = next_idx
        next_idx += 1

    unauth_sender: int | None = None
    if next_idx < n:
        unauth_sender = next_idx
        next_idx += 1

    revoked_sender: int | None = None
    if next_idx < n:
        revoked_sender = next_idx
        next_idx += 1

    bystanders = list(range(next_idx, n))

    # Offline recovery set: choose non-adjacent bystanders so every offline node
    # keeps at least one online paired neighbor in the ring topology.
    if n == 2:
        offline_nodes = [receiver_b]
    elif bystanders:
        spaced = bystanders[::2]
        offline_nodes = spaced[: min(4, len(spaced))]
    else:
        offline_nodes = [receiver_b]

    pairs: set[tuple[int, int]] = set()

    def add_pair(u: int, v: int) -> None:
        if u == v:
            return
        pairs.add((min(u, v), max(u, v)))

    add_pair(sender_a, receiver_b)
    for obs in auth_observers:
        add_pair(sender_a, obs)
        add_pair(receiver_b, obs)
    if extra_obs_17 is not None:
        add_pair(sender_a, extra_obs_17)
        add_pair(receiver_b, extra_obs_17)
    if unauth_sender is not None:
        add_pair(unauth_sender, receiver_b)
    if revoked_sender is not None:
        add_pair(revoked_sender, receiver_b)

    ring_edges: list[tuple[int, int]] = []
    if n >= 3:
        for i in range(n):
            j = (i + 1) % n
            ring_edges.append((i, j))
            add_pair(i, j)
    else:
        ring_edges.append((0, 1))

    return Topology(
        n=n,
        sender_a=sender_a,
        receiver_b=receiver_b,
        auth_observers=auth_observers,
        extra_obs_17=extra_obs_17,
        unauth_sender=unauth_sender,
        revoked_sender=revoked_sender,
        bystanders=bystanders,
        offline_nodes=offline_nodes,
        pair_edges=sorted(pairs),
        ring_edges=ring_edges,
    )


def read_proc_stats(pid: int) -> dict[str, int | float]:
    """Read Linux /proc/<pid> RSS, VmHWM, CPU seconds, and open FD count."""
    rss = 0
    hwm = 0
    cpu_s = 0.0
    fds = 0
    status_path = Path(f"/proc/{pid}/status")
    try:
        for line in status_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1]) * 1024
            elif line.startswith("VmHWM:"):
                hwm = int(line.split()[1]) * 1024
    except OSError:
        pass
    stat_path = Path(f"/proc/{pid}/stat")
    try:
        raw = stat_path.read_text(encoding="utf-8")
        rparen = raw.rfind(")")
        if rparen != -1:
            fields = raw[rparen + 2 :].split()
            if len(fields) > 13:
                utime = int(fields[11])
                stime = int(fields[12])
                hz = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
                cpu_s = (utime + stime) / float(hz)
    except (OSError, ValueError, KeyError):
        pass
    fd_dir = Path(f"/proc/{pid}/fd")
    try:
        fds = len(os.listdir(fd_dir))
    except OSError:
        pass
    return {"rss_bytes": rss, "hwm_bytes": hwm, "cpu_s": cpu_s, "open_fds": fds}


def inspect_node_db(
    db_path: Path,
    project_id: str,
    canary_strings: list[str] | None = None,
) -> dict[str, Any]:
    """Read-only SQLite inspection for duplicates, stuck outbox, wakes, graph rows, leaks."""
    uri = f"file:{db_path}?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=10.0)
    try:
        cur = con.cursor()
        msg_rows = cur.execute(
            "SELECT msg_id, author_fp, body_json FROM messages WHERE project_id = ?",
            (project_id,),
        ).fetchall()
        msg_ids = [r[0] for r in msg_rows]
        unique_ids = set(msg_ids)
        # Note: msg_id is PRIMARY KEY, so also check exact duplicate (author_fp, body_json) pairs.
        body_counter = Counter((r[1], r[2]) for r in msg_rows)
        duplicate_bodies = sum(c - 1 for c in body_counter.values() if c > 1)
        duplicate_ids = len(msg_ids) - len(unique_ids)

        stuck_outbox = cur.execute(
            "SELECT COUNT(*) FROM outbox WHERE project_id = ? AND acked_at IS NULL",
            (project_id,),
        ).fetchone()[0]
        total_outbox = cur.execute(
            "SELECT COUNT(*) FROM outbox WHERE project_id = ?",
            (project_id,),
        ).fetchone()[0]

        obs_rows = cur.execute(
            "SELECT event_id, detail_json FROM telemetry_events WHERE project_id = ? AND kind = ?",
            (project_id, "graph.board.observe.v1"),
        ).fetchall()
        obs_phases = Counter()
        for _eid, detail_json in obs_rows:
            try:
                parsed = json.loads(detail_json or "{}")
                obs_phases[parsed.get("phase", "unknown")] += 1
            except json.JSONDecodeError:
                obs_phases["invalid"] += 1

        wake_rows = cur.execute(
            "SELECT projection_seq, grant_id, msg_id, author_fp, status "
            "FROM direct_wake_projections WHERE project_id = ? ORDER BY projection_seq",
            (project_id,),
        ).fetchall()

        canary_hits_messages = 0
        canary_hits_telemetry = 0
        if canary_strings:
            for _mid, _author, body_json in msg_rows:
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
            "duplicate_msg_ids": duplicate_ids,
            "duplicate_message_bodies": duplicate_bodies,
            "stuck_outbox_rows": int(stuck_outbox),
            "total_outbox_rows": int(total_outbox),
            "graph_obs_rows": len(obs_rows),
            "graph_obs_phases": dict(obs_phases),
            "wake_projection_count": len(wake_rows),
            "wake_projection_msg_ids": [r[2] for r in wake_rows],
            "canary_hits_messages": canary_hits_messages,
            "canary_hits_telemetry": canary_hits_telemetry,
        }
    finally:
        con.close()


def evaluate_thresholds(metrics: dict[str, Any], thresholds: dict[str, Any] = PREDEFINED_THRESHOLDS) -> dict[str, Any]:
    """Evaluate all predefined quantitative M3 pass thresholds."""
    checks: dict[str, dict[str, Any]] = {}

    def check(name: str, passed: bool, actual: Any, expected: Any) -> None:
        checks[name] = {"pass": bool(passed), "actual": actual, "expected": expected}

    n = metrics["nodes_total"]
    connected = metrics["nodes_connected_wss"]
    ratio = connected / float(n) if n > 0 else 0.0
    check("wss_connected_all", ratio >= thresholds["min_connected_ratio"], f"{connected}/{n}", f"{n}/{n}")

    idle_s = metrics["idle_window_s"]
    idle_drain = metrics["idle_drain_requests"]
    idle_drain_report_delta = metrics.get("idle_drain_report_delta", 0)
    check(
        "idle_window_duration",
        idle_s >= thresholds["min_idle_window_s"],
        round(idle_s, 3),
        f">= {thresholds['min_idle_window_s']}",
    )
    check(
        "idle_zero_drain_proxy",
        idle_drain <= thresholds["max_idle_drain_requests"],
        idle_drain,
        f"== {thresholds['max_idle_drain_requests']}",
    )
    check(
        "idle_zero_drain_node_report_delta",
        idle_drain_report_delta <= thresholds["max_idle_drain_requests"],
        idle_drain_report_delta,
        f"== {thresholds['max_idle_drain_requests']}",
    )

    off_expected = metrics["offline_expected"]
    off_delivered = metrics["offline_delivered_exact_once"]
    off_ratio = off_delivered / float(off_expected) if off_expected > 0 else 0.0
    check(
        "offline_recovery_across_relay_restart",
        off_expected > 0 and off_ratio >= thresholds["min_offline_recovery_ratio"],
        f"{off_delivered}/{off_expected}",
        "100%",
    )

    check("zero_duplicate_messages", metrics["duplicate_messages"] <= thresholds["max_duplicate_messages"], metrics["duplicate_messages"], 0)
    check("zero_lost_messages", metrics["lost_messages"] <= thresholds["max_lost_messages"], metrics["lost_messages"], 0)
    check("zero_stuck_outbox_rows", metrics["stuck_outbox_rows"] <= thresholds["max_stuck_outbox_rows"], metrics["stuck_outbox_rows"], 0)

    graph = metrics["graph"]
    if graph["applicable"]:
        check(
            "graph_authorized_fanout",
            graph["authorized_received_both_phases"] == graph["authorized_expected"],
            f"{graph['authorized_received_both_phases']}/{graph['authorized_expected']}",
            f"{graph['authorized_expected']}/{graph['authorized_expected']}",
        )
        check(
            "graph_zero_unauthorized_metadata_leaks",
            graph["unauthorized_metadata_leaks"] <= thresholds["max_graph_metadata_leaks"],
            graph["unauthorized_metadata_leaks"],
            0,
        )
        check(
            "graph_zero_body_leaks",
            graph["body_leaks_on_observers"] <= thresholds["max_graph_body_leaks"],
            graph["body_leaks_on_observers"],
            0,
        )
        if graph["over_bound_test_applicable"] and thresholds["require_over_bound_policy_rejected_when_applicable"]:
            check(
                "graph_max_peers_16_bound_rejected",
                bool(graph["over_bound_policy_rejected"]),
                graph["over_bound_policy_rejected"],
                True,
            )

    wake = metrics["wake"]
    check("wake_plain_zero", wake["plain_delta"] == thresholds["expected_target_wakes_on_plain"], wake["plain_delta"], 0)
    check("wake_prose_at_zero", wake["prose_at_delta"] == thresholds["expected_target_wakes_on_prose_at"], wake["prose_at_delta"], 0)
    if wake["unauth_sender_tested"]:
        check("wake_unauth_sender_zero", wake["unauth_sender_delta"] == thresholds["expected_target_wakes_on_unauth_sender"], wake["unauth_sender_delta"], 0)
    check("wake_authorized_target_exact_one", wake["authorized_target_delta"] == thresholds["expected_target_wakes_on_authorized_mention"], wake["authorized_target_delta"], 1)
    if thresholds.get("require_wake_api_match"):
        check("wake_next_api_matches_target", bool(wake.get("wake_next_matches_msg_id")), wake.get("wake_next_matches_msg_id"), True)
    if thresholds.get("require_replay_injected"):
        check("wake_replay_frame_injected", bool(wake.get("replay_injected")), wake.get("replay_injected"), True)
    check("wake_replay_zero", wake["replay_delta"] == thresholds["expected_target_wakes_on_replay"], wake["replay_delta"], 0)
    check("wake_revoked_grant_zero", wake["revoked_delta"] == thresholds["expected_target_wakes_on_revoked_grant"], wake["revoked_delta"], 0)
    check("wake_zero_wrong_agent_wakes", wake["wrong_agent_wakes"] <= thresholds["max_wrong_agent_wakes"], wake["wrong_agent_wakes"], 0)

    res = metrics["resources"]
    check(
        "aggregate_rss_under_6gib",
        res["aggregate_peak_rss_bytes"] < thresholds["max_aggregate_rss_bytes"],
        res["aggregate_peak_rss_bytes"],
        f"< {thresholds['max_aggregate_rss_bytes']}",
    )
    check(
        "free_disk_ge_1_5gib",
        res["min_free_disk_bytes"] >= thresholds["min_free_disk_bytes"],
        res["min_free_disk_bytes"],
        f">= {thresholds['min_free_disk_bytes']}",
    )

    cleanup = metrics["cleanup"]
    check(
        "zero_lingering_child_processes",
        cleanup["lingering_processes"] <= thresholds["max_lingering_child_processes"],
        cleanup["lingering_processes"],
        0,
    )
    if thresholds["require_scratch_cleaned"]:
        check("scratch_cleaned", bool(cleanup["scratch_removed"]), cleanup["scratch_removed"], True)

    all_passed = all(c["pass"] for c in checks.values())
    return {"all_passed": all_passed, "checks": checks}


@dataclass
class NodeProc:
    index: int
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
    peak_fds: int = 0
    cpu_s: float = 0.0
    _peak_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def public_identity(self) -> dict[str, str]:
        return {
            "signing_key": self.signing_key,
            "static_key": self.static_key,
            "fingerprint": self.fp,
        }

    def full_key_camel(self) -> dict[str, str]:
        return {
            "signingKey": self.signing_key,
            "staticKey": self.static_key,
        }

    def update_stats(self) -> dict[str, int | float]:
        if self.proc is None or self.proc.poll() is not None:
            return {"rss_bytes": 0, "hwm_bytes": self.peak_rss_bytes, "cpu_s": self.cpu_s, "open_fds": 0}
        st = read_proc_stats(self.proc.pid)
        with self._peak_lock:
            self.peak_rss_bytes = max(self.peak_rss_bytes, int(st["hwm_bytes"]), int(st["rss_bytes"]))
            self.peak_fds = max(self.peak_fds, int(st["open_fds"]))
            self.cpu_s = max(self.cpu_s, float(st["cpu_s"]))
        return st

    def http_json(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        timeout: float = 15.0,
        use_metrics_port: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        port = self.metrics_port if use_metrics_port else self.mcp_port
        url = f"http://127.0.0.1:{port}{path}"
        headers = {"Host": f"127.0.0.1:{port}"}
        data: bytes | None = None
        if not use_metrics_port:
            headers["Authorization"] = f"Bearer {self.control_token}"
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
            raise RuntimeError(f"node[{self.index}] tool {name} failed status={status}: {payload}")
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
    relay_wss_url: str,
    relay_token: str,
    ca_crt: Path,
) -> None:
    node.data_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(node.data_dir, 0o700)
    if node.log_file is None or node.log_file.closed:
        node.log_file = node.log_path.open("ab")
    env = os.environ.copy()
    env["PEERPACT_RELAY_URL"] = relay_wss_url
    env["PEERPACT_RELAY_TOKEN"] = relay_token
    env["PEERPACT_CONTROL_TOKEN"] = node.control_token
    env["PEERPACT_DIRECT_WAKE_ENABLED"] = "1"
    env["PEERPACT_PROBE_INTERVAL_S"] = "0"
    env["PEERPACT_LOG_LEVEL"] = "warn"
    env["SSL_CERT_FILE"] = str(ca_crt)
    # Prevent any inherited proxy or hosted-only settings from interfering.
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


def pair_bound_v2(opener: NodeProc, responder: NodeProc, project_id: str) -> None:
    open_data = opener.call_tool(
        "peerpact_auth_export",
        {
            "format": "json",
            "bound_mode": "open",
            "project_id": project_id,
            "display_name": f"node-{opener.index}",
            "ttl_secs": 600,
        },
    )
    opening_content = open_data["content"]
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
            "bound_opening": opening_content,
            "role": "collaborator",
            "display_name": f"node-{responder.index}",
            "ttl_secs": 600,
        },
    )
    reply_content = reply_data["content"]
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
            "content": reply_content,
            "role": "collaborator",
        },
    )


def get_all_relay_states(node: NodeProc) -> dict[str, dict[str, Any]]:
    status, payload = node.http_json("GET", "/v1/connection/report")
    if status != 200 or not payload.get("ok"):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for entry in payload.get("data", {}).get("relays", []):
        if entry.get("route") == "shared_relay":
            pid = str(entry.get("project_id", ""))
            if pid:
                out[pid] = entry
    return out


def get_project_relay_state(node: NodeProc, project_id: str) -> dict[str, Any] | None:
    status, payload = node.http_json(
        "GET", f"/v1/connection/report?project_id={urllib.parse.quote(project_id)}"
    )
    if status != 200 or not payload.get("ok"):
        return None
    for entry in payload.get("data", {}).get("relays", []):
        if entry.get("project_id") == project_id and entry.get("route") == "shared_relay":
            return entry
    return None


def wait_for_wss_connected(
    nodes: list[NodeProc],
    project_id: str,
    timeout: float = 60.0,
    also_default: bool = False,
) -> tuple[int, dict[int, dict[str, Any]]]:
    deadline = time.monotonic() + timeout
    states: dict[int, dict[str, Any]] = {}
    required = ("default", project_id) if also_default else (project_id,)
    connected = 0
    while time.monotonic() < deadline:
        connected = 0
        for node in nodes:
            if also_default:
                all_entries = get_all_relay_states(node)
                if project_id in all_entries:
                    states[node.index] = all_entries[project_id]
                if all(all_entries.get(pid, {}).get("mode") == "wss" for pid in required):
                    connected += 1
            else:
                entry = get_project_relay_state(node, project_id)
                if entry is not None:
                    states[node.index] = entry
                    if entry.get("mode") == "wss":
                        connected += 1
        if connected == len(nodes):
            return connected, states
        time.sleep(0.35)
    return connected, states


def wait_until_msg_received(node: NodeProc, project_id: str, expected_msg_id: str, timeout: float = 25.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            info = inspect_node_db(node.db_path, project_id)
            if expected_msg_id in info["msg_ids"]:
                return True
        except sqlite3.Error:
            pass
        time.sleep(0.15)
    return False


def wait_until_outbox_empty(nodes: list[NodeProc], project_id: str, timeout: float = 20.0) -> int:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        stuck = 0
        for node in nodes:
            try:
                stuck += inspect_node_db(node.db_path, project_id)["stuck_outbox_rows"]
            except sqlite3.Error:
                stuck += 1
        if stuck == 0:
            return 0
        time.sleep(0.2)
    return sum(
        inspect_node_db(node.db_path, project_id)["stuck_outbox_rows"] for node in nodes
    )


def check_lingering_lab_processes(scratch_dir: Path) -> list[str]:
    """Check /proc for any lingering peerpact-node/relay referencing scratch_dir."""
    hits: list[str] = []
    marker = str(scratch_dir)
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
    n = args.nodes
    idle_seconds = float(args.idle_seconds)
    scratch_root = Path(args.scratch_dir).resolve()
    evidence_dir = Path(args.evidence_dir).resolve()
    bin_dir = Path(args.bin_dir).resolve()
    node_bin = bin_dir / "peerpact-node"
    relay_bin = bin_dir / "peerpact-relay"

    evidence_dir.mkdir(parents=True, exist_ok=True)
    scratch_root.mkdir(parents=True, exist_ok=True)
    os.chmod(scratch_root, 0o700)

    # Record pre-defined thresholds BEFORE running anything.
    thresholds_path = evidence_dir / f"thresholds-n{n}.json"
    thresholds_path.write_text(json.dumps(PREDEFINED_THRESHOLDS, indent=2) + "\n", encoding="utf-8")

    nofile_info = raise_nofile_limit(4096)
    topo = select_topology(n)

    if args.dry_run_certs:
        with tempfile.TemporaryDirectory(dir=str(scratch_root)) as td:
            certs = generate_ephemeral_ca_and_cert(Path(td) / "tls")
            print(json.dumps({
                "dry_run_certs": "PASS",
                "nodes": n,
                "nofile": nofile_info,
                "pair_edges": len(topo.pair_edges),
                "auth_observers": len(topo.auth_observers),
                "cert_exists": certs["server_crt"].exists(),
            }, indent=2))
        return 0

    if not node_bin.is_file() or not relay_bin.is_file():
        raise FileNotFoundError(f"missing release binaries in {bin_dir}")

    node_sha, node_size = sha256_file(node_bin)
    relay_sha, relay_size = sha256_file(relay_bin)

    run_id = uuid.uuid4().hex[:12]
    run_dir = scratch_root / f"run-n{n}-{run_id}"
    run_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(run_dir, 0o700)

    relay_token = uuid.uuid4().hex + uuid.uuid4().hex  # 64 visible ASCII hex chars
    redactor = Redactor([relay_token])

    stage_times: dict[str, float] = {}
    t_start = time.monotonic()

    proxy: LoopbackTlsProxy | None = None
    relay_proc: subprocess.Popen[bytes] | None = None
    relay_log_file: Any = None
    relay_peak_rss = 0
    relay_peak_fds = 0
    relay_cpu_s = 0.0
    nodes: list[NodeProc] = []
    min_free_disk = free_disk_bytes(scratch_root)
    peak_scratch_bytes = 0
    expected_msgs: dict[int, set[str]] = {i: set() for i in range(n)}
    monitor_stop = threading.Event()

    def sample_resources() -> None:
        nonlocal relay_peak_rss, relay_peak_fds, relay_cpu_s, min_free_disk, peak_scratch_bytes
        if relay_proc is not None and relay_proc.poll() is None:
            st = read_proc_stats(relay_proc.pid)
            relay_peak_rss = max(relay_peak_rss, int(st["hwm_bytes"]), int(st["rss_bytes"]))
            relay_peak_fds = max(relay_peak_fds, int(st["open_fds"]))
            relay_cpu_s = max(relay_cpu_s, float(st["cpu_s"]))
        for nd in nodes:
            nd.update_stats()
        min_free_disk = min(min_free_disk, free_disk_bytes(scratch_root))
        peak_scratch_bytes = max(peak_scratch_bytes, dir_size_bytes(run_dir))

    def monitor_loop() -> None:
        while not monitor_stop.is_set():
            sample_resources()
            monitor_stop.wait(1.0)

    monitor_thread = threading.Thread(target=monitor_loop, name="res-mon", daemon=True)
    log_excerpt: list[str] = []
    result: dict[str, Any] = {}

    try:
        # Stage 1: Ephemeral CA/cert + ports + TLS proxy + durable relay
        t0 = time.monotonic()
        certs = generate_ephemeral_ca_and_cert(run_dir / "tls")
        ports = PortAllocator()
        relay_port = ports.alloc()
        tls_port = ports.alloc()
        relay_wss_url = f"wss://127.0.0.1:{tls_port}"
        relay_state_dir = run_dir / "relay-state"
        relay_log_path = run_dir / "relay.log"

        relay_proc, relay_log_file = start_relay(
            relay_bin, relay_port, relay_state_dir, relay_token, relay_log_path
        )
        proxy = LoopbackTlsProxy(
            listen_port=tls_port,
            upstream_port=relay_port,
            cert_file=certs["server_crt"],
            key_file=certs["server_key"],
        )
        proxy.start()
        stage_times["infra_start_s"] = round(time.monotonic() - t0, 3)

        # Stage 2: Spawn N nodes in bounded batches
        t0 = time.monotonic()
        for i in range(n):
            control_token = uuid.uuid4().hex + uuid.uuid4().hex
            redactor.add(control_token)
            nd_dir = run_dir / f"node-{i:02d}"
            nodes.append(
                NodeProc(
                    index=i,
                    data_dir=nd_dir,
                    db_path=nd_dir / "replica.db",
                    mcp_port=ports.alloc(),
                    peer_port=ports.alloc(),
                    metrics_port=ports.alloc(),
                    ingress_port=ports.alloc(),
                    control_token=control_token,
                    log_path=run_dir / f"node-{i:02d}.log",
                )
            )

        monitor_thread.start()
        batch_size = 10
        for start_i in range(0, n, batch_size):
            batch = nodes[start_i : start_i + batch_size]
            for nd in batch:
                start_node(node_bin, nd, relay_wss_url, relay_token, certs["ca_crt"])
            for nd in batch:
                wait_http_ok(f"http://127.0.0.1:{nd.metrics_port}/health", timeout=30.0)
            sample_resources()
            if free_disk_bytes(scratch_root) < MIN_FREE_DISK_BYTES:
                raise RuntimeError("free disk fell below 1.5 GiB during startup")
        stage_times["nodes_start_s"] = round(time.monotonic() - t0, 3)

        # Stage 3: Bound v2 pairing across topology (no endpoint/relay_url -> forces shared WSS relay)
        t0 = time.monotonic()
        for u, v in topo.pair_edges:
            pair_bound_v2(nodes[u], nodes[v], PROJECT_ID)
        stage_times["pairing_s"] = round(time.monotonic() - t0, 3)

        # Stage 4: Wait until N/N nodes are connected over WSS on both default and PROJECT_ID
        t0 = time.monotonic()
        connected_count, wss_states = wait_for_wss_connected(
            nodes, PROJECT_ID, timeout=max(45.0, n * 1.5), also_default=True
        )
        stage_times["wss_connect_wait_s"] = round(time.monotonic() - t0, 3)
        if connected_count != n:
            raise RuntimeError(f"only {connected_count}/{n} nodes reached WSS mode on default+{PROJECT_ID}")

        # Brief settle so initial post-upgrade drain finishes before the idle window opens.
        time.sleep(3.0)
        drain_before_idle = {
            i: sum(int(e.get("drain_requests", 0)) for e in get_all_relay_states(nodes[i]).values())
            for i in range(n)
        }

        # Stage 5: Idle window (>= 25s) — verify 0 GET /v1/relay/drain requests
        t0 = time.monotonic()
        proxy.reset_idle_window()
        time.sleep(idle_seconds)
        idle_snapshot = proxy.stop_idle_window()
        actual_idle_s = time.monotonic() - t0
        drain_after_idle = {
            i: sum(int(e.get("drain_requests", 0)) for e in get_all_relay_states(nodes[i]).values())
            for i in range(n)
        }
        idle_drain_report_delta = sum(max(0, drain_after_idle[i] - drain_before_idle[i]) for i in range(n))
        stage_times["idle_window_s"] = round(actual_idle_s, 3)

        # Stage 6: Ring unicast smoke across all N nodes (1 send per node << 30/min limit)
        t0 = time.monotonic()
        ring_sent: list[tuple[int, str]] = []
        for u, v in topo.ring_edges:
            tag = f"ring-{u}-{v}-{uuid.uuid4().hex[:8]}"
            data = nodes[u].call_tool(
                "peerpact_board_post",
                {
                    "project_id": PROJECT_ID,
                    "to": nodes[v].fp,
                    "channel": DEFAULT_CHANNEL,
                    "text": f"scale-lab synthetic {tag}",
                    "observe_graph": False,
                },
            )
            mid = data["msg_id"]
            expected_msgs[v].add(mid)
            ring_sent.append((v, mid))
        for dst, mid in ring_sent:
            wait_until_msg_received(nodes[dst], PROJECT_ID, mid, timeout=30.0)
        stage_times["ring_traffic_s"] = round(time.monotonic() - t0, 3)

        # Stage 7: Offline recovery across durable peerpact-relay server restart
        t0 = time.monotonic()
        offline_nodes = [nodes[i] for i in topo.offline_nodes]
        for nd in offline_nodes:
            stop_process(nd.proc)
            nd.proc = None

        # Choose online sender paired with each offline node.
        offline_set = set(topo.offline_nodes)
        pair_adj: dict[int, list[int]] = {i: [] for i in range(n)}
        for u, v in topo.pair_edges:
            pair_adj[u].append(v)
            pair_adj[v].append(u)

        offline_expected_pre: list[tuple[int, str]] = []
        offline_expected_post: list[tuple[int, str]] = []
        for off_idx in topo.offline_nodes:
            candidates = [p for p in pair_adj[off_idx] if p not in offline_set]
            if not candidates:
                raise RuntimeError(f"no online paired sender for offline node {off_idx}")
            sender_idx = candidates[0]
            res = nodes[sender_idx].call_tool(
                "peerpact_board_post",
                {
                    "project_id": PROJECT_ID,
                    "to": nodes[off_idx].fp,
                    "channel": DEFAULT_CHANNEL,
                    "text": f"offline-pre-restart-{off_idx}-{uuid.uuid4().hex[:8]}",
                    "observe_graph": False,
                },
            )
            mid = res["msg_id"]
            expected_msgs[off_idx].add(mid)
            offline_expected_pre.append((off_idx, mid))

        wait_until_outbox_empty([nodes[i] for i in range(n) if i not in offline_set], PROJECT_ID, timeout=20.0)
        relay_state_file = relay_state_dir / "state.v1"
        relay_state_size_before_restart = relay_state_file.stat().st_size if relay_state_file.exists() else 0

        # Restart durable relay server with exact same state_dir, port, and bearer token.
        st_rel = read_proc_stats(relay_proc.pid)
        relay_peak_rss = max(relay_peak_rss, int(st_rel["hwm_bytes"]), int(st_rel["rss_bytes"]))
        relay_peak_fds = max(relay_peak_fds, int(st_rel["open_fds"]))
        relay_cpu_s += float(st_rel["cpu_s"])
        stop_process(relay_proc)
        relay_proc = None
        if relay_log_file is not None:
            relay_log_file.close()
            relay_log_file = None
        time.sleep(0.5)

        relay_proc, relay_log_file = start_relay(
            relay_bin, relay_port, relay_state_dir, relay_token, relay_log_path
        )

        # Wait for online nodes to reconnect WSS after relay restart.
        online_nodes = [nodes[i] for i in range(n) if i not in offline_set]
        reconn_online, _ = wait_for_wss_connected(online_nodes, PROJECT_ID, timeout=45.0)
        if reconn_online != len(online_nodes):
            raise RuntimeError(f"only {reconn_online}/{len(online_nodes)} online nodes reconnected after relay restart")

        # Send a second offline message AFTER relay restart while offline nodes remain down.
        for off_idx in topo.offline_nodes:
            sender_idx = [p for p in pair_adj[off_idx] if p not in offline_set][0]
            res = nodes[sender_idx].call_tool(
                "peerpact_board_post",
                {
                    "project_id": PROJECT_ID,
                    "to": nodes[off_idx].fp,
                    "channel": DEFAULT_CHANNEL,
                    "text": f"offline-post-restart-{off_idx}-{uuid.uuid4().hex[:8]}",
                    "observe_graph": False,
                },
            )
            mid = res["msg_id"]
            expected_msgs[off_idx].add(mid)
            offline_expected_post.append((off_idx, mid))
        wait_until_outbox_empty(online_nodes, PROJECT_ID, timeout=20.0)

        # Restart offline nodes with exact same data dirs and identities.
        for nd in offline_nodes:
            start_node(node_bin, nd, relay_wss_url, relay_token, certs["ca_crt"])
        for nd in offline_nodes:
            wait_http_ok(f"http://127.0.0.1:{nd.metrics_port}/health", timeout=30.0)
        reconn_all, _ = wait_for_wss_connected(nodes, PROJECT_ID, timeout=45.0)
        if reconn_all != n:
            raise RuntimeError(f"only {reconn_all}/{n} nodes connected after offline restart")

        offline_all = offline_expected_pre + offline_expected_post
        offline_delivered_exact_once = 0
        for dst, mid in offline_all:
            if wait_until_msg_received(nodes[dst], PROJECT_ID, mid, timeout=30.0):
                db_info = inspect_node_db(nodes[dst].db_path, PROJECT_ID)
                if db_info["msg_ids"].count(mid) == 1:
                    offline_delivered_exact_once += 1
        stage_times["offline_recovery_s"] = round(time.monotonic() - t0, 3)

        # Stage 8: Authorized graph metadata fanout (up to MAX_PEERS=16) + leak + bound check
        t0 = time.monotonic()
        node_a = nodes[topo.sender_a]
        node_b = nodes[topo.receiver_b]
        graph_result: dict[str, Any] = {
            "applicable": bool(topo.auth_observers),
            "authorized_expected": len(topo.auth_observers),
            "authorized_received_both_phases": 0,
            "unauthorized_metadata_leaks": 0,
            "body_leaks_on_observers": 0,
            "over_bound_test_applicable": topo.extra_obs_17 is not None,
            "over_bound_policy_rejected": False,
        }
        canary_body = f"PRIVATE_GRAPH_CANARY_{uuid.uuid4().hex}"
        canary_thread = f"private-thread-{uuid.uuid4().hex[:12]}"
        if topo.auth_observers:
            auth_obs_nodes = [nodes[i] for i in topo.auth_observers]
            if topo.extra_obs_17 is not None:
                over_list = [nd.public_identity() for nd in auth_obs_nodes] + [nodes[topo.extra_obs_17].public_identity()]
                st_over, _ = node_a.http_json(
                    "POST",
                    "/v1/graph/observation-policy",
                    {
                        "project_id": PROJECT_ID,
                        "share_board_edges": True,
                        "share_with": over_list,
                        "accept_from": [],
                    },
                )
                graph_result["over_bound_status"] = st_over
                graph_result["over_bound_policy_rejected"] = (st_over == 403)

            share_list = [nd.public_identity() for nd in auth_obs_nodes]
            for ep in (node_a, node_b):
                st_p, body_p = ep.http_json(
                    "POST",
                    "/v1/graph/observation-policy",
                    {
                        "project_id": PROJECT_ID,
                        "share_board_edges": True,
                        "share_with": share_list,
                        "accept_from": [],
                    },
                )
                if st_p != 200:
                    raise RuntimeError(f"install graph share policy failed status={st_p}: {body_p}")

            for obs in auth_obs_nodes:
                st_o, body_o = obs.http_json(
                    "POST",
                    "/v1/graph/observation-policy",
                    {
                        "project_id": PROJECT_ID,
                        "share_board_edges": False,
                        "share_with": [],
                        "accept_from": [node_a.public_identity(), node_b.public_identity()],
                    },
                )
                if st_o != 200:
                    raise RuntimeError(f"install graph observer policy failed status={st_o}: {body_o}")

            g_post = node_a.call_tool(
                "peerpact_board_post",
                {
                    "project_id": PROJECT_ID,
                    "to": node_b.fp,
                    "channel": DEFAULT_CHANNEL,
                    "text": f"{canary_body} synthetic private board message",
                    "thread_id": canary_thread,
                    "observe_graph": True,
                },
            )
            g_mid = g_post["msg_id"]
            expected_msgs[node_b.index].add(g_mid)
            if not wait_until_msg_received(node_b, PROJECT_ID, g_mid, timeout=20.0):
                raise RuntimeError("graph-marked message was not received by B")

            # Wait for all authorized observers to see both intent + receipt.
            deadline = time.monotonic() + 25.0
            while time.monotonic() < deadline:
                done = 0
                for obs in auth_obs_nodes:
                    info = inspect_node_db(obs.db_path, PROJECT_ID)
                    phases = info["graph_obs_phases"]
                    if phases.get("local_persisted", 0) >= 1 and phases.get("recipient_persisted", 0) >= 1:
                        done += 1
                if done == len(auth_obs_nodes):
                    break
                time.sleep(0.25)

            for obs in auth_obs_nodes:
                info = inspect_node_db(obs.db_path, PROJECT_ID, [canary_body, canary_thread])
                phases = info["graph_obs_phases"]
                st_g, payload_g = obs.http_json("GET", f"/v1/graph?project_id={urllib.parse.quote(PROJECT_ID)}")
                edges_g = payload_g.get("data", {}).get("edges", []) if st_g == 200 else []
                has_observed_edge = any(
                    str(e.get("id", "")).startswith("observed:") and e.get("state") == "recipient_reported"
                    for e in edges_g
                )
                if phases.get("local_persisted", 0) >= 1 and phases.get("recipient_persisted", 0) >= 1 and has_observed_edge:
                    graph_result["authorized_received_both_phases"] += 1
                g_text = json.dumps(payload_g)
                if (
                    info["canary_hits_messages"] > 0
                    or info["canary_hits_telemetry"] > 0
                    or canary_body in g_text
                    or canary_thread in g_text
                ):
                    graph_result["body_leaks_on_observers"] += 1

            # Unauthorized nodes must receive zero graph observation rows and zero canary strings.
            auth_set = set(topo.auth_observers) | {topo.sender_a, topo.receiver_b}
            for i in range(n):
                if i in auth_set:
                    continue
                info = inspect_node_db(nodes[i].db_path, PROJECT_ID, [canary_body, canary_thread])
                if info["graph_obs_rows"] > 0:
                    graph_result["unauthorized_metadata_leaks"] += 1
                if info["canary_hits_messages"] > 0 or info["canary_hits_telemetry"] > 0:
                    graph_result["body_leaks_on_observers"] += 1
        stage_times["graph_fanout_s"] = round(time.monotonic() - t0, 3)

        # Stage 9: Direct-wake passive projection checks (NO real model calls!)
        t0 = time.monotonic()
        grant_id = f"scale-wake-grant-{uuid.uuid4().hex[:8]}"
        session_id = f"scale-wake-session-{uuid.uuid4().hex[:8]}"
        expires_ms = int(time.time() * 1000) + 3_600_000
        senders_for_grant = [node_a.full_key_camel()]
        st_grant, body_grant = node_b.http_json(
            "POST",
            "/v1/wake/grant",
            {
                "schema": 1,
                "enabled": True,
                "grantId": grant_id,
                "projectId": PROJECT_ID,
                "sessionId": session_id,
                "local": node_b.full_key_camel(),
                "senders": senders_for_grant,
                "scope": "board-read-only",
                "expiresAtMs": expires_ms,
            },
        )
        if st_grant != 200:
            raise RuntimeError(f"install wake grant failed status={st_grant}: {body_grant}")

        def b_wake_count() -> int:
            return inspect_node_db(node_b.db_path, PROJECT_ID)["wake_projection_count"]

        w_base = b_wake_count()

        # 9a. Plain message -> 0 wakes
        r_plain = node_a.call_tool("peerpact_board_post", {
            "project_id": PROJECT_ID, "to": node_b.fp, "channel": DEFAULT_CHANNEL,
            "text": f"wake-plain-{uuid.uuid4().hex[:8]}", "observe_graph": False,
        })
        expected_msgs[node_b.index].add(r_plain["msg_id"])
        wait_until_msg_received(node_b, PROJECT_ID, r_plain["msg_id"])
        time.sleep(0.3)
        w_after_plain = b_wake_count()

        # 9b. Prose @ mention (no wake_target) -> 0 wakes
        r_prose = node_a.call_tool("peerpact_board_post", {
            "project_id": PROJECT_ID, "to": node_b.fp, "channel": DEFAULT_CHANNEL,
            "text": f"prose mention @{node_b.signing_key} should not wake {uuid.uuid4().hex[:8]}",
            "observe_graph": False,
        })
        expected_msgs[node_b.index].add(r_prose["msg_id"])
        wait_until_msg_received(node_b, PROJECT_ID, r_prose["msg_id"])
        time.sleep(0.3)
        w_after_prose = b_wake_count()

        # 9c. Unauthorized sender with explicit wake_target -> 0 wakes
        unauth_delta = 0
        if topo.unauth_sender is not None:
            unauth_node = nodes[topo.unauth_sender]
            r_unauth = unauth_node.call_tool("peerpact_board_post", {
                "project_id": PROJECT_ID, "to": node_b.fp, "channel": DEFAULT_CHANNEL,
                "text": f"wake-unauth-{uuid.uuid4().hex[:8]}",
                "wake_target": f"@{node_b.signing_key}",
                "observe_graph": False,
            })
            expected_msgs[node_b.index].add(r_unauth["msg_id"])
            wait_until_msg_received(node_b, PROJECT_ID, r_unauth["msg_id"])
            time.sleep(0.3)
            unauth_delta = b_wake_count() - w_after_prose
        w_after_unauth = b_wake_count()

        # 9d. Authorized targeted mention (arm WS capture on proxy for replay test) -> exact 1 wake
        proxy.arm_ws_capture(PROJECT_ID, node_b.fp)
        r_auth = node_a.call_tool("peerpact_board_post", {
            "project_id": PROJECT_ID, "to": node_b.fp, "channel": DEFAULT_CHANNEL,
            "text": f"wake-auth-{uuid.uuid4().hex[:8]}",
            "wake_target": f"@{node_b.signing_key}",
            "observe_graph": False,
        })
        expected_msgs[node_b.index].add(r_auth["msg_id"])
        wait_until_msg_received(node_b, PROJECT_ID, r_auth["msg_id"])
        time.sleep(0.5)
        captured_frames = proxy.disarm_ws_capture()
        w_after_auth = b_wake_count()

        # Passive projection read check via HTTP API
        st_wn, wn_payload = node_b.http_json(
            "GET",
            f"/v1/wake/next?grantId={urllib.parse.quote(grant_id)}&sessionId={urllib.parse.quote(session_id)}&after=0&waitMs=0",
        )
        wake_candidates = wn_payload.get("data", []) if st_wn == 200 else []

        # 9e. Replay exact captured WSS frame back to B -> 0 extra wakes, 0 duplicate messages
        replay_injected = False
        if captured_frames > 0:
            replay_injected = proxy.replay_last_ws_frame(PROJECT_ID, node_b.fp)
        time.sleep(1.0)
        w_after_replay = b_wake_count()

        # 9f. Revoke grant, then send authorized sender + revoked_sender targeted mention -> 0 extra wakes
        st_rev, body_rev = node_b.http_json(
            "POST",
            "/v1/wake/revoke",
            {"grantId": grant_id, "sessionId": session_id},
        )
        if st_rev != 200:
            raise RuntimeError(f"revoke wake grant failed status={st_rev}: {body_rev}")
        r_rev_a = node_a.call_tool("peerpact_board_post", {
            "project_id": PROJECT_ID, "to": node_b.fp, "channel": DEFAULT_CHANNEL,
            "text": f"wake-after-revoke-{uuid.uuid4().hex[:8]}",
            "wake_target": f"@{node_b.signing_key}",
            "observe_graph": False,
        })
        expected_msgs[node_b.index].add(r_rev_a["msg_id"])
        wait_until_msg_received(node_b, PROJECT_ID, r_rev_a["msg_id"])
        if topo.revoked_sender is not None:
            r_rev_s = nodes[topo.revoked_sender].call_tool("peerpact_board_post", {
                "project_id": PROJECT_ID, "to": node_b.fp, "channel": DEFAULT_CHANNEL,
                "text": f"wake-revoked-sender-{uuid.uuid4().hex[:8]}",
                "wake_target": f"@{node_b.signing_key}",
                "observe_graph": False,
            })
            expected_msgs[node_b.index].add(r_rev_s["msg_id"])
            wait_until_msg_received(node_b, PROJECT_ID, r_rev_s["msg_id"])
        time.sleep(0.5)
        w_after_revoke = b_wake_count()

        wrong_agent_wakes = 0
        for i in range(n):
            if i == node_b.index:
                continue
            wrong_agent_wakes += inspect_node_db(nodes[i].db_path, PROJECT_ID)["wake_projection_count"]

        wake_result = {
            "plain_delta": w_after_plain - w_base,
            "prose_at_delta": w_after_prose - w_after_plain,
            "unauth_sender_tested": topo.unauth_sender is not None,
            "unauth_sender_delta": unauth_delta,
            "authorized_target_delta": w_after_auth - w_after_prose - unauth_delta,
            "wake_next_api_count": len(wake_candidates),
            "wake_next_matches_msg_id": len(wake_candidates) == 1 and wake_candidates[0].get("messageId") == r_auth["msg_id"],
            "replay_frames_captured": captured_frames,
            "replay_injected": replay_injected,
            "replay_delta": w_after_replay - w_after_auth,
            "revoked_delta": w_after_revoke - w_after_replay,
            "wrong_agent_wakes": wrong_agent_wakes,
        }
        stage_times["wake_checks_s"] = round(time.monotonic() - t0, 3)

        # Stage 10: Wait for all outboxes to drain and audit every node's SQLite DB
        t0 = time.monotonic()
        stuck_total = wait_until_outbox_empty(nodes, PROJECT_ID, timeout=20.0)
        dup_total = 0
        lost_total = 0
        for i in range(n):
            db_info = inspect_node_db(nodes[i].db_path, PROJECT_ID)
            dup_total += db_info["duplicate_msg_ids"] + db_info["duplicate_message_bodies"]
            msg_set = set(db_info["msg_ids"])
            missing = expected_msgs[i] - msg_set
            lost_total += len(missing)
        sample_resources()
        proxy_stats = proxy.snapshot_stats()
        stage_times["db_audit_s"] = round(time.monotonic() - t0, 3)

        # Capture compact redacted excerpts from relay/node logs before cleanup.
        if relay_log_path.exists():
            lines = relay_log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            log_excerpt.extend([f"[relay] {redactor.scrub_text(ln)}" for ln in lines[-30:]])
        for nd in nodes[:5]:
            if nd.log_path.exists():
                lines = nd.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
                log_excerpt.extend([f"[node-{nd.index:02d}] {redactor.scrub_text(ln)}" for ln in lines[-5:]])

        # Stage 11: Stop all child processes cleanly
        monitor_stop.set()
        monitor_thread.join(timeout=5.0)
        for nd in nodes:
            stop_process(nd.proc)
            nd.proc = None
            if nd.log_file is not None and not nd.log_file.closed:
                nd.log_file.close()
        if proxy is not None:
            proxy.stop()
            proxy = None
        if relay_proc is not None:
            st_rel = read_proc_stats(relay_proc.pid)
            relay_peak_rss = max(relay_peak_rss, int(st_rel["hwm_bytes"]), int(st_rel["rss_bytes"]))
            relay_peak_fds = max(relay_peak_fds, int(st_rel["open_fds"]))
            relay_cpu_s += float(st_rel["cpu_s"])
            stop_process(relay_proc)
            relay_proc = None
        if relay_log_file is not None and not relay_log_file.closed:
            relay_log_file.close()

        # Verify zero lingering lab processes and clean scratch directory.
        lingering = check_lingering_lab_processes(run_dir)
        scratch_removed = False
        if not args.keep_scratch:
            shutil.rmtree(run_dir, ignore_errors=False)
            scratch_removed = not run_dir.exists()

        node_peaks = [nd.peak_rss_bytes for nd in nodes]
        node_cpu_total = sum(nd.cpu_s for nd in nodes)
        self_hwm_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        controller_peak_rss = int(self_hwm_kb) * 1024
        aggregate_peak_rss = sum(node_peaks) + relay_peak_rss + controller_peak_rss

        metrics = {
            "nodes_total": n,
            "nodes_connected_wss": connected_count,
            "idle_window_s": actual_idle_s,
            "idle_drain_requests": idle_snapshot["drain_requests"],
            "idle_drain_report_delta": idle_drain_report_delta,
            "offline_expected": len(offline_all),
            "offline_delivered_exact_once": offline_delivered_exact_once,
            "duplicate_messages": dup_total,
            "lost_messages": lost_total,
            "stuck_outbox_rows": stuck_total,
            "graph": graph_result,
            "wake": wake_result,
            "resources": {
                "node_peak_rss_avg_bytes": int(sum(node_peaks) / max(1, len(node_peaks))),
                "node_peak_rss_max_bytes": max(node_peaks) if node_peaks else 0,
                "nodes_peak_rss_sum_bytes": sum(node_peaks),
                "relay_peak_rss_bytes": relay_peak_rss,
                "controller_and_proxy_peak_rss_bytes": controller_peak_rss,
                "aggregate_peak_rss_bytes": aggregate_peak_rss,
                "node_cpu_total_s": round(node_cpu_total, 3),
                "relay_cpu_total_s": round(relay_cpu_s, 3),
                "node_peak_fds_max": max((nd.peak_fds for nd in nodes), default=0),
                "relay_peak_fds": relay_peak_fds,
                "peak_scratch_disk_bytes": peak_scratch_bytes,
                "min_free_disk_bytes": min_free_disk,
                "relay_state_bytes_before_restart": relay_state_size_before_restart,
            },
            "cleanup": {
                "children_stopped": True,
                "lingering_processes": len(lingering),
                "lingering_pids": lingering,
                "scratch_removed": scratch_removed,
            },
        }
        verdict = evaluate_thresholds(metrics, PREDEFINED_THRESHOLDS)
        result = {
            "milestone": "M3",
            "scope": SCOPE_LABEL,
            "release_approval": "BLOCKED",
            "source_commit": SOURCE_COMMIT,
            "binaries": {
                "peerpact_node": {"sha256": node_sha, "bytes": node_size},
                "peerpact_relay": {"sha256": relay_sha, "bytes": relay_size},
            },
            "lab_config": {
                "nodes": n,
                "project_id": PROJECT_ID,
                "pair_edges": len(topo.pair_edges),
                "auth_observers": len(topo.auth_observers),
                "offline_nodes_count": len(topo.offline_nodes),
                "idle_window_requested_s": idle_seconds,
                "probe_interval_s": 0,
                "tls_trust_mechanism": "ephemeral openssl EC P-256 CA passed per-process via SSL_CERT_FILE (no system trust changes)",
                "nofile": nofile_info,
                "ports_reserved_excluded": sorted(RESERVED_PORTS),
            },
            "thresholds": PREDEFINED_THRESHOLDS,
            "stage_times_s": stage_times,
            "total_elapsed_s": round(time.monotonic() - t_start, 3),
            "idle_window": idle_snapshot,
            "proxy_stats": proxy_stats,
            "metrics": metrics,
            "verdict": verdict,
            "status": "PASS" if verdict["all_passed"] else "FAIL",
        }
    finally:
        monitor_stop.set()
        for nd in nodes:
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

    redacted_result = redactor.scrub_obj(result)
    out_json = evidence_dir / f"scale-n{n}-result.json"
    out_log = evidence_dir / f"scale-n{n}-filtered.log"
    out_json.write_text(json.dumps(redacted_result, indent=2) + "\n", encoding="utf-8")
    out_log.write_text("\n".join(log_excerpt) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": redacted_result["status"],
        "nodes": n,
        "output": str(out_json),
        "checks_passed": sum(1 for c in redacted_result["verdict"]["checks"].values() if c["pass"]),
        "checks_total": len(redacted_result["verdict"]["checks"]),
    }, indent=2))
    return 0 if redacted_result["verdict"]["all_passed"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="PeerPact single-host loopback WSS scale lab")
    parser.add_argument("--nodes", type=int, default=50, help="Number of peerpact-node processes (default: 50)")
    parser.add_argument("--idle-seconds", type=float, default=28.0, help="Idle window duration in seconds (default: 28)")
    parser.add_argument(
        "--bin-dir",
        default="/home/antigravity/peerpact-qa-01/target/release",
        help="Directory containing release peerpact-node and peerpact-relay",
    )
    parser.add_argument(
        "--scratch-dir",
        default="/home/antigravity/pp-remote-qa-01-scratch/scale50",
        help="Private scratch root (cleaned up after run)",
    )
    parser.add_argument(
        "--evidence-dir",
        default="/home/antigravity/peerpact-qa-01/tests_e2e/remote_resilience_qa_01/evidence/7bbe64df/scale50",
        help="Directory to write redacted evidence JSON and filtered logs",
    )
    parser.add_argument("--keep-scratch", action="store_true", help="Do not delete scratch dir after run")
    parser.add_argument("--dry-run-certs", action="store_true", help="Test openssl CA/cert generation and exit")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.nodes < 2:
        parser.error("--nodes must be >= 2")
    return run_lab(args)


if __name__ == "__main__":
    sys.exit(main())
