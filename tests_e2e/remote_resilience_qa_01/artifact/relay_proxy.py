"""Loopback-only HTTP + WebSocket reverse proxy for M2 artifact relay gap testing.

Features:
- Binds strictly to 127.0.0.1 and forwards only to a loopback upstream port.
- Records method + path request histogram ONLY (never headers, tokens, or bodies).
- Supports one-shot fault injection: drop one Data-sized POST /v1/relay/submit
  (body length > data_submit_threshold) and synthesize an HTTP 200 relay ACK so
  the sender marks its outbox row ACKed/compacted while the receiver never gets
  the sealed chunk, exercising REQUEST_RETRY_MS -> signed Hello rekey recovery.
"""

from __future__ import annotations

import asyncio
import json
import threading
from collections import Counter
from typing import Any

from blake3_ref import hash_bytes

DEFAULT_DATA_SUBMIT_THRESHOLD = 100_000


def _validate_loopback(host: str) -> None:
    if host != "127.0.0.1":
        raise ValueError(f"relay proxy must bind/connect to 127.0.0.1 only, got {host!r}")


async def _read_http_head(reader: asyncio.StreamReader) -> tuple[bytes, str, str, str, dict[str, str]] | None:
    try:
        head = await reader.readuntil(b"\r\n\r\n")
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError):
        return None
    lines = head[:-4].decode("latin1").split("\r\n")
    if not lines or " " not in lines[0]:
        return None
    parts = lines[0].split(" ", 2)
    if len(parts) != 3:
        return None
    method, target, version = parts
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return head, method, target, version, headers


async def _read_request_body(reader: asyncio.StreamReader, headers: dict[str, str]) -> bytes:
    te = headers.get("transfer-encoding", "").lower()
    if "chunked" in te:
        chunks: list[bytes] = []
        while True:
            size_line = await reader.readuntil(b"\r\n")
            size_hex = size_line.split(b";", 1)[0].strip()
            size = int(size_hex, 16)
            if size == 0:
                await reader.readuntil(b"\r\n")
                break
            chunks.append(await reader.readexactly(size))
            await reader.readexactly(2)
        return b"".join(chunks)
    length = int(headers.get("content-length", "0"))
    if length <= 0:
        return b""
    return await reader.readexactly(length)


def _build_fake_submit_ack(body: bytes) -> tuple[int, dict[str, Any]]:
    payload = json.loads(body.decode("utf-8"))
    watermark = int(payload.get("watermark", 0))
    ct_hex = str(payload.get("ciphertext", ""))
    ct_bytes = bytes.fromhex(ct_hex) if ct_hex else b""
    return watermark, {
        "ok": True,
        "watermark": watermark,
        "delivery_seq": 1,
        "ciphertext_len": len(ct_bytes),
        "ciphertext_hash": hash_bytes(ct_bytes),
    }


def _rewrite_head_with_length(method: str, target: str, version: str, headers: dict[str, str], body_len: int) -> bytes:
    lines = [f"{method} {target} {version}"]
    for k, v in headers.items():
        if k in {"transfer-encoding", "content-length", "connection"}:
            continue
        lines.append(f"{k}: {v}")
    lines.append(f"content-length: {body_len}")
    lines.append("connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin1")


def _strip_query(target: str) -> str:
    return target.split("?", 1)[0]


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError, OSError):
        pass
    finally:
        try:
            writer.close()
        except OSError:
            pass


class LoopbackRelayProxy:
    """Threaded asyncio loopback HTTP/WS proxy with optional one-shot Data drop."""

    def __init__(
        self,
        upstream_port: int,
        upstream_host: str = "127.0.0.1",
        bind_host: str = "127.0.0.1",
        bind_port: int = 0,
        data_submit_threshold: int = DEFAULT_DATA_SUBMIT_THRESHOLD,
    ) -> None:
        _validate_loopback(bind_host)
        _validate_loopback(upstream_host)
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.bind_host = bind_host
        self.requested_port = bind_port
        self.port: int = 0
        self.data_submit_threshold = data_submit_threshold

        self._lock = threading.Lock()
        self._histogram: Counter[str] = Counter()
        self._drop_armed = False
        self._drop_count = 0
        self._dropped_watermarks: list[int] = []
        self._dropped_body_lens: list[int] = []
        self._data_submits_seen = 0
        self._drop_event = threading.Event()

        self._loop: asyncio.AbstractEventLoop | None = None
        self._server: asyncio.AbstractServer | None = None
        self._stop_event: asyncio.Event | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._start_err: BaseException | None = None

    def arm_drop_next_data_submit(self) -> None:
        with self._lock:
            self._drop_event.clear()
            self._drop_armed = True

    def disarm_drop(self) -> None:
        with self._lock:
            self._drop_armed = False

    def wait_for_drop(self, timeout_s: float) -> bool:
        return self._drop_event.wait(timeout_s)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "request_histogram": dict(sorted(self._histogram.items())),
                "data_submits_seen": self._data_submits_seen,
                "drop_count": self._drop_count,
                "dropped_watermarks": list(self._dropped_watermarks),
                "dropped_body_lens": list(self._dropped_body_lens),
                "drop_armed": self._drop_armed,
            }

    def start(self, timeout_s: float = 5.0) -> str:
        self._thread = threading.Thread(target=self._run_thread, name="pp-relay-proxy", daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout_s):
            raise RuntimeError("relay proxy failed to start within timeout")
        if self._start_err is not None:
            raise RuntimeError(f"relay proxy start error: {self._start_err}") from self._start_err
        return f"http://{self.bind_host}:{self.port}"

    def stop(self, timeout_s: float = 5.0) -> None:
        loop = self._loop
        stop_event = self._stop_event
        if loop is not None and stop_event is not None and not loop.is_closed():
            loop.call_soon_threadsafe(stop_event.set)
        if self._thread is not None:
            self._thread.join(timeout_s)

    def _run_thread(self) -> None:
        try:
            asyncio.run(self._serve())
        except BaseException as exc:  # pragma: no cover - surfaced via _start_err
            self._start_err = exc
            self._ready.set()

    async def _serve(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._stop_event = asyncio.Event()
        self._server = await asyncio.start_server(
            self._handle_client,
            self.bind_host,
            self.requested_port,
            reuse_address=True,
            limit=4 * 1024 * 1024,
        )
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])
        self._ready.set()
        try:
            await self._stop_event.wait()
        finally:
            self._server.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)
            except asyncio.TimeoutError:
                pass

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            parsed = await _read_http_head(reader)
            if parsed is None:
                return
            raw_head, method, target, version, headers = parsed
            path = _strip_query(target)
            with self._lock:
                self._histogram[f"{method} {path}"] += 1

            is_ws = headers.get("upgrade", "").lower() == "websocket"
            if is_ws:
                up_reader, up_writer = await asyncio.open_connection(
                    self.upstream_host,
                    self.upstream_port,
                    limit=4 * 1024 * 1024,
                )
                up_writer.write(raw_head)
                await up_writer.drain()
                t1 = asyncio.create_task(_pipe(reader, up_writer))
                t2 = asyncio.create_task(_pipe(up_reader, writer))
                await asyncio.gather(t1, t2, return_exceptions=True)
                return

            body = await _read_request_body(reader, headers)
            should_drop = False
            if method == "POST" and path == "/v1/relay/submit" and len(body) > self.data_submit_threshold:
                with self._lock:
                    self._data_submits_seen += 1
                    if self._drop_armed:
                        self._drop_armed = False
                        should_drop = True

            if should_drop:
                try:
                    wm, ack_obj = _build_fake_submit_ack(body)
                except (ValueError, UnicodeDecodeError):
                    wm = -1
                    ack_obj = {"ok": True, "watermark": 0, "delivery_seq": 1, "ciphertext_len": 0, "ciphertext_hash": "0" * 64}
                resp_body = json.dumps(ack_obj).encode("utf-8")
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"content-type: application/json\r\n"
                    + f"content-length: {len(resp_body)}\r\n".encode("ascii")
                    + b"connection: close\r\n\r\n"
                    + resp_body
                )
                writer.write(resp)
                await writer.drain()
                with self._lock:
                    self._drop_count += 1
                    self._dropped_watermarks.append(wm)
                    self._dropped_body_lens.append(len(body))
                    self._drop_event.set()
                return

            up_reader, up_writer = await asyncio.open_connection(
                self.upstream_host,
                self.upstream_port,
                limit=4 * 1024 * 1024,
            )
            try:
                head_out = _rewrite_head_with_length(method, target, version, headers, len(body))
                up_writer.write(head_out)
                if body:
                    up_writer.write(body)
                await up_writer.drain()
                await _pipe(up_reader, writer)
            finally:
                try:
                    up_writer.close()
                except OSError:
                    pass
        except (ConnectionError, OSError, asyncio.IncompleteReadError, ValueError):
            pass
        finally:
            try:
                writer.close()
            except OSError:
                pass
