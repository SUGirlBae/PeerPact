"""Loopback-only test links. Keep digests and transport statuses, never packet bodies."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import struct
from dataclasses import dataclass

LOCAL = "127.0.0.1"
LIMIT = 8 * 1024 * 1024


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Transfer:
    digest: str
    status: int
    duplicate: bool = False
    reason: str = ""
    kind: str = ""
    written: int | None = None


async def pipe(source, destination):
    try:
        while chunk := await source.read(65536):
            destination.write(chunk)
            await destination.drain()
    finally:
        destination.close()


async def tcp_packet(reader):
    size = await reader.readexactly(4)
    (count,) = struct.unpack(">I", size)
    if not 0 < count <= LIMIT:
        raise ValueError("bad packet size")
    return size + await reader.readexactly(count)


class Gate:
    """One private front port per route, restricted to a lab-owned back port."""

    def __init__(self, target: int, project: str, *, direct: bool):
        self.target, self.project, self.direct = target, project, direct
        self.server = None
        self.clients = set()
        self.enabled = True
        self.replay_once = False
        self.drop_next_board_ack = False
        self.dropped_digest = None
        self.attempts = 0
        self.transfers: list[Transfer] = []
        self.errors = 0

    async def start(self):
        self.server = await asyncio.start_server(self.handle, LOCAL, 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def disconnect(self):
        self.enabled = False
        tasks = list(self.clients)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def close(self):
        if self.server:
            self.server.close()
        await self.disconnect()
        if self.server:
            await self.server.wait_closed()

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        self.clients.add(task)
        self.attempts += 1
        back = None
        try:
            if not self.enabled:
                return
            upstream, back = await asyncio.open_connection(LOCAL, self.target)
            if self.direct:
                await self.forward_direct(reader, writer, upstream, back)
            else:
                await self.forward_http(reader, writer, upstream, back)
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass  # Disconnecting either end is part of the fault scenarios.
        except (
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            IndexError,
            asyncio.LimitOverrunError,
        ):
            self.errors += 1
        finally:
            # disconnect() can cancel us while either writer is draining. Start
            # closing both sockets before yielding and always retire the task.
            streams = (writer,) if back is None else (writer, back)
            try:
                for stream in streams:
                    stream.close()
                for stream in streams:
                    with contextlib.suppress(OSError):
                        await stream.wait_closed()
            finally:
                self.clients.discard(task)

    def drop_board_ack(self, key, kind, accepted):
        if self.drop_next_board_ack and accepted and kind == "board":
            # The peer or server really accepted the frame. Lose just the return
            # path and keep the link offline until the test explicitly restores it.
            self.drop_next_board_ack = False
            self.dropped_digest = key
            self.enabled = False
            return True
        return False

    @staticmethod
    def confirmed_rows(response, header):
        if response.get("ok") is not True:
            return None
        if response.get("code") not in (None, "") or response.get("error") is not None:
            raise ValueError("conflicting ACK and error")
        if not header.get("recipient") or response.get("by") != header["recipient"]:
            raise ValueError("wrong ACK source")
        written = response.get("written")
        if type(written) is not int or written < 0:
            raise ValueError("unexpected peer row count")
        return written

    async def forward_direct(self, reader, writer, upstream, back):
        while self.enabled:
            packet = await tcp_packet(reader)
            envelope = json.loads(packet[4:])
            scoped = envelope.get("header", {}).get("project_id") == self.project
            back.write(packet)
            await back.drain()
            reply = await tcp_packet(upstream)
            response = json.loads(reply[4:])
            accepted = response.get("ok") is True
            if scoped:
                reason = response.get("code", "")
                if reason not in {
                    "",
                    "not_paired",
                    "hash_mismatch",
                    "peer_revoked",
                    "killed",
                    "consent_required",
                    "version_unsupported",
                    "rate_limited",
                }:
                    reason = "other_rejection"
                kind = envelope["header"].get("kind", "")
                if kind not in {
                    "board",
                    "probe",
                    "probe_ack",
                    "node_profile",
                    "task",
                    "member_tags",
                    "hello_init",
                    "hello_ack",
                    "probe.ack",
                    "heartbeat",
                    "telemetry",
                }:
                    kind = "other"
                written = self.confirmed_rows(response, envelope["header"])
                self.transfers.append(
                    Transfer(
                        digest(packet[4:]),
                        200 if accepted else 0,
                        reason=reason,
                        kind=kind,
                        written=written,
                    )
                )
                if self.drop_board_ack(digest(packet[4:]), kind, accepted):
                    return
                if self.replay_once and accepted and kind == "board":
                    # Only the current synthetic frame, to its original loopback
                    # socket. Do not retain a buffer or offer an arbitrary replay API.
                    self.replay_once = False
                    back.write(packet)
                    await back.drain()
                    duplicate = await tcp_packet(upstream)
                    result = json.loads(duplicate[4:])
                    ok = result.get("ok") is True
                    reason = result.get("code", "")
                    if reason not in {"", "hash_mismatch", "not_paired", "rate_limited"}:
                        reason = "other_rejection"
                    self.transfers.append(
                        Transfer(
                            digest(packet[4:]),
                            200 if ok else 0,
                            True,
                            reason,
                            kind,
                            self.confirmed_rows(result, envelope["header"]),
                        )
                    )
            writer.write(reply)
            await writer.drain()

    async def forward_http(self, reader, writer, upstream, back):
        # Pass the actual WebSocket upgrade and subsequent traffic unchanged.
        head = await reader.readuntil(b"\r\n\r\n")
        start, *lines = head[:-4].split(b"\r\n")
        headers = {k.lower(): v.strip() for k, v in (line.split(b":", 1) for line in lines)}
        if headers.get(b"upgrade", b"").lower() == b"websocket":
            back.write(head)
            await back.drain()
            await asyncio.gather(pipe(reader, back), pipe(upstream, writer))
            return
        # One HTTP request per connection avoids conflating a registration or
        # drain with the response to POST /submit. The real relay verifies auth.
        size = int(headers.get(b"content-length", b"0"))
        if not 0 <= size <= LIMIT or b"transfer-encoding" in headers:
            raise ValueError("unsupported test request framing")
        body = await reader.readexactly(size)
        message = kind = None
        if start.startswith(b"POST /v1/relay/submit "):
            obj = json.loads(body)
            if obj.get("project_id") == self.project:
                opaque = bytes.fromhex(obj["ciphertext"])
                message = digest(opaque)
                if self.drop_next_board_ack:
                    kind = json.loads(opaque)["header"]["kind"]
        clean = [line for line in lines if not line.lower().startswith(b"connection:")]
        back.write(b"\r\n".join([start, *clean, b"Connection: close", b"", b""]) + body)
        await back.drain()
        answer = await upstream.readuntil(b"\r\n\r\n")
        if message is not None:
            code = int(answer.split(b" ", 2)[1])
            self.transfers.append(Transfer(message, code))
            if self.drop_board_ack(message, kind, code == 200):
                return
        writer.write(answer)
        await writer.drain()
        await pipe(upstream, writer)
