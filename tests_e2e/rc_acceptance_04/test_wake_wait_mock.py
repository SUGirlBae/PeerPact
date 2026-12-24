"""Real checkpoint stdio adapter. Only a disposable HTTP mock is reachable by configuration."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import secrets
import shutil
import tempfile
import unittest
from contextlib import suppress
from pathlib import Path

ADAPTER = Path(__file__).resolve().parents[2] / "plugin" / "scripts" / "wake-wait-mcp.mjs"
SHA256 = "446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d"
LOOPBACK = "127.0.0.1"


class WaitMock(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="pp04-mock-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.observed = []
        self.requests = []
        self.responses = []
        self.errors = 0
        self.serving = set()
        self.seq = 0
        self.hold = asyncio.Event()
        self.pending = asyncio.Event()
        self.local = secrets.token_hex(32)
        self.registration = {
            "grantId": "test-grant",
            "sessionId": "test-session-b",
            "capability": secrets.token_hex(32),
        }
        self.notice = {
            "status": "notice",
            "projectId": "test-project",
            "messageId": "test-board-id",
            "projectionSeq": 1,
        }
        self.server = await asyncio.start_server(self.respond, LOOPBACK, 0)
        self.addAsyncCleanup(self.finish)
        port = self.server.sockets[0].getsockname()[1]
        self.child = None
        for name, value in (("local", self.local), ("registration", json.dumps(self.registration))):
            path = root / name
            path.touch(mode=0o600, exist_ok=False)
            path.write_text(value, encoding="utf-8")
        script = root / "wake-wait-mcp.mjs"
        data = ADAPTER.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), SHA256)
        script.write_bytes(data)
        env = {k: v for k, v in os.environ.items() if k.upper() in ("SYSTEMROOT", "WINDIR", "PATH")}
        env.update(
            HOME=str(root),
            TEMP=str(root),
            TMPDIR=str(root),
            TMP=str(root),
            PEERPACT_WAKE_WAIT_ENABLED="1",
            PEERPACT_WAKE_CONTROL_ORIGIN=f"http://{LOOPBACK}:{port}",
            PEERPACT_WAKE_REGISTRATION_FILE=str(root / "registration"),
            PEERPACT_WAKE_CONTROL_TOKEN_FILE=str(root / "local"),
        )
        node = shutil.which("node")
        self.assertIsNotNone(node)
        self.child = await asyncio.create_subprocess_exec(
            node,
            script,
            cwd=root,
            env=env,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        init = await self.rpc("initialize", {"protocolVersion": "2025-03-26"})
        self.assertEqual(init["result"]["serverInfo"]["name"], "peerpact-authorized-wait")

    async def finish(self):
        self.hold.set()
        if self.child and self.child.returncode is None:
            self.child.stdin.close()
            try:
                await asyncio.wait_for(self.child.wait(), 3)
            except TimeoutError:
                self.child.kill()
                await self.child.wait()
        self.server.close()
        clients = list(self.serving)
        for task in clients:
            task.cancel()
        await asyncio.gather(*clients, return_exceptions=True)
        await self.server.wait_closed()
        self.assertEqual(self.errors, 0)
        self.assertEqual(len(self.observed), len(self.requests))
        self.assertTrue(
            all(self.observed), "adapter must use the dedicated mock credentials and scope"
        )

    async def respond(self, reader, writer):
        task = asyncio.current_task()
        self.serving.add(task)
        try:
            async with asyncio.timeout(5):
                head = await reader.readuntil(b"\r\n\r\n")
                start, *fields = head[:-4].split(b"\r\n")
                headers = {
                    k.lower(): v.strip() for k, v in (line.split(b":", 1) for line in fields)
                }
                size = int(headers[b"content-length"])
                if not 0 < size < 4096:
                    raise ValueError("size")
                data = json.loads(await reader.readexactly(size))
                ms = data.get("waitMs")
                self.requests.append(ms)
                self.observed.append(
                    start == b"POST /v1/wake/wait HTTP/1.1"
                    and headers.get(b"authorization") == b"Bearer " + self.local.encode()
                    and data == {**self.registration, "waitMs": ms}
                )
                status, response = self.responses.pop(0)
                if status == "hold":
                    self.pending.set()
                    await self.hold.wait()
                    status = 200
                payload = json.dumps({"ok": status == 200, "data": response}).encode()
                writer.write(
                    f"HTTP/1.1 {status} Mock\r\n".encode()
                    + b"Content-Type: application/json\r\nConnection: close\r\n"
                    + f"Content-Length: {len(payload)}\r\n\r\n".encode()
                    + payload
                )
                await writer.drain()
        except (ValueError, KeyError, IndexError, TimeoutError, asyncio.IncompleteReadError):
            self.errors += 1
        except ConnectionError:
            pass
        finally:
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()
            self.serving.discard(task)

    async def send(self, method, params):
        self.seq += 1
        payload = {"jsonrpc": "2.0", "method": method, "params": params, "id": self.seq}
        self.child.stdin.write(json.dumps(payload).encode() + b"\n")
        await self.child.stdin.drain()
        return self.seq

    async def receive(self, expected):
        raw = await asyncio.wait_for(self.child.stdout.readline(), 6)
        self.assertTrue(bool(raw) and len(raw) <= 4096)
        for forbidden in (
            self.local,
            self.registration["capability"],
            "synthetic-body-never-return",
        ):
            self.assertTrue(forbidden.encode() not in raw, "sensitive output")
        reply = json.loads(raw)
        self.assertEqual(reply["id"], expected)
        return reply

    async def rpc(self, method, params):
        return await self.receive(await self.send(method, params))

    async def call(self, **arguments):
        return await self.rpc("tools/call", {"name": "wake_wait", "arguments": arguments})

    async def test_one_bounded_notice_then_timeout_no_automatic_rearm(self):
        tools = (await self.rpc("tools/list", {}))["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], ["wake_wait"])
        self.assertEqual(list(tools[0]["inputSchema"]["properties"]), ["timeout_s"])
        self.responses = [(200, self.notice), (200, {"status": "timeout"})]
        first = await self.call(timeout_s=2)
        self.assertEqual(json.loads(first["result"]["content"][0]["text"]), self.notice)
        await asyncio.sleep(0.1)
        self.assertEqual(self.requests, [2000])
        again = await self.call(timeout_s=1)
        self.assertEqual(json.loads(again["result"]["content"][0]["text"]), {"status": "timeout"})
        self.assertEqual(self.requests, [2000, 1000])

    async def test_denied_or_extra_content_does_not_produce_notice(self):
        self.responses = [
            (403, self.notice),
            (200, {**self.notice, "body": "synthetic-body-never-return"}),
            (200, {**self.notice, "projectionSeq": 0}),
        ]
        for _ in range(3):
            result = (await self.call(timeout_s=1))["result"]
            self.assertTrue(result["isError"])
            self.assertEqual(result["content"][0]["text"], "wait unavailable or denied")
        self.assertEqual(self.requests, [1000] * 3)

    async def test_call_cannot_change_recipient_or_bounds(self):
        for args in ({"timeout_s": 0}, {"timeout_s": 121}, {"agent": "A"}, {"sessionId": "A"}):
            reply = await self.call(**args)
            self.assertEqual(reply["error"]["code"], -32602)
        self.assertEqual(self.requests, [])

    async def test_only_one_active_wait(self):
        self.responses = [("hold", self.notice)]
        first = await self.send("tools/call", {"name": "wake_wait", "arguments": {"timeout_s": 3}})
        await asyncio.wait_for(self.pending.wait(), 4)
        rejected = await self.call(timeout_s=1)
        self.assertTrue(rejected["result"]["isError"])
        self.assertEqual(rejected["result"]["content"][0]["text"], "wait already active")
        self.hold.set()
        original = await self.receive(first)
        self.assertEqual(json.loads(original["result"]["content"][0]["text"]), self.notice)
        self.assertEqual(self.requests, [3000])


if __name__ == "__main__":
    unittest.main()
