"""Deterministic cancellation tests for the QA-only loopback forwarder."""

import asyncio
import unittest
from unittest.mock import AsyncMock, patch

from gates import Gate


class Stream:
    def __init__(self, *, block=False):
        self.closed = False
        self.waiting = asyncio.Event()
        self.block = block

    def close(self):
        self.closed = True

    async def wait_closed(self):
        self.waiting.set()
        if self.block:
            await asyncio.Event().wait()


class ShutdownTests(unittest.IsolatedAsyncioTestCase):
    async def run_cancel(self, *, block_client):
        gate = Gate(1, "fixture", direct=True)
        client = Stream(block=block_client)
        backend = Stream(block=not block_client)
        forward = AsyncMock(return_value=None)
        with (
            patch("gates.asyncio.open_connection", return_value=(None, backend)),
            patch.object(gate, "forward_direct", forward),
        ):
            task = asyncio.create_task(gate.handle(None, client))
            try:
                blocked = client if block_client else backend
                await asyncio.wait_for(blocked.waiting.wait(), 2)
                self.assertIn(task, gate.clients)
                await asyncio.wait_for(gate.close(), 2)
                self.assertTrue(task.cancelled())
                self.assertFalse(gate.clients)
                self.assertTrue(client.closed)
                self.assertTrue(backend.closed)
                self.assertEqual(gate.errors, 0)
                forward.assert_awaited_once()
            finally:
                if not task.done():
                    task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_disconnect_during_client_wait(self):
        await self.run_cancel(block_client=True)

    async def test_disconnect_during_backend_wait(self):
        await self.run_cancel(block_client=False)

    async def test_malformed_connection_still_counted(self):
        gate = Gate(1, "fixture", direct=True)
        client, backend = Stream(), Stream()
        with (
            patch("gates.asyncio.open_connection", return_value=(None, backend)),
            patch.object(gate, "forward_direct", side_effect=ValueError),
        ):
            await gate.handle(None, client)
        self.assertTrue(client.closed and backend.closed)
        self.assertFalse(gate.clients)
        self.assertEqual(gate.errors, 1)
