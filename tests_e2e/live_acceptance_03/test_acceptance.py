"""Offline contract and safety checks. Fixtures are inert bytes, never executed."""

from __future__ import annotations

import argparse
import asyncio
import copy
import json
import os
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

from gates import LOCAL, Gate, digest
from lab import (
    BASE,
    QA_SOURCE,
    Agent,
    Failure,
    Program,
    environment,
    file_hash,
    reserve_ports,
    runtime_target,
    stage,
    verify_executable,
)
from run import execute


def image_header(target):
    system, arch = target
    data = bytearray(256)
    if system == "windows":
        data[:2] = b"MZ"
        data[60] = 128
        data[128:132] = b"PE\0\0"
        data[132:134] = {"x86_64": b"\x64\x86", "aarch64": b"\x64\xaa"}[arch]
    elif system == "linux":
        data[:6] = b"\x7fELF\x02\x01"
        data[18:20] = {"x86_64": b"\x3e\0", "aarch64": b"\xb7\0"}[arch]
    else:
        raise ValueError("unexpected test platform")
    return bytes(data)


class TestPackage(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="pp03-unit-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "PEERPACT-RC-MANIFEST.json"
        self.commit = "b" * 40  # dummy input only
        system, arch = runtime_target()
        self.spec = dict(schema=1, kind="rc", commit=self.commit, os=system, arch=arch)
        exe = image_header((system, arch))
        suffix = ".exe" if system == "windows" else ""
        self.put(
            "node",
            "peerpact-node" + suffix,
            exe + b"/v1/wake/register-wait /v1/wake/wait wake_wait.v1.",
        )
        self.put("relay", "peerpact-relay" + suffix, exe)
        self.put("wake_wait", "plugin/scripts/wake-wait-mcp.mjs", b"// wake_wait /v1/wake/wait")

    def put(self, kind, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        self.spec[kind] = dict(path=name, size=len(data), sha256=digest(data))

    def stage(self, *, baseline=False, approved=True, raw=None, pin=None, candidate=False):
        self.path.write_bytes(raw if raw is not None else json.dumps(self.spec).encode())
        dest = Path(tempfile.mkdtemp(dir=self.root))
        return stage(
            self.path,
            file_hash(self.path) if pin is None else pin,
            dest,
            baseline,
            self.commit if approved else None,
            candidate=candidate,
        )

    def test_matching_rc_metadata_is_only_staged(self):
        with patch("asyncio.create_subprocess_exec") as process:
            files, meta = self.stage()
        process.assert_not_called()
        self.assertEqual(set(files), {"node", "relay", "wake_wait"})
        self.assertTrue(all(meta["wake_static_markers"].values()))
        for kind, file in files.items():
            self.assertEqual(file_hash(file), self.spec[kind]["sha256"])

    def test_independent_commit_and_manifest_digest(self):
        with self.assertRaises(Failure):
            self.stage(approved=False)
        for value in ("", "0" * 64, "a" * 63):
            with self.assertRaises(Failure):
                self.stage(pin=value)
        self.spec["commit"] = "c" * 40
        with self.assertRaises(Failure):
            self.stage()

    def test_rc_filename_and_complete_inventory(self):
        self.path = self.root / "unapproved.json"
        with self.assertRaises(Failure):
            self.stage()
        self.path = self.root / "PEERPACT-RC-MANIFEST.json"
        for field in ("node", "relay", "wake_wait", "arch", "os", "commit"):
            value = self.spec.pop(field)
            with self.subTest(field=field), self.assertRaises(Failure):
                self.stage()
            self.spec[field] = value

    def test_baseline_cannot_be_promoted(self):
        self.commit = BASE
        self.spec["commit"] = BASE
        with self.assertRaises(Failure):
            self.stage()
        self.spec["kind"] = "baseline"
        del self.spec["wake_wait"]
        _, meta = self.stage(baseline=True, approved=False)
        self.assertEqual(meta["commit"], BASE)
        with self.assertRaises(Failure):
            self.stage()
        with self.assertRaises(Failure):
            self.stage(baseline=True)
        self.spec["commit"] = "f" * 40
        with self.assertRaises(Failure):
            self.stage(baseline=True, approved=False)

    def as_candidate(self):
        adapter = Path(__file__).resolve().parents[2] / "plugin/scripts/wake-wait-mcp.mjs"
        self.put("wake_wait", "wake-wait-mcp.mjs", adapter.read_bytes())
        self.spec.update(kind="source-candidate", commit=QA_SOURCE)
        self.path = self.root / "PP-QA04-SOURCE.json"

    def test_qa_inventory_has_no_rc_or_baseline_authority(self):
        self.as_candidate()
        with patch("asyncio.create_subprocess_exec") as process:
            _, info = self.stage(approved=False, candidate=True)
            self.assertEqual(info["kind"], "source-candidate")
            for options in (
                dict(candidate=True),
                dict(baseline=True, candidate=True),
                dict(baseline=True, approved=False),
                {},
            ):
                with self.subTest(options=options), self.assertRaises(Failure):
                    self.stage(**options)
            self.commit = QA_SOURCE
            self.path = self.root / "PEERPACT-RC-MANIFEST.json"
            with self.assertRaises(Failure):
                self.stage()
            with self.assertRaises(Failure):
                self.stage(candidate=True, approved=False)
        process.assert_not_called()

    def test_qa_checkpoint_and_adapter_are_pinned_independently(self):
        self.as_candidate()
        self.spec["commit"] = "f" * 40
        with self.assertRaisesRegex(Failure, "wrong QA checkpoint"):
            self.stage(approved=False, candidate=True)
        self.spec["commit"] = QA_SOURCE
        self.put("wake_wait", "wake-wait-mcp.mjs", b"// wake_wait /v1/wake/wait")
        with self.assertRaisesRegex(Failure, "wrong checkpoint adapter"):
            self.stage(approved=False, candidate=True)
        del self.spec["wake_wait"]
        with self.assertRaises(Failure):
            self.stage(approved=False, candidate=True)

    def test_each_file_must_match_size_and_hash(self):
        for kind in ("node", "relay", "wake_wait"):
            spec = self.spec[kind]
            original = copy.copy(spec)
            spec["size"] += 1
            with self.subTest(kind=kind), self.assertRaisesRegex(Failure, "size"):
                self.stage()
            spec.update(original)
            path = self.root / spec["path"]
            data = path.read_bytes()
            path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
            with self.subTest(kind=kind), self.assertRaisesRegex(Failure, "SHA-256"):
                self.stage()
            path.write_bytes(data)

    def test_static_wake_markers_are_required_even_if_hashes_match(self):
        for kind in ("node", "wake_wait"):
            name = self.spec[kind]["path"]
            data = (self.root / name).read_bytes()
            self.put(kind, name, data.replace(b"/v1/wake/wait", b"missing"))
            with self.subTest(kind=kind), self.assertRaisesRegex(Failure, "static wake_wait"):
                self.stage()
            self.put(kind, name, data)

    def test_reject_ambiguous_metadata(self):
        raw = json.dumps(self.spec).encode()
        with self.assertRaisesRegex(Failure, "duplicate"):
            self.stage(raw=b'{"kind":"rc",' + raw[1:])
        for key, value in (
            ("os", "unknown"),
            ("arch", "wrong"),
            ("schema", True),
            ("execute", "extra"),
            ("kind", "candidate"),
        ):
            original = self.spec.copy()
            self.spec[key] = value
            with self.subTest(key=key), self.assertRaises(Failure):
                self.stage()
            self.spec = original

    def test_traversal_absolute_and_alias_paths(self):
        name = self.spec["node"]["path"]
        for path in (
            "../" + name,
            "/outside/" + name,
            "file:///x/" + name,
            "X:/" + name,
            self.spec["relay"]["path"],
            "a\\..\\" + name,
        ):
            self.spec["node"]["path"] = path
            with self.assertRaises(Failure):
                self.stage()

    def test_binary_target_headers(self):
        for platform in ("windows", "linux"):
            for arch in ("x86_64", "aarch64"):
                target = (platform, arch)
                fake = image_header(target)
                verify_executable(fake, target)
                other = "aarch64" if arch == "x86_64" else "x86_64"
                with self.assertRaises(Failure):
                    verify_executable(fake, (platform, other))
                with self.assertRaises(Failure):
                    verify_executable(fake[:12], target)

    def test_invalid_package_starts_nothing_and_cleans_up(self):
        self.path.write_bytes(json.dumps(self.spec).encode())
        args = argparse.Namespace(
            manifest=self.path,
            manifest_sha256="0" * 64,
            baseline=False,
            approved_commit=self.commit,
            source_candidate=False,
        )
        report = {}
        with patch("asyncio.create_subprocess_exec") as process, self.assertRaises(Failure):
            asyncio.run(execute(args, report))
        process.assert_not_called()
        self.assertEqual(report["cleanup"], "PASS")

    def test_staged_program_change_is_blocked(self):
        files, _ = self.stage()
        child = Program(files["node"], self.root, "A", "dummy")
        files["node"].write_bytes(b"changed")
        with patch("asyncio.create_subprocess_exec") as process, self.assertRaises(Failure):
            asyncio.run(child.spawn())
        process.assert_not_called()


class TestAckObservation(unittest.IsolatedAsyncioTestCase):
    """Feed inert loopback protocol fixtures, including the real integer write count."""

    @staticmethod
    def stream(*items):
        stream = asyncio.StreamReader()
        for item in items:
            body = json.dumps(item).encode()
            stream.feed_data(len(body).to_bytes(4, "big") + body)
        stream.feed_eof()
        return stream

    async def asyncSetUp(self):
        self.link = Gate(0, "project", direct=True)
        self.sender, self.peer = Mock(drain=AsyncMock()), Mock(drain=AsyncMock())
        self.frame = {"header": {"project_id": "project", "recipient": "B", "kind": "board"}}
        self.ack = {"by": "B", "ok": True, "written": 1}

    async def forward(self, *acks):
        await self.link.forward_direct(
            self.stream(self.frame), self.sender, self.stream(*acks), self.peer
        )

    async def test_drop_is_after_one_genuine_write(self):
        self.link.drop_next_board_ack = True
        await self.forward(self.ack)
        self.peer.write.assert_called_once()
        self.sender.write.assert_not_called()
        self.assertFalse(self.link.enabled)
        self.assertEqual(self.link.dropped_digest, digest(json.dumps(self.frame).encode()))
        self.assertIs(type(self.link.transfers[0].written), int)
        self.assertEqual(self.link.transfers[0].written, 1)

    async def test_rejected_duplicate_is_distinct_from_first_ack(self):
        self.link.replay_once = True
        with self.assertRaises(asyncio.IncompleteReadError):
            await self.forward(self.ack, {"ok": False, "code": "hash_mismatch"})
        self.assertEqual(self.peer.write.call_count, 2)
        self.sender.write.assert_called_once()
        first, retry = self.link.transfers
        self.assertEqual(first.digest, retry.digest)
        self.assertTrue(retry.duplicate)
        self.assertEqual(retry.reason, "hash_mismatch")
        self.assertEqual(retry.status, 0)

    async def test_wrong_peer_never_satisfies_the_check(self):
        with self.assertRaises(ValueError):
            await self.forward(dict(self.ack, by="C"))
        self.sender.write.assert_not_called()

    async def test_duplicate_ack_requires_same_recipient_and_integer_count(self):
        for extra in ({"by": "C", "written": 0}, {"written": False}, {"written": None}):
            self.link.replay_once = True
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                await self.forward(self.ack, {**self.ack, **extra})
        self.sender.write.assert_not_called()

    async def test_boolean_does_not_substitute_for_row_count(self):
        with self.assertRaises(ValueError):
            await self.forward(dict(self.ack, written=True))


class TestIsolation(unittest.TestCase):
    def test_environment_drops_live_settings_and_model_credentials(self):
        with patch.dict(
            os.environ,
            {
                "PEERPACT_DATA_DIR": "outside",
                "PEERPACT_RELAY_TOKEN": "x",
                "PEERPACT_WAKE_WAIT_ENABLED": "1",
                "HTTP_PROXY": "outside",
                "OPENAI_API_KEY": "x",
                "ANTHROPIC_API_KEY": "x",
            },
            clear=True,
        ):
            env = environment(Path("lab"))
        self.assertEqual(env["PEERPACT_PEER_BIND"], LOCAL)
        self.assertEqual(env["PEERPACT_DIRECT_WAKE_ENABLED"], "0")
        self.assertEqual(env["HOME"], "lab")
        for key in (
            "PEERPACT_DATA_DIR",
            "PEERPACT_RELAY_TOKEN",
            "PEERPACT_WAKE_WAIT_ENABLED",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "HTTP_PROXY",
        ):
            self.assertNotIn(key, env)

    def test_live_wake_and_dispatch_blocked_before_control_request(self):
        fake = AsyncMock()
        for name in ("wake_wait", "agent_dispatch", "auth_export", "rekey"):
            with self.assertRaises(Failure):
                asyncio.run(Agent.tool(fake, name))
        fake.api.assert_not_called()

    def test_ports_are_distinct_loopback_and_released(self):
        with socket.socket() as busy:
            busy.bind((LOCAL, 0))
            with reserve_ports(9) as sockets:
                ports = [s.getsockname()[1] for s in sockets]
                self.assertNotIn(busy.getsockname()[1], ports)
                self.assertEqual(len(set(ports)), 9)
                with socket.socket() as colliding, self.assertRaises(OSError):
                    colliding.bind((LOCAL, ports[0]))
            for port in ports:
                with socket.socket() as sock:
                    sock.bind((LOCAL, port))


if __name__ == "__main__":
    unittest.main()
