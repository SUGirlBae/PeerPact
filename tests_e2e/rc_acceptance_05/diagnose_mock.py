"""Time a plain Node process and a mock-only adapter initialize. No tools/call."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

from preflight import save
from rust_checks import digest, require
from test_wake_wait_mock import ADAPTER, SHA256


async def measure(directory, node, adapter, split):
    # One fixed, harness-owned module marker separates Node bootstrap from importing
    # the byte-exact adapter. This is diagnostic, never an acceptance result.
    snippet = "process.stdout.write('ready\\n');"
    if split:
        snippet += "await import('./wake-wait-mcp.mjs');"
    start = time.monotonic()
    child = await asyncio.create_subprocess_exec(
        node,
        "--input-type=module",
        "--eval",
        snippet,
        cwd=directory,
        env={"HOME": str(directory), "TMPDIR": str(directory), "PATH": "/usr/bin:/bin"},
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    record = {"adapter_imported": split, "tools_called": 0}
    try:
        marker = await asyncio.wait_for(child.stdout.readline(), 45)
        ready = time.monotonic()
        require(marker == b"ready\n", "runtime marker missing")
        record["node_ready_ms"] = round((ready - start) * 1000)
        if split:
            request = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26"},
            }
            child.stdin.write(json.dumps(request).encode() + b"\n")
            await child.stdin.drain()
            answer = json.loads(await asyncio.wait_for(child.stdout.readline(), 20))
            response = time.monotonic()
            require(
                answer["result"]["serverInfo"]["name"] == "peerpact-authorized-wait", "bad init"
            )
            record.update(
                import_to_init_ms=round((response - ready) * 1000),
                overall_ms=round((response - start) * 1000),
            )
        child.stdin.close()
        await asyncio.wait_for(child.wait(), 8)
        require(child.returncode == 0 and digest(adapter) == SHA256, "diagnostic error")
    finally:
        if child.returncode is None:
            child.kill()
            await child.wait()
    return record


async def main(output):
    os.umask(0o077)
    node = shutil.which("node")
    require(node and digest(ADAPTER) == SHA256, "unexpected diagnostic input")
    report = {
        "status": "DIAGNOSTIC_ONLY",
        "adapter_sha256": SHA256,
        "model_invoked": False,
        "wake_wait_live": "NOT_RUN",
        "measurements": [],
    }
    with tempfile.TemporaryDirectory(prefix="qa05-init-") as tmp:
        folder = Path(tmp)
        adapter = folder / "wake-wait-mcp.mjs"
        shutil.copyfile(ADAPTER, adapter)
        require(digest(adapter) == SHA256, "adapter changed")
        try:
            for split in (True, False, True, False, True):
                report["measurements"].append(await measure(folder, node, adapter, split))
        except Exception as error:
            report.update(status="DIAGNOSTIC_ERROR", exception=type(error).__name__)
    report["cleanup"] = "PASS" if not folder.exists() else "FAIL"
    save(output, report)
    print(report["status"], report["measurements"], report["cleanup"])
    return 0 if report["status"] == "DIAGNOSTIC_ONLY" else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main(Path(sys.argv[1]))))
