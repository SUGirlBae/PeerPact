"""Single-host writer ownership. Each subprocess gets a new loopback port set."""

from __future__ import annotations

import http.client
import json
import os
import signal
import subprocess
import tempfile
import time
from pathlib import Path

from lab import FP, LOCAL, loopback, reserve_ports
from rust_checks import digest, require, safe_env

COMMANDS = ("serve", "init", "mcp-stdio")
FLAGS = ("--mcp-port", "--peer-port", "--metrics-port", "--tunnel-ingress-port")


def clean_refusal(code, diagnostic):
    return (
        0 < code < 126
        and b"local PeerPact replica already open" in diagnostic
        and b"panic" not in diagnostic.lower()
        and b"address already in use" not in diagnostic.lower()
    )


def status(process, folder, ports, expected=None):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        require(process.poll() is None, "daemon exited")
        try:
            local = (folder / "control.token").read_text().strip()
            if not local:
                raise FileNotFoundError
            code, raw = loopback(
                ports[0],
                "/mcp",
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "peerpact_status", "arguments": {}},
                },
                local,
                timeout=2,
            )
            require(code == 200, "daemon control unavailable")
            rpc = json.loads(raw)
            require(rpc["id"] == 1 and not rpc["result"].get("isError"), "control error")
            result = json.loads(rpc["result"]["content"][0]["text"])
            data = result["data"]
            identity = data["device_fp"]
            require(
                result["ok"] and data["killed"] is False and FP.fullmatch(identity),
                "invalid status",
            )
            require(expected is None or identity == expected, "replica identity changed")
            require(
                all(
                    data["ports"][field] == f"{LOCAL}:{ports[i]}"
                    for i, field in enumerate(("mcp", "peer", "metrics"))
                ),
                "incorrect loopback ports",
            )
            if data["listening"] is True:
                return identity
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.1)
    raise RuntimeError("daemon readiness timeout")


def writer_fence(binary, scratch):
    binary = binary.resolve(strict=True)
    pin = digest(binary)
    report = {
        "case": "writer-fence",
        "status": "FAIL",
        "sha256": pin,
        "collisions": {},
        "cleanup": "FAIL",
        "model_invoked": False,
        "scope": "disposable-loopback",
    }
    children = []
    phase = "reservation"
    with (
        tempfile.TemporaryDirectory(dir=scratch, prefix="writer-") as directory,
        reserve_ports(24) as leases,
    ):
        root = Path(directory)
        env = safe_env(root)
        ports = [s.getsockname()[1] for s in leases]
        require(len(set(ports)) == 24, "port collision")
        report["distinct_port_sets"] = 6
        primary, other = root / "a", root / "b"

        def start(index, folder, contender=None):
            require(digest(binary) == pin, "writer binary drift")
            group = slice(index * 4, index * 4 + 4)
            args = [binary, "--data-dir", folder]
            for flag, port in zip(FLAGS, ports[group], strict=True):
                args.extend([flag, str(port)])
            args.extend(["--json", contender] if contender else ["serve"])
            for lease in leases[group]:
                lease.close()
            sink = subprocess.PIPE if contender else subprocess.DEVNULL
            proc = subprocess.Popen(
                args, env=env, cwd=root, stdin=subprocess.DEVNULL, stdout=sink, stderr=sink
            )
            children.append(proc)
            return proc, ports[group]

        try:
            phase = "original"
            owner, first = start(0, primary)
            identity = status(owner, primary, first)
            for index, command in enumerate(COMMANDS, 1):
                phase = command
                conflict, _ = start(index, primary, command)
                try:
                    out, err = conflict.communicate(timeout=25)
                except subprocess.TimeoutExpired:
                    conflict.kill()
                    conflict.communicate()
                    raise
                refused = clean_refusal(conflict.returncode, out + b" " + err)
                row = report["collisions"][command] = {
                    "exit": conflict.returncode,
                    "writer_diagnostic": refused,
                    "owner_healthy": False,
                }
                status(owner, primary, first, identity)
                row["owner_healthy"] = True
                require(refused, "wrong contender failure")
            phase = "parallel"
            independent, second = start(4, other)
            second_id = status(independent, other, second)
            status(owner, primary, first, identity)
            require(second_id != identity, "identical replicas")
            report["independent_healthy"] = True
            phase = "reopen"
            owner.kill()
            require(owner.wait(timeout=10) == -signal.SIGKILL, "original was not killed")
            restarted, third = start(5, primary)
            status(restarted, primary, third, identity)
            status(independent, other, second, second_id)
            report.update(
                reopened_after_sigkill=True,
                identity_preserved=True,
                independent_survived=True,
                status="PASS",
            )
        except Exception as exc:
            report.update(failed_step=phase, exception=type(exc).__name__)
        finally:
            for child in reversed(children):
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=10)
    report["children_started"] = len(children)
    report["children_remaining"] = sum(c.poll() is None for c in children)
    if not os.path.exists(directory) and not report["children_remaining"] and digest(binary) == pin:
        report["cleanup"] = "PASS"
    else:
        report["status"] = "FAIL"
    return report
