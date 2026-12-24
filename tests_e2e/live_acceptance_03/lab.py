"""Separate synthetic processes for PP-WIN-03. Python 3.11+, standard library only."""

from __future__ import annotations

import asyncio
import hashlib
import http.client
import json
import os
import platform
import re
import socket
import sqlite3
import subprocess
import sysconfig
from contextlib import closing, contextmanager
from pathlib import Path

from gates import LOCAL, digest

DEFAULT_BASE = "fb8e8f4f32b71f421406d30cdbd41e1557c50383"
BASE = DEFAULT_BASE
SHA = re.compile(r"[0-9a-f]{64}")
COMMIT_SHA = re.compile(r"[0-9a-f]{40}")
FP = re.compile(r"[0-9a-f]{8}")
CREATE_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def resolve_base_ref(base_ref: str | None = None, repo_root: Path | None = None) -> str:
    """Resolve --base-ref / PEER_BASE_REF (or default HEAD / BASE) to a 40-hex commit SHA."""
    candidate = (base_ref if base_ref is not None else os.environ.get("PEER_BASE_REF", "")).strip()
    if not candidate:
        return BASE
    if COMMIT_SHA.fullmatch(candidate):
        return candidate
    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in candidate):
        raise Failure("invalid base_ref")
    cwd = repo_root or Path(__file__).resolve().parents[2]
    try:
        resolved = subprocess.check_output(
            ["git", "rev-parse", "--verify", f"{candidate}^{{commit}}"],
            cwd=cwd,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError) as err:
        raise Failure("cannot resolve base_ref") from err
    require(COMMIT_SHA.fullmatch(resolved), "resolved base_ref is not a 40-hex commit")
    return resolved


class Failure(Exception):
    """Messages contain only fixed test labels, never daemon output."""


def require(condition, message):
    if not condition:
        raise Failure(message)


def no_duplicate_fields(pairs):
    require(len(dict(pairs)) == len(pairs), "duplicate manifest field")
    return dict(pairs)


def file_hash(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def runtime_target():
    if os.name == "nt":
        # Query the Python build target. WMI may be unavailable to a regular user.
        return "windows", {"win-amd64": "x86_64", "win-arm64": "aarch64"}.get(
            sysconfig.get_platform(), "unsupported"
        )
    system = platform.system().lower()
    arch = platform.machine().lower()
    return system, {"amd64": "x86_64", "arm64": "aarch64"}.get(arch, arch)


def verify_executable(data, target):
    """Reject a mislabeled architecture before spawn, even with matching digest."""
    os_name, arch = target
    if os_name == "windows":
        require(len(data) >= 64 and data[:2] == b"MZ", "not a Windows image")
        offset = int.from_bytes(data[60:64], "little")
        machine = {"x86_64": 0x8664, "aarch64": 0xAA64}.get(arch)
        require(
            machine
            and data[offset : offset + 4] == b"PE\0\0"
            and int.from_bytes(data[offset + 4 : offset + 6], "little") == machine,
            "PE architecture mismatch",
        )
    elif os_name == "linux":
        machine = {"x86_64": 62, "aarch64": 183}.get(arch)
        require(
            machine
            and data.startswith(b"\x7fELF\x02\x01")
            and int.from_bytes(data[18:20], "little") == machine,
            "ELF architecture mismatch",
        )
    else:
        raise Failure("this runner currently supports Windows and Linux")


def stage(
    manifest_path: Path,
    expected: str,
    dest: Path,
    baseline: bool,
    approved_commit=None,
    base_ref: str | None = None,
):
    """Validate all bytes before starting *any* program from the package."""
    effective_base = (
        resolve_base_ref(base_ref)
        if (base_ref is not None or os.environ.get("PEER_BASE_REF", "").strip())
        else BASE
    )
    require(SHA.fullmatch(expected), "expected a trusted manifest SHA-256")
    require(
        not manifest_path.is_symlink()
        and manifest_path.is_file()
        and manifest_path.stat().st_size <= 65536,
        "invalid manifest file",
    )
    raw = manifest_path.read_bytes()
    require(digest(raw) == expected, "manifest SHA-256 mismatch")
    manifest = json.loads(raw, object_pairs_hook=no_duplicate_fields)
    label = "baseline" if baseline else "rc"
    required = {"node", "relay"} if baseline else {"node", "relay", "wake_wait"}
    require(
        isinstance(manifest, dict)
        and set(manifest) == {"schema", "kind", "commit", "os", "arch", *required},
        "unexpected manifest fields",
    )
    require(
        type(manifest["schema"]) is int and manifest["schema"] == 1 and manifest["kind"] == label,
        "wrong package kind",
    )
    commit = manifest["commit"]
    require(isinstance(commit, str) and re.fullmatch("[0-9a-f]{40}", commit), "missing source commit")
    if baseline:
        require(commit == effective_base and not approved_commit, "not the prescribed baseline")
    else:
        require(manifest_path.name == "PEERPACT-RC-MANIFEST.json", "official RC manifest required")
        require(commit != effective_base and approved_commit == commit, "RC commit approval missing or wrong")
    target = runtime_target()
    require((manifest["os"], manifest["arch"]) == target, "wrong OS or architecture")
    root = manifest_path.resolve(strict=True).parent
    suffix = ".exe" if os.name == "nt" else ""
    names = {
        "node": "peerpact-node" + suffix,
        "relay": "peerpact-relay" + suffix,
        "wake_wait": "wake-wait-mcp.mjs",
    }
    files, pins, sizes = {}, {}, {}
    markers = {}
    for kind in sorted(required):
        spec = manifest[kind]
        require(
            isinstance(spec, dict)
            and set(spec) == {"path", "size", "sha256"}
            and isinstance(spec["sha256"], str)
            and SHA.fullmatch(spec["sha256"]),
            "missing artifact pin",
        )
        require(
            isinstance(spec["path"], str) and re.fullmatch(r"[a-zA-Z0-9._/-]+", spec["path"]),
            "invalid relative artifact name",
        )
        rel = Path(spec["path"])
        require(
            not rel.anchor and ".." not in rel.parts and rel.name == names[kind],
            "unsafe package member",
        )
        path = root / rel
        require(
            not path.is_symlink() and path.resolve(strict=True).is_relative_to(root) and path.is_file(),
            "artifact escapes package",
        )
        require(
            type(spec["size"]) is int
            and 0 < spec["size"] <= 512 * 1024**2
            and path.stat().st_size == spec["size"],
            kind + " size mismatch",
        )
        data = path.read_bytes()
        require(
            len(data) == spec["size"] and digest(data) == spec["sha256"], kind + " SHA-256 mismatch"
        )
        if kind != "wake_wait":
            verify_executable(data, target)
        if kind == "node":
            markers = {
                route: route.encode() in data
                for route in ("/v1/wake/register-wait", "/v1/wake/wait", "wake_wait.v1.")
            }
        elif kind == "wake_wait":
            markers["adapter_name"] = b"wake_wait" in data
            markers["adapter_wait_route"] = b"/v1/wake/wait" in data
        staged = dest / names[kind]
        with staged.open("xb") as f:
            f.write(data)
        staged.chmod(0o600 if kind == "wake_wait" else 0o700)
        require(file_hash(staged) == spec["sha256"], "staged binary changed")
        files[kind], pins[kind], sizes[kind] = staged, spec["sha256"], len(data)
    if not baseline:
        require(len(markers) == 5 and all(markers.values()), "missing static wake_wait markers")
    return files, {
        "wake_static_markers": markers,
        "kind": label,
        "commit": commit,
        "manifest_sha256": expected,
        "os": target[0],
        "arch": target[1],
        "artifact_sha256": pins,
        "bytes": sizes,
    }


def environment(root: Path):
    # Never inherit credentials, custom command hooks, proxy settings or trial state.
    allowed = {
        "SYSTEMROOT",
        "WINDIR",
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "LANG",
        "LC_ALL",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "USER",
        "USERNAME",
    }
    env = {k: v for k, v in os.environ.items() if k.upper() in allowed}
    env.update(
        {
            k: str(root)
            for k in (
                "HOME",
                "USERPROFILE",
                "TEMP",
                "TMP",
                "TMPDIR",
                "APPDATA",
                "LOCALAPPDATA",
                "XDG_CONFIG_HOME",
            )
        }
    )
    env.update(
        PEERPACT_PEER_BIND=LOCAL,
        PEERPACT_COLDSTART="off",
        PEERPACT_PROBE_INTERVAL_S="0",
        PEERPACT_TUNNEL_AUTO_RESTORE="0",
        PEERPACT_AUTO_MESH="0",
        PEERPACT_DIRECT_WAKE_ENABLED="0",
        PEERPACT_AUTO_START="0",
        NO_PROXY="127.0.0.1,localhost,::1",
        RUST_LOG="error",
    )
    return env


@contextmanager
def reserve_ports(n):
    """Keep ports bound until the owning child is about to start."""
    sockets = []
    try:
        for _ in range(n):
            s = socket.socket()
            sockets.append(s)
            s.bind((LOCAL, 0))
        yield sockets
    finally:
        for s in sockets:
            s.close()


def loopback(port, path, body=None, token=None, timeout=10):
    headers = {"Content-Type": "application/json", "Connection": "close"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    with closing(http.client.HTTPConnection(LOCAL, port, timeout=timeout)) as conn:
        conn.request(
            "GET" if body is None else "POST",
            path,
            None if body is None else json.dumps(body).encode(),
            headers,
        )
        response = conn.getresponse()
        payload = response.read(8 * 1024 * 1024 + 1)
        require(len(payload) <= 8 * 1024 * 1024, "oversized loopback response")
        return response.status, payload


async def eventually(test, label, budget_s=18):
    loop = asyncio.get_running_loop()
    end = loop.time() + budget_s
    while True:
        result = await test()
        if result:
            return result
        if loop.time() >= end:
            raise Failure(label)
        await asyncio.sleep(0.15)


def safe_code(obj):
    code = (obj.get("error") or {}).get("code", "")
    return (
        code
        if code
        in (
            "not_paired",
            "hash_mismatch",
            "peer_revoked",
            "killed",
            "consent_required",
            "path_conflict",
            "rate_limited",
            "path_escape",
            "version_unsupported",
            "cli_error",
        )
        else "refused"
    )


class Program:
    def __init__(self, binary, root, name, token):
        self.binary, self.root, self.name = binary, root, name
        self.expected_hash = file_hash(binary)
        self.env = environment(root)
        self.env["PEERPACT_RELAY_TOKEN"] = token
        self.process = None

    async def spawn(self, *args):
        require(self.process is None, "double start")
        require(file_hash(self.binary) == self.expected_hash, "staged program changed before start")
        self.process = await asyncio.create_subprocess_exec(
            self.binary,
            *args,
            cwd=self.root,
            env=self.env,
            creationflags=CREATE_FLAGS,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def alive(self):
        require(self.process and self.process.returncode is None, self.name + " stopped unexpectedly")

    async def stop(self):
        child = self.process
        if child and child.returncode is None:
            try:
                child.terminate()
                await asyncio.wait_for(child.wait(), 6)
            except TimeoutError:
                child.kill()
                await child.wait()
            except ProcessLookupError:
                await child.wait()
        self.process = None


class Relay(Program):
    def __init__(self, binary, root, token, port):
        super().__init__(binary, root, "server", token)
        self.port = port

    async def start(self):
        if self.volatile:
            await self.spawn("serve", "--bind", LOCAL, "--port", str(self.port))
        else:
            await self.spawn(
                "server",
                "--bind",
                LOCAL,
                "--port",
                str(self.port),
                "--state-dir",
                str(self.root / "server-state"),
            )

        async def ready():
            self.alive()
            try:
                status, _ = await asyncio.to_thread(loopback, self.port, "/healthz", None, None, 1)
                return status in (200, 401, 404)
            except (OSError, http.client.HTTPException):
                return False

        await eventually(ready, "private server not ready")


class Agent(Program):
    def __init__(self, binary, root, name, token, project, ports, relay):
        super().__init__(binary, root, name, token)
        self.project = project
        self.control, self.peer, self.metrics, self.ingress = ports
        self.data = root / ("state-" + name)
        self.relay_base = f"http://{LOCAL}:{relay.port}"
        self.env.update(
            PEERPACT_DATA_DIR=str(self.data),
            PEERPACT_RELAY_URL=self.relay_base,
            PEERPACT_PORT_MCP=str(self.control),
            PEERPACT_PORT_PEER=str(self.peer),
            PEERPACT_PORT_METRICS=str(self.metrics),
            PEERPACT_PORT_TUNNEL_INGRESS=str(self.ingress),
        )
        self.fp = self.pin = self.token = None
        self.probe_statuses = []
        self.revision = 0
        self.db = self.data / "replica.db"

    async def cli(self, *args):
        require(self.process is None, "offline command on active replica")
        require(file_hash(self.binary) == self.expected_hash, "staged program changed before CLI")
        child = await asyncio.create_subprocess_exec(
            self.binary,
            "--data-dir",
            self.data,
            "--json",
            *args,
            cwd=self.root,
            env=self.env,
            creationflags=CREATE_FLAGS,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        try:
            out, _ = await asyncio.wait_for(child.communicate(), 35)
        finally:
            if child.returncode is None:
                child.kill()
                await child.wait()
        require(child.returncode == 0, self.name + " " + args[0] + " failed")
        data = json.loads(out)
        return data.get("data", data)

    async def start(self):
        if self.fp is None:
            data = await self.cli("init", "--name", "Lab" + self.name)
            self.fp = data["device_fp"]
            require(FP.fullmatch(self.fp), "invalid new identity")
        await self.spawn("--data-dir", self.data, "serve")

        async def ready():
            self.alive()
            try:
                self.token = (self.data / "control.token").read_text(encoding="utf8").strip()
                if not self.token:
                    return False
                info = await self.tool("status")
                require(info.get("device_fp") == self.fp, "identity changed after restart")
                expected = {"mcp": self.control, "peer": self.peer, "metrics": self.metrics}
                require(
                    all(info["ports"].get(k) == f"{LOCAL}:{v}" for k, v in expected.items()),
                    "unexpected listener address",
                )
                require(info.get("killed") is False, "unusable fresh state")
                return info.get("listening") is True
            except (OSError, http.client.HTTPException):
                return False

        await eventually(ready, self.name + " daemon startup")
        if self.pin:
            self.check_pin()

    async def api(self, path, request=None):
        self.alive()
        status, raw = await asyncio.to_thread(loopback, self.control, path, request, self.token, 28)
        require(status == 200, self.name + " control status " + str(status))
        return json.loads(raw)

    async def tool(self, name, **kwargs):
        require(
            name
            in {
                "status",
                "pair_create",
                "pair_join",
                "pair_approve",
                "board_post",
                "board_read",
                "probe",
                "wait",
                "inbox",
            },
            "tool outside lab allowlist",
        )
        rpc = await self.api(
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "peerpact_" + name, "arguments": kwargs},
            },
        )
        require(rpc.get("id") == 1 and "result" in rpc, self.name + " MCP " + name)
        obj = json.loads(rpc["result"]["content"][0]["text"])
        require(
            obj.get("ok") is True and not rpc["result"].get("isError"),
            self.name + " " + name + " " + safe_code(obj),
        )
        return obj["data"]

    def rows(self, sql, args=()):
        # Only our own disposable database. No option accepts an external state path.
        with closing(sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True, timeout=2)) as c:
            c.execute("pragma query_only=on")
            c.execute("pragma trusted_schema=off")
            return c.execute(sql, args).fetchall()

    def check_pin(self):
        row = self.rows(
            "select fingerprint, pubkey, role, trust_state from peers where project_id=?",
            (self.project,),
        )
        require(
            len(row) == 1 and row[0][2:] == ("collaborator", "pinned"), self.name + " membership drift"
        )
        current = row[0][0], digest(row[0][1])
        require(len(row[0][1]) == 32 and current[0] == self.other.fp, "wrong peer identity")
        require(self.pin is None or self.pin == current, self.name + " full pin changed")
        self.pin = current

    def outbox(self):
        rows = self.rows(
            "select msg_id, frame_blob, attempts, acked_at from outbox "
            "where project_id=? and peer_fp=?",
            (self.project, self.other.fp),
        )
        return {key: (digest(blob), attempts, ack) for key, blob, attempts, ack in rows}

    async def board(self):
        data = await self.tool("board_read", project_id=self.project, channel="general", limit=500)
        return data["messages"]

    def local_count(self, mid):
        return self.rows(
            "select count(*) from messages where project_id=? and "
            "channel_id=? and kind='board' and msg_id=?",
            (self.project, self.project + ":general", mid),
        )[0][0]

    async def policy(self, mode):
        flags = ["project-mode", "--project-id", self.project, "--mode", mode, "--confirm"]
        if self.revision:
            flags.extend(["--expected-revision", str(self.revision)])
        if mode != "p2p-only":
            flags.extend(["--server-base", self.relay_base])
        await self.cli(*flags)
        actual = await self.cli("project-mode", "--project-id", self.project)
        self.revision += 1
        require(
            actual["project_id"] == self.project and actual["revision"] == self.revision,
            "policy not persisted",
        )
        require(actual["deployment"]["mode"] == mode.replace("-", "_"), "wrong policy")
        if mode != "p2p-only":
            require(
                actual["deployment"]["server_base"].rstrip("/") == self.relay_base,
                "server not bound to isolated test route",
            )

    async def relay_ready(self):
        data = (await self.api("/v1/connection/report?project_id=" + self.project))["data"]
        return any(
            r["project_id"] == self.project
            and r["route"] == "shared_relay"
            and r["mode"] in {"ws", "http_drain"}
            and r["drain_requests"] > 0
            and r["failures"] == 0
            for r in data["relays"]
        )

    async def counters(self):
        data = (await self.api("/v1/connection/report?project_id=" + self.project))["data"]
        fields = (
            "recipient_board_persisted",
            "recipient_other_applied",
            "accepted_without_write",
            "permanent_rejected",
            "transient_deferred",
            "resolution_unknown",
        )
        entries = data.get("relay_inbound_evidence", [])
        return {key: sum(int(row.get(key, 0)) for row in entries) for key in fields}

    async def probe(self):
        answer = await self.tool("probe", project_id=self.project, to=self.other.fp, timeout_ms=3500)
        rows = [
            p for p in answer["probes"] if p["project_id"] == self.project and p["to"] == self.other.fp
        ]
        status = int(rows[0]["status"]) if len(rows) == 1 else 0
        self.probe_statuses.append(status)
        return status == 200
