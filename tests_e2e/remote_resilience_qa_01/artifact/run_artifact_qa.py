#!/usr/bin/env python3
"""M2 PeerPact artifact transfer resume/integrity & committed-frame receipt QA harness.

Scope:
- Single-host loopback ONLY (127.0.0.1); NO WAN, NO cross-host, NO public relays, NO AI models.
- Drives exact compiled release binaries `target/release/peerpact-node` and durable
  `target/release/peerpact-relay server` inside isolated 0700 scratch directories.
- Never prints or writes bearer tokens, control tokens, or private keys to evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import math
import os
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from blake3_ref import hash_file as blake3_hash_file  # noqa: E402
from relay_proxy import LoopbackRelayProxy  # noqa: E402

CHUNK_BYTES = 64 * 1024
PEER_BYTES_PER_SECOND = 8 * 1024 * 1024
NODE_BYTES_PER_SECOND = 16 * 1024 * 1024
RECEIVER_PULL_SLEEP_MS = 20  # artifact_transfer.rs:1079
THEORETICAL_SLEEP_CEILING_MIB_S = (CHUNK_BYTES / (RECEIVER_PULL_SLEEP_MS / 1000.0)) / (1024 * 1024)
MAX_COMMITTED_RECEIPTS_PER_PEER = 256
TWO_GIB_BYTES = 2 * 1024 * 1024 * 1024
TWO_GIB_CHUNKS = TWO_GIB_BYTES // CHUNK_BYTES
DEFAULT_PROJECT_ID = "pp-remote-qa-01-artifact"
FORBIDDEN_MARKERS = ("2f72f9d1", "wakewait", "waketrial")
MIN_FREE_GIB_DEFAULT = 1.5
GATE_MIN_FREE_GIB_2GIB = 10.0
GATE_MAX_EXTRAPOLATED_S_2GIB = 25 * 60

_BEARER_RE = re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)(\S+)")
_ENV_SECRET_RE = re.compile(
    r"(?i)((?:PEERPACT_RELAY_TOKEN|PEERPACT_CONTROL_TOKEN|GH_TOKEN|GITHUB_TOKEN)\s*[:=]\s*)(\S+)"
)
_GH_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{12,}\b")
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
_SENSITIVE_KEY_SUBSTRINGS = ("token", "secret", "private", "password", "signing_key", "authorization", "cookie")


class QaFailure(RuntimeError):
    """Error carrying a safe, redacted diagnostic label."""


def require(cond: bool, message: str) -> None:
    if not cond:
        raise QaFailure(message)


def validate_loopback_host(host: str) -> str:
    require(host == "127.0.0.1", f"non-loopback host rejected: {host!r}")
    return host


def validate_loopback_url(url: str) -> str:
    parsed = urlparse(url)
    require(parsed.scheme in {"http", "ws"}, f"unsupported scheme in {url!r}")
    require(parsed.hostname == "127.0.0.1", f"non-loopback URL rejected: {url!r}")
    require(parsed.port is not None and 1 <= parsed.port <= 65535, f"invalid port in {url!r}")
    return url


def check_safe_path(path: Path) -> None:
    low = str(path).lower()
    for marker in FORBIDDEN_MARKERS:
        require(marker not in low, f"refusing path containing forbidden marker {marker!r}")


def redact_text(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    out = _PEM_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    out = _BEARER_RE.sub(r"\1[REDACTED]", out)
    out = _ENV_SECRET_RE.sub(r"\1[REDACTED]", out)
    out = _GH_TOKEN_RE.sub("[REDACTED_GH_TOKEN]", out)
    for sec in extra_secrets:
        if sec and len(sec) >= 8:
            out = out.replace(sec, "[REDACTED]")
    out = out.replace(str(Path.home()), "<HOME>")
    out = out.replace("/home/antigravity", "<HOME>")
    return out


def redact_value(obj: Any, extra_secrets: tuple[str, ...] = ()) -> Any:
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if any(sub in kl for sub in _SENSITIVE_KEY_SUBSTRINGS) and isinstance(v, (str, bytes)):
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = redact_value(v, extra_secrets)
        return cleaned
    if isinstance(obj, list):
        return [redact_value(item, extra_secrets) for item in obj]
    if isinstance(obj, str):
        return redact_text(obj, extra_secrets)
    return obj


def binary_fingerprint(path: Path) -> dict[str, Any]:
    require(path.is_file() and not path.is_symlink(), f"missing binary: {path}")
    with path.open("rb") as handle:
        sha = hashlib.file_digest(handle, "sha256").hexdigest()
    return {
        "name": path.name,
        "size_bytes": path.stat().st_size,
        "sha256": sha,
    }


def verify_binary_unchanged(before: dict[str, Any], path: Path) -> dict[str, Any]:
    after = binary_fingerprint(path)
    require(
        after["sha256"] == before["sha256"] and after["size_bytes"] == before["size_bytes"],
        f"binary modified during run: {path.name}",
    )
    return after


def allocate_loopback_ports(count: int) -> list[int]:
    sockets: list[socket.socket] = []
    ports: list[int] = []
    try:
        for _ in range(count):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
            require(port not in {8787, 8788, 8789, 8790}, "avoided reserved default port")
            sockets.append(sock)
            ports.append(port)
    finally:
        for sock in sockets:
            sock.close()
    require(len(set(ports)) == count, "duplicate allocated port")
    return ports


def free_disk_gib(path: Path) -> float:
    usage = shutil.disk_usage(path)
    return usage.free / (1024**3)


def dir_size_bytes(path: Path) -> int:
    total = 0
    if not path.exists():
        return 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            fp = Path(root) / name
            try:
                if not fp.is_symlink():
                    total += fp.stat().st_size
            except OSError:
                pass
    return total


def parse_vm_hwm_kib(status_text: str) -> int | None:
    for line in status_text.splitlines():
        if line.startswith("VmHWM:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1])
    return None


def sample_pid_rss_hwm_kib(pid: int | None) -> int | None:
    if pid is None or pid <= 0:
        return None
    status_path = Path(f"/proc/{pid}/status")
    try:
        return parse_vm_hwm_kib(status_path.read_text(encoding="utf-8", errors="ignore"))
    except OSError:
        return None


_NONZERO_TRANS = bytes(1 if b == 0 else (254 if b == 255 else b) for b in range(256))


def write_deterministic_payload(path: Path, size_bytes: int, chunk_bytes: int = 1024 * 1024) -> dict[str, Any]:
    """Stream deterministic non-zero pseudo-random-like bytes without holding full payload in RAM."""
    require(size_bytes >= 0, "size_bytes must be non-negative")
    require(chunk_bytes >= 1024, "chunk_bytes too small")
    sha = hashlib.sha256()
    written = 0
    sub_block = 65536
    # Build incompressible, non-zero byte stream indexed solely by absolute 64 KiB block offset.
    # Avoid secret-looking ASCII patterns and all-zero sparse tricks by mapping bytes into 0x01..0xFE.
    t0 = time.monotonic()
    with path.open("wb") as handle:
        while written < size_bytes:
            target = min(chunk_bytes, size_bytes - written)
            parts: list[bytes] = []
            produced = 0
            while produced < target:
                abs_pos = written + produced
                block_idx, off = divmod(abs_pos, sub_block)
                take = min(sub_block - off, target - produced)
                raw = hashlib.shake_256(f"pp-remote-qa-01:{block_idx}".encode("ascii")).digest(sub_block)
                parts.append(raw[off : off + take].translate(_NONZERO_TRANS))
                produced += take
            chunk = b"".join(parts)
            handle.write(chunk)
            sha.update(chunk)
            written += target
        handle.flush()
        os.fsync(handle.fileno())
    return {
        "size_bytes": written,
        "sha256": sha.hexdigest(),
        "generation_elapsed_s": round(time.monotonic() - t0, 4),
    }


def sha256_file(path: Path) -> tuple[str, int]:
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    return digest, path.stat().st_size


def ro_sqlite_connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=5)
    conn.execute("PRAGMA query_only=ON")
    conn.execute("PRAGMA trusted_schema=OFF")
    return conn


def analyze_committed_receipts_raw(raw_json: str | None) -> dict[str, Any]:
    if raw_json is None:
        return {
            "present": False,
            "count": 0,
            "within_cap_256": True,
            "json_bytes": 0,
            "frame_kinds": {},
            "min_counter": None,
            "max_counter": None,
        }
    items = json.loads(raw_json)
    require(isinstance(items, list), "receipt store JSON must be a list")
    kinds: dict[str, int] = {}
    counters: list[int] = []
    for entry in items:
        kind = str(entry.get("kind", "unknown"))
        kinds[kind] = kinds.get(kind, 0) + 1
        if isinstance(entry.get("counter"), int):
            counters.append(entry["counter"])
    return {
        "present": True,
        "count": len(items),
        "within_cap_256": len(items) <= MAX_COMMITTED_RECEIPTS_PER_PEER,
        "json_bytes": len(raw_json.encode("utf-8")),
        "frame_kinds": dict(sorted(kinds.items())),
        "min_counter": min(counters) if counters else None,
        "max_counter": max(counters) if counters else None,
    }


def inspect_node_db(db_path: Path, project_id: str, peer_fp: str, expected_blob_hash: str) -> dict[str, Any]:
    wal_path = Path(str(db_path) + "-wal")
    shm_path = Path(str(db_path) + "-shm")
    receipt_key = f"inbound_commit.v1.{peer_fp.strip().lower()}"
    with closing(ro_sqlite_connect(db_path)) as conn:
        raw_receipt = conn.execute("SELECT v FROM local_device WHERE k = ?", (receipt_key,)).fetchone()
        receipts = analyze_committed_receipts_raw(raw_receipt[0] if raw_receipt else None)

        blob_rows = conn.execute(
            "SELECT hash, size_bytes, complete FROM artifact_blobs WHERE hash = ?",
            (expected_blob_hash,),
        ).fetchall()
        total_blobs = conn.execute("SELECT COUNT(*) FROM artifact_blobs").fetchone()[0]
        dup_msgs = conn.execute(
            "SELECT COUNT(*) FROM ("
            "  SELECT project_id, channel_id, msg_id, COUNT(*) AS c"
            "  FROM messages GROUP BY project_id, channel_id, msg_id HAVING c > 1"
            ")"
        ).fetchone()[0]
        total_msgs = conn.execute(
            "SELECT COUNT(*) FROM messages WHERE project_id = ?", (project_id,)
        ).fetchone()[0]
        pending_outbox = conn.execute(
            "SELECT COUNT(*) FROM outbox WHERE acked_at IS NULL AND project_id = ?",
            (project_id,),
        ).fetchone()[0]
        total_outbox = conn.execute(
            "SELECT COUNT(*) FROM outbox WHERE project_id = ?", (project_id,)
        ).fetchone()[0]
        compacted_outbox = conn.execute(
            "SELECT COUNT(*) FROM outbox WHERE project_id = ? AND acked_at IS NOT NULL AND length(frame_blob) = 0",
            (project_id,),
        ).fetchone()[0]
        page_count = conn.execute("PRAGMA page_count").fetchone()[0]
        page_size = conn.execute("PRAGMA page_size").fetchone()[0]
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        wal_autocheckpoint = conn.execute("PRAGMA wal_autocheckpoint").fetchone()[0]
        peer_pin_rows = conn.execute(
            "SELECT fingerprint, role, trust_state, length(pubkey) FROM peers WHERE project_id = ?",
            (project_id,),
        ).fetchall()

    return {
        "receipts_key_prefix": "inbound_commit.v1.<peer_fp>",
        "receipts": receipts,
        "artifact_blobs_matching": [
            {"hash": r[0], "size_bytes": r[1], "complete": r[2]} for r in blob_rows
        ],
        "artifact_blobs_total": total_blobs,
        "duplicate_messages_count": dup_msgs,
        "messages_total_project": total_msgs,
        "outbox_pending": pending_outbox,
        "outbox_total": total_outbox,
        "outbox_compacted_acked": compacted_outbox,
        "db_bytes": db_path.stat().st_size if db_path.exists() else 0,
        "wal_bytes": wal_path.stat().st_size if wal_path.exists() else 0,
        "shm_bytes": shm_path.stat().st_size if shm_path.exists() else 0,
        "page_count": page_count,
        "page_size": page_size,
        "journal_mode": journal_mode,
        "wal_autocheckpoint": wal_autocheckpoint,
        "peer_pins": [
            {"fingerprint": r[0], "role": r[1], "trust_state": r[2], "pubkey_len": r[3]}
            for r in peer_pin_rows
        ],
    }


def extrapolate_2gib(
    size_bytes: int,
    total_chunks: int,
    active_transfer_elapsed_s: float,
    downtime_s: float = 0.0,
    free_gib: float = 0.0,
) -> dict[str, Any]:
    require(size_bytes > 0 and total_chunks > 0, "invalid transfer dimensions")
    steady_s = max(0.001, active_transfer_elapsed_s - downtime_s)
    sec_per_chunk = steady_s / total_chunks
    extrap_s = sec_per_chunk * TWO_GIB_CHUNKS
    peak_disk_gib = (4.0 * TWO_GIB_BYTES + 512 * 1024 * 1024) / (1024**3)
    gate_time_ok = extrap_s <= GATE_MAX_EXTRAPOLATED_S_2GIB
    gate_disk_ok = free_gib >= GATE_MIN_FREE_GIB_2GIB
    return {
        "basis_size_bytes": size_bytes,
        "basis_chunks": total_chunks,
        "basis_steady_elapsed_s": round(steady_s, 3),
        "avg_ms_per_chunk": round(sec_per_chunk * 1000.0, 3),
        "extrapolated_2gib_chunks": TWO_GIB_CHUNKS,
        "extrapolated_2gib_seconds": round(extrap_s, 1),
        "extrapolated_2gib_minutes": round(extrap_s / 60.0, 2),
        "estimated_peak_disk_gib_single_host": round(peak_disk_gib, 2),
        "theoretical_20ms_sleep_floor_minutes_2gib": round(
            (TWO_GIB_CHUNKS * (RECEIVER_PULL_SLEEP_MS / 1000.0)) / 60.0, 2
        ),
        "gate_max_minutes": GATE_MAX_EXTRAPOLATED_S_2GIB / 60.0,
        "gate_min_free_gib": GATE_MIN_FREE_GIB_2GIB,
        "gate_time_ok": gate_time_ok,
        "gate_disk_ok": gate_disk_ok,
        "eligible_for_2gib": gate_time_ok and gate_disk_ok,
    }


def loopback_http_json(
    port: int,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    token: str | None = None,
    timeout_s: float = 30.0,
) -> tuple[int, dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout_s)
    headers: dict[str, str] = {"Host": f"127.0.0.1:{port}"}
    raw: bytes | None = None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        raw = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    try:
        conn.request(method, path, body=raw, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        parsed = json.loads(data.decode("utf-8")) if data else {}
        return resp.status, parsed
    finally:
        conn.close()


class NodeProc:
    """Manages one loopback-only peerpact-node daemon process."""

    def __init__(
        self,
        name: str,
        binary: Path,
        data_dir: Path,
        workspace_dir: Path,
        mcp_port: int,
        peer_port: int,
        metrics_port: int,
        ingress_port: int,
        control_token: str,
        relay_url: str | None = None,
        relay_token: str | None = None,
        probe_interval_s: int = 0,
    ) -> None:
        self.name = name
        self.binary = binary
        self.data_dir = data_dir
        self.workspace_dir = workspace_dir
        self.mcp_port = mcp_port
        self.peer_port = peer_port
        self.metrics_port = metrics_port
        self.ingress_port = ingress_port
        self.control_token = control_token
        self.relay_url = validate_loopback_url(relay_url) if relay_url else None
        self.relay_token = relay_token
        self.probe_interval_s = probe_interval_s
        self.fp: str | None = None
        self.proc: subprocess.Popen[bytes] | None = None
        self.log_path = data_dir / f"{name}.log"
        self._log_file: Any = None
        self.hwm_kib_samples: list[int] = []
        self.all_pids: list[int] = []

    def _base_env(self) -> dict[str, str]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.data_dir),
            "PEERPACT_PEER_BIND": "127.0.0.1",
            "PEERPACT_CONTROL_TOKEN": self.control_token,
            "PEERPACT_PROBE_INTERVAL_S": str(self.probe_interval_s),
            "PEERPACT_LOG_LEVEL": "warn",
        }
        if self.relay_url:
            env["PEERPACT_RELAY_URL"] = self.relay_url
        if self.relay_token:
            env["PEERPACT_RELAY_TOKEN"] = self.relay_token
        return env

    def _cli(self, *args: str, timeout_s: float = 30.0) -> dict[str, Any]:
        cmd = [str(self.binary), "--data-dir", str(self.data_dir), "--json", *args]
        res = subprocess.run(
            cmd,
            env=self._base_env(),
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
        if res.returncode != 0:
            raise QaFailure(f"{self.name} cli {args[0]} failed rc={res.returncode}")
        out = json.loads(res.stdout.decode("utf-8"))
        return out.get("data", out)

    def init(self) -> str:
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.data_dir, 0o700)
        self.workspace_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        data = self._cli("init", "--name", f"Lab{self.name}")
        fp = str(data["device_fp"])
        require(re.fullmatch(r"[0-9a-f]{8}", fp) is not None, f"{self.name} invalid fingerprint")
        self.fp = fp
        return fp

    def set_project_mode(self, project_id: str, mode: str, server_base: str | None = None) -> dict[str, Any]:
        require(self.proc is None or self.proc.poll() is not None, f"{self.name} must be stopped before project-mode")
        args = ["project-mode", "--project-id", project_id, "--mode", mode, "--confirm"]
        if server_base is not None:
            validate_loopback_url(server_base)
            args.extend(["--server-base", server_base])
        self._cli(*args)
        actual = self._cli("project-mode", "--project-id", project_id)
        require(actual.get("deployment", {}).get("mode") == mode.replace("-", "_"), f"{self.name} mode mismatch")
        return actual

    def start(self, timeout_s: float = 20.0) -> None:
        self._log_file = self.log_path.open("ab")
        cmd = [
            str(self.binary),
            "--data-dir",
            str(self.data_dir),
            "--mcp-port",
            str(self.mcp_port),
            "--peer-port",
            str(self.peer_port),
            "--metrics-port",
            str(self.metrics_port),
            "--tunnel-ingress-port",
            str(self.ingress_port),
            "serve",
        ]
        self.proc = subprocess.Popen(
            cmd,
            env=self._base_env(),
            stdout=self._log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        self.all_pids.append(self.proc.pid)
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise QaFailure(f"{self.name} daemon exited prematurely rc={self.proc.returncode}")
            try:
                status = self.call_tool("peerpact_status", {}, timeout_s=5.0)
                if status.get("listening") is True:
                    require(status.get("device_fp") == self.fp, f"{self.name} identity changed across restart")
                    ports = status.get("ports", {})
                    require(
                        ports.get("mcp") == f"127.0.0.1:{self.mcp_port}"
                        and ports.get("metrics") == f"127.0.0.1:{self.metrics_port}",
                        f"{self.name} non-loopback control/metrics port",
                    )
                    self.record_hwm()
                    return
            except (OSError, http.client.HTTPException, QaFailure):
                time.sleep(0.1)
        raise QaFailure(f"{self.name} failed readiness timeout")

    def record_hwm(self) -> int | None:
        pid = self.proc.pid if self.proc is not None else None
        hwm = sample_pid_rss_hwm_kib(pid)
        if hwm is not None:
            self.hwm_kib_samples.append(hwm)
        return hwm

    def peak_hwm_kib(self) -> int | None:
        self.record_hwm()
        return max(self.hwm_kib_samples) if self.hwm_kib_samples else None

    def kill_hard(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.record_hwm()
            self.proc.kill()
            self.proc.wait(timeout=10)
        self.proc = None
        if self._log_file is not None:
            self._log_file.close()
            self._log_file = None

    def stop_graceful(self, timeout_s: float = 10.0) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.record_hwm()
            self.proc.terminate()
            try:
                self.proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.proc = None
        if self._log_file is not None:
            self._log_file.close()
            self._log_file = None

    def call_tool(self, tool_name: str, args: dict[str, Any], timeout_s: float = 60.0) -> dict[str, Any]:
        status, rpc = loopback_http_json(
            self.mcp_port,
            "POST",
            "/mcp",
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": args},
            },
            token=self.control_token,
            timeout_s=timeout_s,
        )
        require(status == 200 and "result" in rpc, f"{self.name} MCP {tool_name} HTTP {status}")
        result = rpc["result"]
        text = result["content"][0]["text"]
        payload = json.loads(text)
        require(payload.get("ok") is True and not result.get("isError"), f"{self.name} {tool_name} refused: {payload.get('error', {}).get('code')}")
        return payload["data"]

    def connection_report(self, project_id: str) -> dict[str, Any]:
        status, body = loopback_http_json(
            self.mcp_port,
            "GET",
            f"/v1/connection/report?project_id={project_id}",
            token=self.control_token,
            timeout_s=15.0,
        )
        require(status == 200, f"{self.name} connection report HTTP {status}")
        return body.get("data", body)

    def db_path(self) -> Path:
        return self.data_dir / "replica.db"

    def transfer_dir(self) -> Path:
        return self.data_dir / "artifact-transfer-v1"


def start_durable_relay(
    binary: Path,
    state_dir: Path,
    port: int,
    bearer_token: str,
    log_path: Path,
) -> tuple[subprocess.Popen[bytes], Any]:
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(state_dir, 0o700)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PEERPACT_RELAY_TOKEN": bearer_token,
        "PEERPACT_LOG_LEVEL": "warn",
    }
    log_file = log_path.open("ab")
    proc = subprocess.Popen(
        [
            str(binary),
            "server",
            "--bind",
            "127.0.0.1",
            "--port",
            str(port),
            "--state-dir",
            str(state_dir),
        ],
        env=env,
        stdout=log_file,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            log_file.close()
            raise QaFailure(f"relay exited prematurely rc={proc.returncode}")
        try:
            code, body = loopback_http_json(port, "GET", "/health", timeout_s=2.0)
            if code == 200 and body.get("ok", True) is not False:
                return proc, log_file
        except (OSError, http.client.HTTPException, ValueError):
            time.sleep(0.05)
    proc.kill()
    proc.wait(timeout=5)
    log_file.close()
    raise QaFailure("relay failed readiness timeout")


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def wait_until(desc: str, predicate: Any, timeout_s: float, poll_s: float = 0.1) -> Any:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        val = predicate()
        if val:
            return val
        time.sleep(poll_s)
    raise QaFailure(f"timeout waiting for {desc} after {timeout_s:.1f}s")


def run_trial(args: argparse.Namespace) -> dict[str, Any]:
    worktree = Path(args.worktree).resolve()
    scratch_root = Path(args.scratch_root).resolve()
    evidence_dir = Path(args.evidence_dir).resolve()
    check_safe_path(scratch_root)
    check_safe_path(evidence_dir)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    scratch_root.mkdir(parents=True, exist_ok=True, mode=0o700)

    node_bin = worktree / "target" / "release" / "peerpact-node"
    relay_bin = worktree / "target" / "release" / "peerpact-relay"
    node_before = binary_fingerprint(node_bin)
    relay_before = binary_fingerprint(relay_bin)

    run_dir = scratch_root / f"run-{args.label}-{int(time.time())}"
    require(not run_dir.exists(), f"run dir already exists: {run_dir}")
    run_dir.mkdir(parents=True, mode=0o700)

    relay_token = secrets.token_hex(32)
    tok_a = secrets.token_hex(32)
    tok_b = secrets.token_hex(32)
    secret_values = (relay_token, tok_a, tok_b)

    relay_proc: subprocess.Popen[bytes] | None = None
    relay_log_file: Any = None
    relay_hwm_samples: list[int] = []
    proxy: LoopbackRelayProxy | None = None
    node_a: NodeProc | None = None
    node_b: NodeProc | None = None
    all_pids: list[int] = []
    min_free_gib = free_disk_gib(scratch_root)
    peak_scratch_bytes = 0
    started_at_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def check_watchdogs(deadline_mono: float) -> None:
        nonlocal min_free_gib, peak_scratch_bytes
        fg = free_disk_gib(scratch_root)
        min_free_gib = min(min_free_gib, fg)
        require(fg >= args.min_free_gib, f"free disk {fg:.2f} GiB fell below {args.min_free_gib:.2f} GiB")
        sz = dir_size_bytes(run_dir)
        peak_scratch_bytes = max(peak_scratch_bytes, sz)
        max_rss_kib = int(args.max_rss_gib * 1024 * 1024)
        for node in (node_a, node_b):
            if node is not None:
                hwm = node.record_hwm()
                if hwm is not None:
                    require(hwm <= max_rss_kib, f"{node.name} RSS HWM {hwm} KiB exceeded {max_rss_kib} KiB")
        if relay_proc is not None and relay_proc.poll() is None:
            hwm = sample_pid_rss_hwm_kib(relay_proc.pid)
            if hwm is not None:
                relay_hwm_samples.append(hwm)
                require(hwm <= max_rss_kib, f"relay RSS HWM {hwm} KiB exceeded {max_rss_kib} KiB")
        require(time.monotonic() <= deadline_mono, f"wall-clock cap {args.wall_timeout_s:.1f}s exceeded")

    report: dict[str, Any] = {
        "schema": "pp-remote-qa-01.artifact.v1",
        "label": args.label,
        "started_at_utc": started_at_utc,
        "scope": "single_host_loopback_synthetic",
        "release_approval": "BLOCKED",
        "not_covered": [
            "multi_machine_wan",
            "public_relay",
            "real_ai_model_calls",
            "windows_acl_dpapi",
        ],
        "config": {
            "size_bytes": args.size_bytes,
            "total_chunks_expected": max(1, math.ceil(args.size_bytes / CHUNK_BYTES)),
            "chunk_bytes": CHUNK_BYTES,
            "transport": args.transport,
            "drop_inflight_chunk": bool(args.drop_inflight_chunk),
            "interrupt_fraction": args.interrupt_fraction,
            "min_free_gib": args.min_free_gib,
            "max_rss_gib": args.max_rss_gib,
            "wall_timeout_s": args.wall_timeout_s,
            "probe_interval_s": args.probe_interval_s,
            "peer_bytes_per_second_cap": PEER_BYTES_PER_SECOND,
            "node_bytes_per_second_cap": NODE_BYTES_PER_SECOND,
            "receiver_pull_sleep_ms": RECEIVER_PULL_SLEEP_MS,
            "theoretical_sleep_ceiling_mib_s": round(THEORETICAL_SLEEP_CEILING_MIB_S, 4),
            "project_id": DEFAULT_PROJECT_ID,
        },
        "binaries_before": {
            "peerpact_node": node_before,
            "peerpact_relay": relay_before,
        },
        "status": "FAIL",
    }

    try:
        require(args.transport in {"direct", "relay"}, f"unsupported transport: {args.transport}")
        require(not (args.drop_inflight_chunk and args.transport != "relay"), "--drop-inflight-chunk requires --transport relay")
        ports = allocate_loopback_ports(9)
        relay_port = ports[0]
        a_mcp, a_peer, a_metrics, a_ing = ports[1:5]
        b_mcp, b_peer, b_metrics, b_ing = ports[5:9]

        proxy_url: str | None = None
        if args.transport == "relay":
            relay_state = run_dir / "relay-state"
            relay_log = run_dir / "relay.log"
            relay_proc, relay_log_file = start_durable_relay(
                relay_bin, relay_state, relay_port, relay_token, relay_log
            )
            all_pids.append(relay_proc.pid)
            proxy = LoopbackRelayProxy(upstream_port=relay_port)
            proxy_url = proxy.start()

        node_a = NodeProc(
            name="node_a",
            binary=node_bin,
            data_dir=run_dir / "node-a",
            workspace_dir=run_dir / "ws-a",
            mcp_port=a_mcp,
            peer_port=a_peer,
            metrics_port=a_metrics,
            ingress_port=a_ing,
            control_token=tok_a,
            relay_url=proxy_url if args.transport == "relay" else None,
            relay_token=relay_token if args.transport == "relay" else None,
            probe_interval_s=args.probe_interval_s,
        )
        node_b = NodeProc(
            name="node_b",
            binary=node_bin,
            data_dir=run_dir / "node-b",
            workspace_dir=run_dir / "ws-b",
            mcp_port=b_mcp,
            peer_port=b_peer,
            metrics_port=b_metrics,
            ingress_port=b_ing,
            control_token=tok_b,
            relay_url=proxy_url if args.transport == "relay" else None,
            relay_token=relay_token if args.transport == "relay" else None,
            probe_interval_s=args.probe_interval_s,
        )

        fp_a = node_a.init()
        fp_b = node_b.init()
        node_a.start()
        node_b.start()
        all_pids.extend(node_a.all_pids)
        all_pids.extend(node_b.all_pids)

        # Bind workspaces first so the project row exists for project-mode.
        node_a.call_tool("peerpact_workspace_bind", {"project_id": DEFAULT_PROJECT_ID, "abs_root": str(node_a.workspace_dir)})
        node_b.call_tool("peerpact_workspace_bind", {"project_id": DEFAULT_PROJECT_ID, "abs_root": str(node_b.workspace_dir)})

        # Pair with deterministic single-use bound_auth v2 (pins + establishes session immediately).
        open_args: dict[str, Any] = {
            "format": "json",
            "bound_mode": "open",
            "project_id": DEFAULT_PROJECT_ID,
            "display_name": "LabA",
        }
        reply_args: dict[str, Any] = {
            "format": "json",
            "bound_mode": "reply",
            "project_id": DEFAULT_PROJECT_ID,
            "display_name": "LabB",
            "role": "collaborator",
        }
        if args.transport == "direct":
            open_args["endpoint"] = f"127.0.0.1:{a_peer}"
            reply_args["endpoint"] = f"127.0.0.1:{b_peer}"
        else:
            assert proxy_url is not None
            open_args["relay_url"] = proxy_url
            reply_args["relay_url"] = proxy_url

        opening = node_a.call_tool("peerpact_auth_export", open_args)["content"]
        reply_args["bound_opening"] = opening
        reply = node_b.call_tool("peerpact_auth_export", reply_args)["content"]
        import_res = node_a.call_tool(
            "peerpact_auth_import",
            {
                "format": "json",
                "bound_mode": "reply",
                "project_id": DEFAULT_PROJECT_ID,
                "content": reply,
                "role": "collaborator",
            },
        )
        require(import_res.get("session_established") is True, "bound pairing did not establish session")

        # Enforce explicit project transport mode (stop -> CLI -> restart).
        node_a.stop_graceful()
        node_b.stop_graceful()
        if args.transport == "direct":
            mode_a = node_a.set_project_mode(DEFAULT_PROJECT_ID, "p2p-only")
            mode_b = node_b.set_project_mode(DEFAULT_PROJECT_ID, "p2p-only")
        else:
            mode_a = node_a.set_project_mode(DEFAULT_PROJECT_ID, "server-only", server_base=proxy_url)
            mode_b = node_b.set_project_mode(DEFAULT_PROJECT_ID, "server-only", server_base=proxy_url)
        node_a.start()
        node_b.start()

        # Re-bind workspace isn't strictly required across restart, but verify readiness & pin.
        report["pairing"] = {
            "node_a_fp": fp_a,
            "node_b_fp": fp_b,
            "mode_a": mode_a.get("deployment", {}).get("mode"),
            "mode_b": mode_b.get("deployment", {}).get("mode"),
        }

        # Generate deterministic non-zero streaming payload.
        payload_name = "payload.bin"
        src_path = node_a.workspace_dir / payload_name
        gen_info = write_deterministic_payload(src_path, args.size_bytes)
        src_blake3_py: str | None = None
        if args.size_bytes <= args.blake3_py_max_bytes:
            t_b3 = time.monotonic()
            src_blake3_py = blake3_hash_file(src_path)
            gen_info["blake3_py_elapsed_s"] = round(time.monotonic() - t_b3, 4)
        report["payload_generation"] = gen_info

        wall_deadline = time.monotonic() + args.wall_timeout_s
        check_watchdogs(wall_deadline)

        # Offer artifact on A (includes snapshot + fail-closed egress scan + BLAKE3).
        t_offer = time.monotonic()
        offer_res = node_a.call_tool(
            "peerpact_artifact_transfer",
            {
                "action": "offer",
                "project_id": DEFAULT_PROJECT_ID,
                "peer_fp": fp_b,
                "rel_path": payload_name,
            },
            timeout_s=max(120.0, args.wall_timeout_s / 3.0),
        )
        offer_elapsed_s = time.monotonic() - t_offer
        transfer_id = str(offer_res["id"])
        offer_hash = str(offer_res["hash"])
        total_chunks = int(offer_res["total_chunks"])
        interrupt_target = max(1, math.floor(total_chunks * args.interrupt_fraction))
        if src_blake3_py is not None:
            require(offer_hash == src_blake3_py, "offer BLAKE3 mismatch vs independent Python BLAKE3")

        # Wait until B sees offered.
        def b_sees_offer() -> dict[str, Any] | None:
            check_watchdogs(wall_deadline)
            res = node_b.call_tool(
                "peerpact_artifact_transfer",
                {"action": "list", "project_id": DEFAULT_PROJECT_ID},
            )
            for t in res.get("transfers", []):
                if t.get("id") == transfer_id and t.get("state") == "offered":
                    return t
            return None

        b_offered = wait_until("receiver offered state", b_sees_offer, timeout_s=60.0, poll_s=0.1)
        require(b_offered.get("hash") == offer_hash, "receiver offered hash mismatch")

        # Accept auto:true on B and run until ~60%.
        t_transfer_start = time.monotonic()
        node_b.call_tool(
            "peerpact_artifact_transfer",
            {"action": "accept", "project_id": DEFAULT_PROJECT_ID, "id": transfer_id, "auto": True},
        )

        last_watchdog = time.monotonic()

        def b_reaches_interrupt() -> dict[str, Any] | None:
            nonlocal last_watchdog
            if time.monotonic() - last_watchdog >= 0.5:
                check_watchdogs(wall_deadline)
                last_watchdog = time.monotonic()
            st = node_b.call_tool(
                "peerpact_artifact_transfer",
                {"action": "status", "project_id": DEFAULT_PROJECT_ID, "id": transfer_id},
            )
            if int(st.get("received_chunks", 0)) >= interrupt_target or st.get("state") == "complete":
                return st
            return None

        pre_status = wait_until(
            f"receiver reaching {interrupt_target}/{total_chunks} chunks",
            b_reaches_interrupt,
            timeout_s=args.wall_timeout_s,
            poll_s=0.02 if args.size_bytes <= 16 * 1024 * 1024 else 0.25,
        )
        pre_interrupt_elapsed_s = time.monotonic() - t_transfer_start
        require(pre_status.get("state") == "receiving", f"expected receiving at interrupt, got {pre_status.get('state')}")
        interrupted_chunks = int(pre_status["received_chunks"])
        require(interrupted_chunks < total_chunks, "transfer completed before interrupt could fire")

        dropped_inflight = False
        if args.drop_inflight_chunk and proxy is not None:
            proxy.arm_drop_next_data_submit()
            dropped_inflight = proxy.wait_for_drop(timeout_s=10.0)
            if not dropped_inflight:
                proxy.disarm_drop()

        # Hard kill receiver B at ~60% and verify .part exists & incomplete.
        t_kill = time.monotonic()
        node_b.kill_hard()
        b_part = node_b.transfer_dir() / f"{transfer_id}.part"
        a_part = node_a.transfer_dir() / f"{transfer_id}.part"
        require(b_part.is_file(), "receiver .part file missing after interrupt")
        b_part_size_at_interrupt = b_part.stat().st_size
        b_rec_raw = json.loads((node_b.transfer_dir() / f"{transfer_id}.json").read_text(encoding="utf-8"))
        require(b_rec_raw.get("state") == "receiving", f"persisted receiver state not receiving: {b_rec_raw.get('state')}")
        interrupted_persisted_chunks = int(b_rec_raw.get("next", -1))
        require(a_part.is_file(), "sender staging .part file missing while incomplete")

        # Restart receiver B with EXACT same state dir/identity/pin/ports.
        node_b.start()
        all_pids.append(node_b.all_pids[-1])
        t_resume = time.monotonic()
        downtime_s = t_resume - t_kill

        b_after_restart = node_b.call_tool(
            "peerpact_artifact_transfer",
            {"action": "status", "project_id": DEFAULT_PROJECT_ID, "id": transfer_id},
        )
        require(int(b_after_restart["received_chunks"]) == interrupted_persisted_chunks, "receiver cursor drifted on restart")

        # Wait for automatic resume (NO pull/resume calls!).
        last_watchdog = time.monotonic()

        def both_complete() -> tuple[dict[str, Any], dict[str, Any]] | None:
            nonlocal last_watchdog
            if time.monotonic() - last_watchdog >= 0.5:
                check_watchdogs(wall_deadline)
                last_watchdog = time.monotonic()
            sb = node_b.call_tool(
                "peerpact_artifact_transfer",
                {"action": "status", "project_id": DEFAULT_PROJECT_ID, "id": transfer_id},
            )
            sa = node_a.call_tool(
                "peerpact_artifact_transfer",
                {"action": "status", "project_id": DEFAULT_PROJECT_ID, "id": transfer_id},
            )
            if sb.get("state") == "complete" and sa.get("state") == "complete":
                return sa, sb
            return None

        sa_final, sb_final = wait_until(
            "auto-resume completion on A and B",
            both_complete,
            timeout_s=max(120.0, wall_deadline - time.monotonic()),
            poll_s=0.1 if args.size_bytes <= 16 * 1024 * 1024 else 0.5,
        )
        t_complete = time.monotonic()
        recovery_elapsed_s = t_complete - t_resume
        total_transfer_elapsed_s = t_complete - t_transfer_start
        check_watchdogs(wall_deadline)

        # Materialize on B and verify integrity.
        dest_name = "received.bin"
        t_mat = time.monotonic()
        node_b.call_tool(
            "peerpact_artifact_transfer",
            {
                "action": "materialize",
                "project_id": DEFAULT_PROJECT_ID,
                "id": transfer_id,
                "rel_path": dest_name,
            },
            timeout_s=max(120.0, args.wall_timeout_s / 3.0),
        )
        materialize_elapsed_s = time.monotonic() - t_mat
        dest_path = node_b.workspace_dir / dest_name
        require(dest_path.is_file(), "materialized file missing")
        mat_sha256, mat_size = sha256_file(dest_path)
        require(mat_size == args.size_bytes, f"materialized size mismatch: {mat_size} != {args.size_bytes}")
        require(mat_sha256 == gen_info["sha256"], "materialized SHA-256 mismatch vs source")

        mat_blake3_py: str | None = None
        if args.size_bytes <= args.blake3_py_max_bytes:
            mat_blake3_py = blake3_hash_file(dest_path)
            require(mat_blake3_py == offer_hash, "materialized BLAKE3 mismatch vs offer.hash")
            blake3_mode = "independent_python_blake3_and_node_cross_check"
        else:
            blake3_mode = "node_hash_cross_check_plus_independent_sha256"

        # Verify .part cleanup & sender workspace untouched.
        a_part_exists_after = a_part.exists()
        b_part_exists_after = b_part.exists()
        require(not a_part_exists_after, "sender .part staging file not cleaned up")
        require(not b_part_exists_after, "receiver .part file not cleaned up")
        require(src_path.is_file() and src_path.stat().st_size == args.size_bytes, "sender source file altered")

        # Inspect connection reports for exact transport path.
        conn_a = node_a.connection_report(DEFAULT_PROJECT_ID)
        conn_b = node_b.connection_report(DEFAULT_PROJECT_ID)
        path_a = next((p.get("transport_path") for p in conn_a.get("peers", []) if p.get("fingerprint") == fp_b), None)
        path_b = next((p.get("transport_path") for p in conn_b.get("peers", []) if p.get("fingerprint") == fp_a), None)

        # Sample peak scratch/disk/RSS before stopping daemons (so WAL reflects live state).
        check_watchdogs(wall_deadline)
        node_a.stop_graceful()
        node_b.stop_graceful()

        # Read-only SQLite telemetry on BOTH A and B.
        db_a = inspect_node_db(node_a.db_path(), DEFAULT_PROJECT_ID, fp_b, offer_hash)
        db_b = inspect_node_db(node_b.db_path(), DEFAULT_PROJECT_ID, fp_a, offer_hash)

        require(db_b["receipts"]["within_cap_256"], "receiver committed receipts exceeded 256 cap")
        require(db_a["receipts"]["within_cap_256"], "sender committed receipts exceeded 256 cap")
        require(
            len(db_b["artifact_blobs_matching"]) == 1 and db_b["artifact_blobs_matching"][0]["complete"] == 1,
            f"receiver artifact_blobs unexpected: {db_b['artifact_blobs_matching']}",
        )
        require(db_b["artifact_blobs_matching"][0]["hash"] == offer_hash, "DB blob hash mismatch")
        require(sb_final.get("hash") == offer_hash and sa_final.get("hash") == offer_hash, "status hash mismatch")
        require(db_a["duplicate_messages_count"] == 0 and db_b["duplicate_messages_count"] == 0, "duplicate messages found")
        require(db_a["outbox_pending"] == 0 and db_b["outbox_pending"] == 0, "stuck pending outbox rows found")

        active_s = max(0.001, total_transfer_elapsed_s - downtime_s)
        mib = args.size_bytes / (1024 * 1024)
        eff_mib_s = mib / active_s
        avg_ms_chunk = (active_s / total_chunks) * 1000.0
        pre_bytes = interrupted_chunks * CHUNK_BYTES
        pre_mib_s = (pre_bytes / (1024 * 1024)) / max(0.001, pre_interrupt_elapsed_s)
        pre_avg_ms_chunk = (max(0.001, pre_interrupt_elapsed_s) / max(1, interrupted_chunks)) * 1000.0
        peer_cap_mib_s = PEER_BYTES_PER_SECOND / (1024 * 1024)
        relay_stats = proxy.stats() if proxy is not None else None
        extrap_steady = extrapolate_2gib(pre_bytes, max(1, interrupted_chunks), pre_interrupt_elapsed_s, 0.0, min_free_gib)
        extrap_total = extrapolate_2gib(args.size_bytes, total_chunks, total_transfer_elapsed_s, downtime_s, min_free_gib)

        report["interrupt"] = {
            "target_chunks": interrupt_target,
            "observed_chunks_pre_kill": interrupted_chunks,
            "persisted_chunks_on_disk": interrupted_persisted_chunks,
            "receiver_part_bytes_at_interrupt": b_part_size_at_interrupt,
            "sender_part_existed_at_interrupt": True,
            "drop_inflight_chunk_requested": bool(args.drop_inflight_chunk),
            "drop_inflight_chunk_fired": dropped_inflight,
            "receiver_cursor_after_restart": int(b_after_restart["received_chunks"]),
        }
        report["integrity"] = {
            "source_sha256": gen_info["sha256"],
            "materialized_sha256": mat_sha256,
            "sha256_match": mat_sha256 == gen_info["sha256"],
            "blake3_verification_mode": blake3_mode,
            "source_blake3_py": src_blake3_py,
            "materialized_blake3_py": mat_blake3_py,
            "offer_hash": offer_hash,
            "receiver_status_hash": sb_final.get("hash"),
            "artifact_blob_hash": db_b["artifact_blobs_matching"][0]["hash"],
            "size_bytes_match": mat_size == args.size_bytes,
            "sender_part_cleaned": not a_part_exists_after,
            "receiver_part_cleaned": not b_part_exists_after,
            "duplicate_messages_a": db_a["duplicate_messages_count"],
            "duplicate_messages_b": db_b["duplicate_messages_count"],
            "outbox_pending_a": db_a["outbox_pending"],
            "outbox_pending_b": db_b["outbox_pending"],
            "artifact_blobs_complete_count_b": len(db_b["artifact_blobs_matching"]),
        }
        report["transport"] = {
            "configured_transport": args.transport,
            "observed_path_a": path_a,
            "observed_path_b": path_b,
            "relay_proxy_stats": relay_stats,
        }
        report["performance"] = {
            "offer_elapsed_s": round(offer_elapsed_s, 4),
            "pre_interrupt_elapsed_s": round(pre_interrupt_elapsed_s, 4),
            "pre_interrupt_mib_per_s": round(pre_mib_s, 4),
            "pre_interrupt_avg_ms_per_chunk": round(pre_avg_ms_chunk, 3),
            "interrupt_downtime_s": round(downtime_s, 4),
            "recovery_elapsed_s": round(recovery_elapsed_s, 4),
            "total_transfer_elapsed_s": round(total_transfer_elapsed_s, 4),
            "active_transfer_elapsed_s": round(active_s, 4),
            "materialize_elapsed_s": round(materialize_elapsed_s, 4),
            "effective_mib_per_s": round(eff_mib_s, 4),
            "avg_ms_per_chunk": round(avg_ms_chunk, 3),
            "pct_of_peer_cap_8mib_s": round((eff_mib_s / peer_cap_mib_s) * 100.0, 2),
            "pct_of_peer_cap_8mib_s_steady": round((pre_mib_s / peer_cap_mib_s) * 100.0, 2),
            "pct_of_20ms_sleep_ceiling": round((eff_mib_s / THEORETICAL_SLEEP_CEILING_MIB_S) * 100.0, 2),
            "pct_of_20ms_sleep_ceiling_steady": round((pre_mib_s / THEORETICAL_SLEEP_CEILING_MIB_S) * 100.0, 2),
            "peak_rss_hwm_kib": {
                "node_a": node_a.peak_hwm_kib(),
                "node_b": node_b.peak_hwm_kib(),
                "relay": max(relay_hwm_samples) if relay_hwm_samples else None,
            },
            "peak_scratch_bytes": peak_scratch_bytes,
            "min_free_disk_gib": round(min_free_gib, 3),
        }
        report["sqlite_and_receipts"] = {
            "node_a": db_a,
            "node_b": db_b,
        }
        report["extrapolation_2gib"] = extrap_steady
        report["extrapolation_2gib_including_restart"] = extrap_total
        report["status"] = "PASS"
    except Exception as exc:
        report["status"] = "FAIL"
        report["error"] = redact_text(f"{type(exc).__name__}: {exc}", secret_values)
    finally:
        if proxy is not None:
            proxy.stop()
        if node_a is not None:
            node_a.stop_graceful()
        if node_b is not None:
            node_b.stop_graceful()
        if relay_proc is not None and relay_proc.poll() is None:
            relay_proc.terminate()
            try:
                relay_proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                relay_proc.kill()
                relay_proc.wait(timeout=5)
        if relay_log_file is not None:
            relay_log_file.close()

        # Verify binaries unchanged post-run.
        try:
            node_after = verify_binary_unchanged(node_before, node_bin)
            relay_after = verify_binary_unchanged(relay_before, relay_bin)
            report["binaries_after"] = {
                "peerpact_node": node_after,
                "peerpact_relay": relay_after,
            }
            report["binaries_unchanged"] = True
        except Exception as exc:
            report["binaries_unchanged"] = False
            report["status"] = "FAIL"
            report.setdefault("error", redact_text(str(exc), secret_values))

        # Capture brief redacted log tails before deleting scratch.
        log_lines: list[str] = []
        for label_p, lp in (
            ("node_a", run_dir / "node-a" / "node_a.log"),
            ("node_b", run_dir / "node-b" / "node_b.log"),
            ("relay", run_dir / "relay.log"),
        ):
            if lp.is_file():
                try:
                    tail = lp.read_text(encoding="utf-8", errors="replace").splitlines()[-40:]
                    log_lines.append(f"=== {label_p} (last {len(tail)} lines) ===")
                    log_lines.extend(redact_text(line, secret_values) for line in tail)
                except OSError:
                    pass

        unique_pids = sorted(set(all_pids))
        leftover = [pid for pid in unique_pids if pid_alive(pid)]
        scratch_removed = False
        if not args.keep_scratch and run_dir.exists():
            shutil.rmtree(run_dir, ignore_errors=False)
            scratch_removed = not run_dir.exists()
        report["cleanup"] = {
            "children_spawned": len(unique_pids),
            "children_stopped": len(leftover) == 0,
            "leftover_pids": leftover,
            "scratch_removed": scratch_removed,
            "final_free_disk_gib": round(free_disk_gib(scratch_root), 3),
        }
        report["finished_at_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        redacted_report = redact_value(report, secret_values)
        json_out = evidence_dir / f"{args.label}.json"
        log_out = evidence_dir / f"{args.label}.log"
        json_out.write_text(json.dumps(redacted_report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        log_out.write_text("\n".join(log_lines) + "\n", encoding="utf-8")

    return redacted_report


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="PeerPact M2 artifact transfer QA harness")
    p.add_argument("--worktree", required=True)
    p.add_argument("--scratch-root", required=True)
    p.add_argument("--evidence-dir", required=True)
    p.add_argument("--label", required=True)
    p.add_argument("--size-bytes", type=int, required=True)
    p.add_argument("--transport", choices=("direct", "relay"), default="direct")
    p.add_argument("--drop-inflight-chunk", action="store_true")
    p.add_argument("--interrupt-fraction", type=float, default=0.60)
    p.add_argument("--min-free-gib", type=float, default=MIN_FREE_GIB_DEFAULT)
    p.add_argument("--max-rss-gib", type=float, default=2.0)
    p.add_argument("--wall-timeout-s", type=float, default=600.0)
    p.add_argument("--blake3-py-max-bytes", type=int, default=8 * 1024 * 1024)
    p.add_argument("--probe-interval-s", type=int, default=0)
    p.add_argument("--keep-scratch", action="store_true")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    result = run_trial(args)
    summary = {
        "label": result["label"],
        "status": result["status"],
        "error": result.get("error"),
        "transport": result.get("transport", {}).get("configured_transport"),
        "observed_path_a": result.get("transport", {}).get("observed_path_a"),
        "effective_mib_per_s": result.get("performance", {}).get("effective_mib_per_s"),
        "avg_ms_per_chunk": result.get("performance", {}).get("avg_ms_per_chunk"),
        "extrapolated_2gib_minutes": result.get("extrapolation_2gib", {}).get("extrapolated_2gib_minutes"),
        "receipts_a": result.get("sqlite_and_receipts", {}).get("node_a", {}).get("receipts", {}).get("count"),
        "receipts_b": result.get("sqlite_and_receipts", {}).get("node_b", {}).get("receipts", {}).get("count"),
        "cleanup_ok": result.get("cleanup", {}).get("children_stopped") and result.get("cleanup", {}).get("scratch_removed"),
    }
    print(json.dumps(summary, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
