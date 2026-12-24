#!/usr/bin/env python3
"""Standalone Windows exclusive replica writer-lock verification suite.

Stdlib-only (Python 3.11+). Tests all 5 PP-WIN-06 writer-lock gates against a
single peerpact-node binary inside fresh temporary directories with sanitized
environment variables, ephemeral loopback ports, strict child reaping, and
redacted JSON reporting.
"""

from __future__ import annotations

import argparse
import ctypes
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
WRITER_REFUSAL_SUBSTR = "local PeerPact replica already open"
MODE_REFUSAL_SUBSTRS = (
    "local PeerPact replica is in use",
    "configured local control port",
    "is active or could not be confirmed stopped",
)
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
HEX32_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")
DOMAIN_SID_RE = re.compile(r"S-1-5-21(?:-\d+){3,}")
LONG_HEX_TOKEN_RE = re.compile(r"(?i)(bearer\s+)[^\s\"']+")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
USERS_PATH_RE = re.compile(r"([A-Za-z]:\\+Users\\+)[^\\/\"']+", flags=re.IGNORECASE)
WINDOWS_SAFE_ENV_KEYS = frozenset(
    {
        "SYSTEMROOT",
        "WINDIR",
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "LANG",
        "LC_ALL",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "OS",
        "SYSTEMDRIVE",
        "USER",
        "USERNAME",
    }
)


def now_ms() -> int:
    return time.monotonic_ns() // 1_000_000


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def validated_system_root() -> Path:
    raw = os.environ.get("SystemRoot") or os.environ.get("WINDIR")
    if not raw:
        raise RuntimeError("SystemRoot is missing from environment")
    p = Path(raw)
    if not p.is_absolute() or not p.is_dir():
        raise RuntimeError("SystemRoot is invalid")
    return p


def system_tool(*segments: str) -> Path:
    p = validated_system_root().joinpath(*segments)
    if not p.is_file():
        raise RuntimeError(f"required system tool not found: {p.name}")
    return p


def query_current_sid_in_memory() -> str:
    """Return current user SID for in-memory comparison and redaction only."""
    whoami = system_tool("System32", "whoami.exe")
    proc = subprocess.run(
        [str(whoami), "/user", "/fo", "csv", "/nh"],
        capture_output=True,
        text=True,
        timeout=10,
        creationflags=CREATE_NO_WINDOW,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"whoami failed with rc={proc.returncode}")
    line = proc.stdout.strip().splitlines()[0].strip()
    # Format: "DOMAIN\User","S-1-5-21-..."
    parts = [p.strip().strip('"') for p in line.split('","')]
    if len(parts) < 2 or not parts[1].startswith("S-1-"):
        raise RuntimeError("unexpected whoami output format")
    return parts[1]


class Redactor:
    def __init__(self, self_sid: str, temp_roots: list[Path] | None = None, extra_paths: list[Path] | None = None) -> None:
        self.self_sid = self_sid
        self.temp_roots: list[str] = []
        self.extra_paths: list[tuple[str, str]] = []
        self.username = os.environ.get("USERNAME") or os.environ.get("USER") or ""
        self.computername = os.environ.get("COMPUTERNAME") or ""
        self.userprofile = os.environ.get("USERPROFILE") or ""
        for p in temp_roots or []:
            self.add_temp_root(p)
        for p in extra_paths or []:
            self.add_path(p, "<NODE_BIN>")

    def add_temp_root(self, path: Path) -> None:
        base_variants = (
            str(path),
            str(path.resolve()),
            str(path).replace("\\", "/"),
            str(path.resolve()).replace("\\", "/"),
        )
        for variant in base_variants:
            for expanded in (variant, variant.replace("\\", "\\\\")):
                if expanded and expanded not in self.temp_roots:
                    self.temp_roots.append(expanded)
        self.temp_roots.sort(key=len, reverse=True)

    def add_path(self, path: Path, label: str) -> None:
        for variant in (str(path), str(path).replace("\\", "/")):
            for expanded in (variant, variant.replace("\\", "\\\\")):
                pair = (expanded, label)
                if expanded and pair not in self.extra_paths:
                    self.extra_paths.append(pair)
        self.extra_paths.sort(key=lambda item: len(item[0]), reverse=True)

    def text(self, value: str | None) -> str:
        if not value:
            return ""
        out = ANSI_RE.sub("", value)
        if self.self_sid:
            out = out.replace(self.self_sid, "<SELF_SID>")
        out = DOMAIN_SID_RE.sub("<DOMAIN_SID>", out)
        for variant in self.temp_roots:
            out = re.sub(re.escape(variant), "<TEMP_ROOT>", out, flags=re.IGNORECASE)
        for variant, label in self.extra_paths:
            out = re.sub(re.escape(variant), label, out, flags=re.IGNORECASE)
        if self.userprofile:
            for variant in (self.userprofile, self.userprofile.replace("\\", "/")):
                for expanded in (variant, variant.replace("\\", "\\\\")):
                    out = re.sub(re.escape(expanded), "<USER_PROFILE>", out, flags=re.IGNORECASE)
        out = USERS_PATH_RE.sub(r"\1<USER>", out)
        if self.computername and len(self.computername) >= 2:
            out = re.sub(re.escape(self.computername), "<HOST>", out, flags=re.IGNORECASE)
        if self.username and len(self.username) >= 2:
            out = re.sub(rf"(?<![A-Za-z0-9]){re.escape(self.username)}(?![A-Za-z0-9])", "<USER>", out, flags=re.IGNORECASE)
        out = LONG_HEX_TOKEN_RE.sub(r"\1<REDACTED>", out)
        out = HEX32_RE.sub("<HEX32+>", out)
        return out

    def truncate(self, value: str | None, limit: int = 800) -> str:
        red = self.text(value).strip()
        if len(red) > limit:
            return red[:limit] + "...<truncated>"
        return red

    def sddl(self, raw: str) -> str:
        out = raw.strip().lstrip("\ufeff")
        if self.self_sid:
            out = out.replace(self.self_sid, "<SELF_SID>")
        out = DOMAIN_SID_RE.sub("<DOMAIN_SID>", out)
        return out


def sanitized_env(root: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        if k.upper() in WINDOWS_SAFE_ENV_KEYS:
            env[k] = v
    home = root / "home"
    tmp = root / "tmp"
    home.mkdir(parents=True, exist_ok=True)
    tmp.mkdir(parents=True, exist_ok=True)
    env["HOME"] = str(home)
    env["USERPROFILE"] = str(home)
    env["APPDATA"] = str(home / "AppData" / "Roaming")
    env["LOCALAPPDATA"] = str(home / "AppData" / "Local")
    env["XDG_CONFIG_HOME"] = str(home / ".config")
    env["TEMP"] = str(tmp)
    env["TMP"] = str(tmp)
    env["TMPDIR"] = str(tmp)
    env["PEERPACT_COLDSTART"] = "off"
    env["PEERPACT_UPDATE_OFFLINE"] = "1"
    env["PEERPACT_PEER_BIND"] = "127.0.0.1"
    env["PEERPACT_PROBE_INTERVAL_S"] = "0"
    env["PEERPACT_AUTO_START"] = "0"
    env["PEERPACT_AUTO_MESH"] = "0"
    env["PEERPACT_TUNNEL_AUTO_RESTORE"] = "0"
    env["PEERPACT_DIRECT_WAKE_ENABLED"] = "0"
    env["NO_PROXY"] = "127.0.0.1,localhost,::1"
    env["RUST_LOG"] = "error"
    return env


@dataclass(frozen=True)
class PortSet:
    mcp: int
    peer: int
    metrics: int
    tunnel_ingress: int

    def as_list(self) -> list[int]:
        return [self.mcp, self.peer, self.metrics, self.tunnel_ingress]

    def cli_args(self) -> list[str]:
        return [
            "--mcp-port",
            str(self.mcp),
            "--peer-port",
            str(self.peer),
            "--metrics-port",
            str(self.metrics),
            "--tunnel-ingress-port",
            str(self.tunnel_ingress),
        ]


def reserve_port_sets(count: int) -> list[PortSet]:
    sockets: list[socket.socket] = []
    ports: list[int] = []
    try:
        for _ in range(count * 4):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            sockets.append(s)
    finally:
        for s in sockets:
            s.close()
    return [PortSet(*ports[i * 4 : (i + 1) * 4]) for i in range(count)]


class ChildTracker:
    """Tracks every spawned child Popen and guarantees strict reaping."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._children: list[subprocess.Popen[Any]] = []
        self.reaped_count = 0
        self.spawned_count = 0

    def spawn(self, args: list[str], *, env: dict[str, str], stdin: Any = subprocess.DEVNULL, stdout: Any = subprocess.PIPE, stderr: Any = subprocess.PIPE, text: bool = True) -> subprocess.Popen[Any]:
        proc = subprocess.Popen(
            args,
            env=env,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            text=text,
            encoding="utf-8" if text else None,
            errors="replace" if text else None,
            creationflags=CREATE_NO_WINDOW,
        )
        with self._lock:
            self._children.append(proc)
            self.spawned_count += 1
        return proc

    @staticmethod
    def stop_one(proc: subprocess.Popen[Any], *, hard: bool = False, timeout_s: float = 5.0) -> tuple[bool, int | None, int]:
        t0 = now_ms()
        if proc.poll() is None:
            if hard:
                proc.kill()
            else:
                proc.terminate()
            try:
                proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)
        else:
            proc.wait(timeout=1.0)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        return (proc.poll() is not None, proc.returncode, now_ms() - t0)

    def reap_all(self) -> tuple[int, list[int]]:
        with self._lock:
            pending = list(self._children)
        survivors: list[int] = []
        for proc in pending:
            if proc.poll() is None:
                ok, _, _ = self.stop_one(proc, hard=True, timeout_s=3.0)
                if not ok:
                    survivors.append(proc.pid)
            else:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
            if proc.poll() is not None:
                self.reaped_count += 1
        return (len(survivors), survivors)


def run_cli(
    tracker: ChildTracker,
    node_bin: Path,
    env: dict[str, str],
    args: list[str],
    *,
    timeout_s: float = 45.0,
    stdin_data: str | None = None,
) -> dict[str, Any]:
    t0 = now_ms()
    proc = tracker.spawn(
        [str(node_bin), *args],
        env=env,
        stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    timed_out = False
    stdout = ""
    stderr = ""
    try:
        stdout, stderr = proc.communicate(input=stdin_data, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        stdout, stderr = proc.communicate(timeout=5.0)
    return {
        "rc": proc.returncode,
        "timed_out": timed_out,
        "elapsed_ms": now_ms() - t0,
        "stdout": stdout or "",
        "stderr": stderr or "",
    }


def tcp_accepts_once(port: int, timeout_s: float = 0.08) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setblocking(False)
    try:
        err = s.connect_ex(("127.0.0.1", port))
        if err == 0:
            return True
        # WSAEWOULDBLOCK=10035, WSAEINPROGRESS=10036, WSAEINVAL=10022
        _, writable, exceptional = select.select([], [s], [s], timeout_s)
        if writable and not exceptional:
            so_err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            return so_err == 0
        return False
    except OSError:
        return False
    finally:
        s.close()


def probe_any_port_listening(ports: list[int], wait_s: float = 0.06) -> list[int]:
    sockets: list[tuple[int, socket.socket]] = []
    accepted: list[int] = []
    try:
        for port in ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setblocking(False)
            try:
                err = s.connect_ex(("127.0.0.1", port))
            except OSError:
                s.close()
                continue
            if err == 0:
                accepted.append(port)
                s.close()
            else:
                sockets.append((port, s))
        if sockets:
            sock_objs = [s for _, s in sockets]
            _, writable, _ = select.select([], sock_objs, sock_objs, wait_s)
            writable_set = set(writable)
            for port, s in sockets:
                if s in writable_set:
                    try:
                        if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                            accepted.append(port)
                    except OSError:
                        pass
    finally:
        for _, s in sockets:
            s.close()
    return sorted(set(accepted))


def parse_json_safe(text: str) -> Any | None:
    try:
        return json.loads(text)
    except Exception:
        return None


def extract_device_fp(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    if payload.get("ok") is not True:
        return None
    data = payload.get("data")
    if not isinstance(data, dict):
        return None
    for key in ("device_fp", "fingerprint"):
        val = data.get(key)
        if isinstance(val, str) and len(val) >= 8:
            return val
    ident = data.get("identity")
    if isinstance(ident, dict):
        val = ident.get("fingerprint") or ident.get("device_fp")
        if isinstance(val, str) and len(val) >= 8:
            return val
    return None


def status_call(
    tracker: ChildTracker,
    node_bin: Path,
    env: dict[str, str],
    data_dir: Path,
    mcp_port: int,
    timeout_s: float = 20.0,
) -> dict[str, Any]:
    res = run_cli(
        tracker,
        node_bin,
        env,
        ["--data-dir", str(data_dir), "--mcp-port", str(mcp_port), "--json", "status"],
        timeout_s=timeout_s,
    )
    parsed = parse_json_safe(res["stdout"])
    res["parsed"] = parsed
    res["ok"] = isinstance(parsed, dict) and parsed.get("ok") is True and res["rc"] == 0
    res["device_fp"] = extract_device_fp(parsed)
    return res


def start_daemon_and_wait_ready(
    tracker: ChildTracker,
    node_bin: Path,
    env: dict[str, str],
    data_dir: Path,
    ports: PortSet,
    redactor: Redactor,
    *,
    timeout_s: float = 45.0,
) -> tuple[subprocess.Popen[Any] | None, dict[str, Any]]:
    t0 = now_ms()
    proc = tracker.spawn(
        [str(node_bin), "--data-dir", str(data_dir), *ports.cli_args(), "serve"],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + timeout_s
    listening = False
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            out, err = proc.communicate(timeout=2.0)
            return (
                None,
                {
                    "ready": False,
                    "exited_early": True,
                    "rc": rc,
                    "elapsed_ms": now_ms() - t0,
                    "stdout": redactor.truncate(out),
                    "stderr": redactor.truncate(err),
                },
            )
        if tcp_accepts_once(ports.mcp, timeout_s=0.15):
            listening = True
            break
        time.sleep(0.1)

    if not listening:
        _, rc, _ = ChildTracker.stop_one(proc, hard=True)
        return (
            None,
            {
                "ready": False,
                "exited_early": False,
                "timed_out": True,
                "rc": rc,
                "elapsed_ms": now_ms() - t0,
            },
        )

    st = status_call(tracker, node_bin, env, data_dir, ports.mcp, timeout_s=15.0)
    if not st["ok"] or not st["device_fp"]:
        _, _, _ = ChildTracker.stop_one(proc, hard=True)
        return (
            None,
            {
                "ready": False,
                "listening": True,
                "status_ok": st["ok"],
                "status_rc": st["rc"],
                "elapsed_ms": now_ms() - t0,
                "status_stdout": redactor.truncate(st["stdout"]),
                "status_stderr": redactor.truncate(st["stderr"]),
            },
        )

    return (
        proc,
        {
            "ready": True,
            "pid": proc.pid,
            "elapsed_ms": now_ms() - t0,
            "device_fp": st["device_fp"],
            "status_elapsed_ms": st["elapsed_ms"],
        },
    )


def run_conflicting_subcommand(
    tracker: ChildTracker,
    node_bin: Path,
    env: dict[str, str],
    data_dir: Path,
    ports: PortSet,
    subcommand: str,
    redactor: Redactor,
    *,
    timeout_s: float = 45.0,
) -> dict[str, Any]:
    t0 = now_ms()
    proc = tracker.spawn(
        [
            str(node_bin),
            "--data-dir",
            str(data_dir),
            *ports.cli_args(),
            "--json",
            subcommand,
        ],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + timeout_s
    listened_ports: set[int] = set()
    timed_out = False
    while True:
        if proc.poll() is not None:
            break
        hit = probe_any_port_listening(ports.as_list(), wait_s=0.05)
        if hit:
            listened_ports.update(hit)
            if subcommand == "serve":
                # Baseline accepted dual serve — don't hang for 45s after proving it listened.
                time.sleep(0.2)
                break
        if time.monotonic() >= deadline:
            timed_out = True
            break
        time.sleep(0.05)

    # Also do one final check if still alive right before kill.
    if proc.poll() is None:
        listened_ports.update(probe_any_port_listening(ports.as_list(), wait_s=0.1))
        still_running = True
        proc.kill()
        out, err = proc.communicate(timeout=5.0)
    else:
        still_running = False
        out, err = proc.communicate(timeout=5.0)

    combined = f"{out or ''}\n{err or ''}"
    saw_expected_msg = WRITER_REFUSAL_SUBSTR in combined
    passed = (
        not still_running
        and not timed_out
        and proc.returncode != 0
        and saw_expected_msg
        and len(listened_ports) == 0
    )
    return {
        "subcommand": subcommand,
        "pass": passed,
        "rc": proc.returncode,
        "still_running_before_kill": still_running,
        "timed_out": timed_out,
        "elapsed_ms": now_ms() - t0,
        "saw_writer_refusal_message": saw_expected_msg,
        "ports_2_listened": sorted(listened_ports),
        "stdout": redactor.truncate(out),
        "stderr": redactor.truncate(err),
    }


def alias_matches(alias: str, sid: str) -> bool:
    parts = sid.split("-")
    if alias == "SY":
        return sid == "S-1-5-18"
    if alias == "LS":
        return sid == "S-1-5-19"
    if alias == "NS":
        return sid == "S-1-5-20"
    if alias in ("LA", "LG"):
        want_rid = "500" if alias == "LA" else "501"
        return (
            len(parts) == 8
            and parts[0:4] == ["S", "1", "5", "21"]
            and all(p.isdigit() for p in parts[4:7])
            and parts[7] == want_rid
        )
    return False


def verify_sddl_owner_only(dacl_sddl: str, expected_sid: str, is_dir: bool) -> bool:
    sddl = dacl_sddl.strip().strip("\ufeff\x00\r\n ")
    if not sddl.startswith("D:"):
        return False
    rest = sddl[2:]
    idx = rest.find("(")
    if idx < 0:
        return False
    if rest[:idx] != "PAI":
        return False
    cursor = rest[idx:]
    aces: list[str] = []
    while cursor.startswith("("):
        end = cursor.find(")")
        if end < 0:
            return False
        aces.append(cursor[1:end])
        cursor = cursor[end + 1 :]
    if cursor or len(aces) != 1:
        return False
    fields = aces[0].split(";")
    if len(fields) != 6 or fields[0] != "A" or fields[3] != "" or fields[4] != "":
        return False
    flags_ok = fields[1] in ("OICI", "CIOI") if is_dir else fields[1] == ""
    rights_ok = fields[2] == "FA" or fields[2].lower() == "0x1f01ff"
    principal_ok = fields[5] == expected_sid or alias_matches(fields[5], expected_sid)
    return flags_ok and rights_ok and principal_ok


def check_no_reparse_ancestors(path: Path) -> tuple[bool, list[str]]:
    abs_path = path.resolve() if not path.is_absolute() else path
    bad: list[str] = []
    cur = Path(abs_path.anchor)
    parts = abs_path.parts[1:]
    candidates = [cur]
    for part in parts:
        cur = cur / part
        candidates.append(cur)
    for cand in candidates:
        try:
            st = os.lstat(cand)
        except FileNotFoundError:
            continue
        attrs = getattr(st, "st_file_attributes", 0)
        if os.path.islink(cand) or (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0:
            bad.append(cand.name or str(cand.anchor))
    return (len(bad) == 0, bad)


def inspect_acl_and_links(path: Path, self_sid: str, is_dir: bool, redactor: Redactor) -> dict[str, Any]:
    ps = system_tool("System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    modules_dir = ps.parent / "Modules"
    env = os.environ.copy()
    env["PSModulePath"] = str(modules_dir)
    path_hex = str(path).encode("utf-8").hex()
    script = (
        "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';"
        "$h=[Console]::In.ReadToEnd().Trim();"
        "$b=New-Object byte[] ($h.Length/2);"
        "for($i=0;$i -lt $b.Length;$i++){$b[$i]=[Convert]::ToByte($h.Substring($i*2,2),16)};"
        "$p=[System.Text.Encoding]::UTF8.GetString($b);"
        "$acl=Get-Acl -LiteralPath $p;"
        "$owner=$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value;"
        "$dacl=$acl.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access);"
        "[Console]::Out.Write($owner + [char]10 + $dacl)"
    )
    proc = subprocess.run(
        [str(ps), "-NoProfile", "-NonInteractive", "-Command", script],
        input=path_hex,
        capture_output=True,
        text=True,
        env=env,
        timeout=20,
        creationflags=CREATE_NO_WINDOW,
        check=False,
    )
    if proc.returncode != 0:
        return {
            "exists": path.exists(),
            "pass": False,
            "error": f"Get-Acl failed rc={proc.returncode}: {redactor.truncate(proc.stderr)}",
        }
    lines = [ln.strip() for ln in proc.stdout.lstrip("\ufeff").splitlines() if ln.strip()]
    if len(lines) != 2:
        return {"exists": True, "pass": False, "error": f"unexpected Get-Acl line count: {len(lines)}"}
    owner_sid, dacl_sddl = lines
    owner_ok = owner_sid == self_sid
    sddl_ok = verify_sddl_owner_only(dacl_sddl, self_sid, is_dir)
    no_reparse, bad_reparse = check_no_reparse_ancestors(path)
    hardlink_count: int | None = None
    hardlink_ok = True
    if not is_dir:
        fsutil = system_tool("System32", "fsutil.exe")
        fs_proc = subprocess.run(
            [str(fsutil), "hardlink", "list", str(path)],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )
        if fs_proc.returncode != 0:
            hardlink_ok = False
        else:
            hl_lines = [ln.strip() for ln in fs_proc.stdout.splitlines() if ln.strip()]
            hardlink_count = len(hl_lines)
            hardlink_ok = hardlink_count == 1
    passed = owner_ok and sddl_ok and no_reparse and hardlink_ok
    return {
        "exists": True,
        "is_dir": is_dir,
        "pass": passed,
        "owner_matches_self": owner_ok,
        "dacl_sddl_redacted": redactor.sddl(dacl_sddl),
        "dacl_owner_only_ok": sddl_ok,
        "no_reparse_point": no_reparse,
        "reparse_bad_components": bad_reparse,
        "hardlink_count": hardlink_count,
        "hardlink_single_ok": hardlink_ok,
    }


def cleanup_temp_dir(td: tempfile.TemporaryDirectory[str]) -> tuple[bool, str]:
    last_err = ""
    for _ in range(10):
        try:
            td.cleanup()
            return (True, "")
        except PermissionError as exc:
            last_err = f"PermissionError: {exc.filename or '<file>'}"
            time.sleep(0.25)
        except OSError as exc:
            last_err = f"OSError({exc.errno}): {type(exc).__name__}"
            time.sleep(0.25)
    # Fallback check if path already gone
    return (not Path(td.name).exists(), last_err)


def run_mcp_stdio_connect_check(
    tracker: ChildTracker,
    node_bin: Path,
    env: dict[str, str],
    data_dir: Path,
    mcp_port: int,
    expected_fp: str,
    redactor: Redactor,
) -> dict[str, Any]:
    url = f"http://127.0.0.1:{mcp_port}/mcp"
    t0 = now_ms()
    proc = tracker.spawn(
        [
            str(node_bin),
            "--data-dir",
            str(data_dir),
            "--mcp-port",
            str(mcp_port),
            "mcp-stdio",
            "--connect",
            url,
        ],
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "pp-wlock-e2e", "version": "1.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "peerpact_status", "arguments": {}},
        },
    ]
    payload = "\n".join(json.dumps(r) for r in requests) + "\n"
    timed_out = False
    stdout = ""
    stderr = ""
    try:
        stdout, stderr = proc.communicate(input=payload, timeout=25.0)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        stdout, stderr = proc.communicate(timeout=5.0)

    responses: dict[Any, Any] = {}
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        obj = parse_json_safe(line)
        if isinstance(obj, dict) and "id" in obj:
            responses[obj["id"]] = obj

    init_ok = isinstance(responses.get(1), dict) and "result" in responses[1] and "error" not in responses[1]
    call_resp = responses.get(2)
    live_fp: str | None = None
    call_ok = False
    if isinstance(call_resp, dict) and "result" in call_resp and "error" not in call_resp:
        result_obj = call_resp["result"]
        if isinstance(result_obj, dict):
            # Standard MCP content[0].text JSON wrapper
            content = result_obj.get("content")
            if isinstance(content, list) and content and isinstance(content[0], dict):
                inner = parse_json_safe(content[0].get("text", ""))
                live_fp = extract_device_fp(inner)
                call_ok = isinstance(inner, dict) and inner.get("ok") is True
            if live_fp is None:
                live_fp = extract_device_fp(result_obj.get("structuredContent")) or extract_device_fp(result_obj)
                if live_fp is not None:
                    call_ok = True

    fp_matches = live_fp == expected_fp
    passed = (
        not timed_out
        and proc.returncode == 0
        and init_ok
        and call_ok
        and fp_matches
    )
    return {
        "pass": passed,
        "rc": proc.returncode,
        "timed_out": timed_out,
        "elapsed_ms": now_ms() - t0,
        "init_ok": init_ok,
        "tools_call_ok": call_ok,
        "device_fp_matches": fp_matches,
        "device_fp": live_fp,
        "response_ids": sorted(str(k) for k in responses.keys()),
        "stderr": redactor.truncate(stderr),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="PP-WIN-06 Windows exclusive writer-lock suite")
    parser.add_argument("--node-bin", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--report-out", required=True, type=Path)
    args = parser.parse_args()

    node_bin = args.node_bin.resolve()
    if not node_bin.is_file():
        print(f"error: node binary not found: {node_bin}", file=sys.stderr)
        return 2

    node_sha256 = sha256_file(node_bin)
    node_bytes = node_bin.stat().st_size
    self_sid = query_current_sid_in_memory()
    redactor = Redactor(self_sid, extra_paths=[node_bin])
    tracker = ChildTracker()

    suite_t0 = now_ms()
    gates: dict[str, Any] = {}
    td = tempfile.TemporaryDirectory(prefix="pp-wlock-")
    root = Path(td.name)
    redactor.add_temp_root(root)
    env = sanitized_env(root)

    dir_primary = root / "primary"
    dir_secondary = root / "secondary"
    dir_acl_neg = root / "acl-neg"
    dir_link_neg = root / "link-neg"
    ports_1, ports_2, ports_3, ports_4, ports_acl, ports_link = reserve_port_sets(6)

    daemon1: subprocess.Popen[Any] | None = None
    daemon2: subprocess.Popen[Any] | None = None
    cleanup_ok = False
    cleanup_err = ""
    survivors_count = 0
    survivor_pids: list[int] = []
    acl_restore_paths: list[Path] = []
    icacls = system_tool("System32", "icacls.exe")

    try:
        # Gate A: dual_daemon_same_dir_refused
        daemon1, d1_start = start_daemon_and_wait_ready(
            tracker, node_bin, env, dir_primary, ports_1, redactor, timeout_s=45.0
        )
        if daemon1 is None:
            gates["dual_daemon_same_dir_refused"] = {"pass": False, "reason": "daemon1_failed_to_start", "daemon1_start": d1_start}
            gates["distinct_data_dirs_parallel"] = {"pass": False, "reason": "skipped_daemon1_failed"}
            gates["stop_and_crash_reopen_same_dir"] = {"pass": False, "reason": "skipped_daemon1_failed"}
            gates["live_readers_and_mcp_connect_allowed"] = {"pass": False, "reason": "skipped_daemon1_failed"}
        else:
            fp1 = d1_start["device_fp"]
            conflicts = []
            for sub in ("serve", "init", "mcp-stdio"):
                c = run_conflicting_subcommand(
                    tracker, node_bin, env, dir_primary, ports_2, sub, redactor, timeout_s=45.0
                )
                conflicts.append(c)
            d1_alive_after = daemon1.poll() is None
            d1_status_after = status_call(tracker, node_bin, env, dir_primary, ports_1.mcp)
            d1_healthy_after = (
                d1_alive_after
                and d1_status_after["ok"]
                and d1_status_after["device_fp"] == fp1
            )
            gate_a_pass = all(c["pass"] for c in conflicts) and d1_healthy_after
            gates["dual_daemon_same_dir_refused"] = {
                "pass": gate_a_pass,
                "daemon1_start": d1_start,
                "conflicts": conflicts,
                "daemon1_alive_after": d1_alive_after,
                "daemon1_status_ok_after": d1_status_after["ok"],
                "daemon1_fp_unchanged": d1_status_after["device_fp"] == fp1,
                "writer_lock_present_after_start": (dir_primary / "peerpact.replica-writer.lock").is_file(),
                "mode_lock_present_after_start": (dir_primary / "peerpact.replica-mode.lock").is_file(),
            }

            # Gate D (run while Daemon 1 is alive with its original lock): live_readers_and_mcp_connect_allowed
            st_live = status_call(tracker, node_bin, env, dir_primary, ports_1.mcp)
            pm_show = run_cli(
                tracker,
                node_bin,
                env,
                ["--data-dir", str(dir_primary), "--json", "project-mode", "--project-id", "default"],
                timeout_s=30.0,
            )
            pm_show_comb = f"{pm_show['stdout']}\n{pm_show['stderr']}"
            pm_show_lock_refused = (
                WRITER_REFUSAL_SUBSTR in pm_show_comb
                or "local PeerPact replica is in use" in pm_show_comb
            )
            pm_show_unknown_proj = "does not exist in this local replica" in pm_show_comb
            pm_show_ok = (pm_show["rc"] == 0 and not pm_show_lock_refused) or (
                pm_show["rc"] != 0 and pm_show_unknown_proj and not pm_show_lock_refused
            )
            pm_show_outcome = (
                "ok_read"
                if pm_show["rc"] == 0 and not pm_show_lock_refused
                else ("unknown_project_not_lock_refused" if pm_show_unknown_proj and not pm_show_lock_refused else "unexpected_failure")
            )

            mcp_connect = run_mcp_stdio_connect_check(
                tracker, node_bin, env, dir_primary, ports_1.mcp, fp1, redactor
            )

            pm_mut = run_cli(
                tracker,
                node_bin,
                env,
                [
                    "--data-dir",
                    str(dir_primary),
                    "--mcp-port",
                    str(ports_1.mcp),
                    "--json",
                    "project-mode",
                    "--project-id",
                    "default",
                    "--mode",
                    "p2p-only",
                    "--confirm",
                ],
                timeout_s=30.0,
            )
            pm_mut_comb = f"{pm_mut['stdout']}\n{pm_mut['stderr']}"
            pm_mut_refused_properly = (
                not pm_mut["timed_out"]
                and pm_mut["rc"] != 0
                and any(sub in pm_mut_comb for sub in MODE_REFUSAL_SUBSTRS)
            )
            d1_alive_post_d = daemon1.poll() is None
            gates["live_readers_and_mcp_connect_allowed"] = {
                "pass": (
                    st_live["ok"]
                    and st_live["device_fp"] == fp1
                    and pm_show_ok
                    and mcp_connect["pass"]
                    and pm_mut_refused_properly
                    and d1_alive_post_d
                ),
                "status_live": {
                    "ok": st_live["ok"],
                    "rc": st_live["rc"],
                    "elapsed_ms": st_live["elapsed_ms"],
                    "fp_matches": st_live["device_fp"] == fp1,
                },
                "project_mode_show": {
                    "pass": pm_show_ok,
                    "rc": pm_show["rc"],
                    "elapsed_ms": pm_show["elapsed_ms"],
                    "outcome": pm_show_outcome,
                    "lock_refused": pm_show_lock_refused,
                    "stdout": redactor.truncate(pm_show["stdout"]),
                    "stderr": redactor.truncate(pm_show["stderr"]),
                },
                "mcp_stdio_connect": mcp_connect,
                "project_mode_mutate_negative": {
                    "pass": pm_mut_refused_properly,
                    "rc": pm_mut["rc"],
                    "timed_out": pm_mut["timed_out"],
                    "elapsed_ms": pm_mut["elapsed_ms"],
                    "stdout": redactor.truncate(pm_mut["stdout"]),
                    "stderr": redactor.truncate(pm_mut["stderr"]),
                },
                "daemon1_alive_after": d1_alive_post_d,
            }

            # Gate B: distinct_data_dirs_parallel
            daemon2, d2_start = start_daemon_and_wait_ready(
                tracker, node_bin, env, dir_secondary, ports_2, redactor, timeout_s=45.0
            )
            if daemon2 is None:
                gates["distinct_data_dirs_parallel"] = {"pass": False, "daemon2_start": d2_start}
            else:
                fp2 = d2_start["device_fp"]
                st1_par = status_call(tracker, node_bin, env, dir_primary, ports_1.mcp)
                st2_par = status_call(tracker, node_bin, env, dir_secondary, ports_2.mcp)
                both_alive = daemon1.poll() is None and daemon2.poll() is None
                distinct_fps = bool(fp1 and fp2 and fp1 != fp2)
                gates["distinct_data_dirs_parallel"] = {
                    "pass": both_alive and st1_par["ok"] and st2_par["ok"] and distinct_fps,
                    "daemon1_ok": st1_par["ok"],
                    "daemon2_ok": st2_par["ok"],
                    "daemon2_start": d2_start,
                    "distinct_device_fps": distinct_fps,
                    "both_alive_concurrently": both_alive,
                }
                ChildTracker.stop_one(daemon2, hard=False)
                daemon2 = None

            # Gate C: stop_and_crash_reopen_same_dir
            had_writer_lock = (dir_primary / "peerpact.replica-writer.lock").is_file()
            had_mode_lock = (dir_primary / "peerpact.replica-mode.lock").is_file()
            stop1_ok, stop1_rc, stop1_ms = ChildTracker.stop_one(daemon1, hard=False, timeout_s=5.0)
            daemon1 = None
            lock_kept_after_term = (
                (not had_writer_lock or (dir_primary / "peerpact.replica-writer.lock").is_file())
                and (not had_mode_lock or (dir_primary / "peerpact.replica-mode.lock").is_file())
            )
            daemon1_r1, r1_start = start_daemon_and_wait_ready(
                tracker, node_bin, env, dir_primary, ports_3, redactor, timeout_s=45.0
            )
            r1_ok = daemon1_r1 is not None and r1_start.get("device_fp") == fp1
            kill_ok = False
            kill_rc: int | None = None
            kill_ms = 0
            lock_kept_after_kill = False
            r2_start: dict[str, Any] = {"ready": False, "skipped": True}
            r2_ok = False
            if daemon1_r1 is not None:
                kill_ok, kill_rc, kill_ms = ChildTracker.stop_one(daemon1_r1, hard=True, timeout_s=5.0)
                daemon1_r1 = None
                lock_kept_after_kill = (
                    (not had_writer_lock or (dir_primary / "peerpact.replica-writer.lock").is_file())
                    and (not had_mode_lock or (dir_primary / "peerpact.replica-mode.lock").is_file())
                )
                daemon1_r2, r2_start = start_daemon_and_wait_ready(
                    tracker, node_bin, env, dir_primary, ports_4, redactor, timeout_s=45.0
                )
                r2_ok = daemon1_r2 is not None and r2_start.get("device_fp") == fp1
                if daemon1_r2 is not None:
                    ChildTracker.stop_one(daemon1_r2, hard=False, timeout_s=5.0)
                    daemon1_r2 = None
            gates["stop_and_crash_reopen_same_dir"] = {
                "pass": stop1_ok and r1_ok and kill_ok and r2_ok and lock_kept_after_term and lock_kept_after_kill,
                "windows_terminate_note": "Popen.terminate() invokes TerminateProcess on Windows; serve binds tokio::signal::ctrl_c() only. Both restarts leave lock files untouched.",
                "graceful_terminate": {
                    "stopped": stop1_ok,
                    "rc": stop1_rc,
                    "stop_elapsed_ms": stop1_ms,
                    "lock_files_retained": lock_kept_after_term,
                    "restart": r1_start,
                    "fp_identical": r1_start.get("device_fp") == fp1,
                },
                "hard_kill_crash": {
                    "stopped": kill_ok,
                    "rc": kill_rc,
                    "stop_elapsed_ms": kill_ms,
                    "lock_files_retained": lock_kept_after_kill,
                    "restart": r2_start,
                    "fp_identical": r2_start.get("device_fp") == fp1,
                },
            }

        # Gate E: acl_and_dpapi_not_weakened
        acl_inspections: dict[str, Any] = {}
        if dir_primary.is_dir():
            acl_inspections["dir_primary"] = inspect_acl_and_links(dir_primary, self_sid, True, redactor)
            mode_lock = dir_primary / "peerpact.replica-mode.lock"
            writer_lock = dir_primary / "peerpact.replica-writer.lock"
            if mode_lock.is_file():
                acl_inspections["peerpact.replica-mode.lock"] = inspect_acl_and_links(mode_lock, self_sid, False, redactor)
            else:
                acl_inspections["peerpact.replica-mode.lock"] = {"exists": False, "pass": False}
            if writer_lock.is_file():
                acl_inspections["peerpact.replica-writer.lock"] = inspect_acl_and_links(writer_lock, self_sid, False, redactor)
            else:
                acl_inspections["peerpact.replica-writer.lock"] = {"exists": False, "note": "absent_on_baseline_or_before_writer_lock"}
        inspect_ok = (
            bool(acl_inspections)
            and acl_inspections.get("dir_primary", {}).get("pass") is True
            and acl_inspections.get("peerpact.replica-mode.lock", {}).get("pass") is True
            and (
                not (dir_primary / "peerpact.replica-writer.lock").is_file()
                or acl_inspections.get("peerpact.replica-writer.lock", {}).get("pass") is True
            )
        )

        # ACL negative: grant *S-1-1-0:R to lock file, verify init and serve fail closed
        acl_neg_init = run_cli(
            tracker, node_bin, env, ["--data-dir", str(dir_acl_neg), "--json", "init", "--name", "aclneg"], timeout_s=45.0
        )
        acl_neg_res: dict[str, Any] = {"setup_rc": acl_neg_init["rc"], "setup_elapsed_ms": acl_neg_init["elapsed_ms"]}
        if acl_neg_init["rc"] == 0:
            target_lock = dir_acl_neg / "peerpact.replica-writer.lock"
            if not target_lock.is_file():
                target_lock = dir_acl_neg / "peerpact.replica-mode.lock"
            acl_neg_res["target_lock"] = target_lock.name
            acl_restore_paths.append(target_lock)
            grant = subprocess.run(
                [str(icacls), str(target_lock), "/grant", "*S-1-1-0:R"],
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=CREATE_NO_WINDOW,
                check=False,
            )
            acl_neg_res["grant_rc"] = grant.returncode
            init_neg = run_cli(
                tracker, node_bin, env, ["--data-dir", str(dir_acl_neg), "--json", "init", "--name", "aclneg2"], timeout_s=30.0
            )
            serve_neg_proc = tracker.spawn(
                [str(node_bin), "--data-dir", str(dir_acl_neg), *ports_acl.cli_args(), "serve"],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            sn_t0 = now_ms()
            sn_deadline = time.monotonic() + 30.0
            sn_listened: set[int] = set()
            while time.monotonic() < sn_deadline and serve_neg_proc.poll() is None:
                hit = probe_any_port_listening(ports_acl.as_list(), wait_s=0.05)
                if hit:
                    sn_listened.update(hit)
                    break
                time.sleep(0.05)
            sn_alive = serve_neg_proc.poll() is None
            if sn_alive:
                serve_neg_proc.kill()
            sn_out, sn_err = serve_neg_proc.communicate(timeout=5.0)
            acl_neg_res.update(
                {
                    "init_neg": {
                        "rc": init_neg["rc"],
                        "timed_out": init_neg["timed_out"],
                        "elapsed_ms": init_neg["elapsed_ms"],
                        "stdout": redactor.truncate(init_neg["stdout"]),
                        "stderr": redactor.truncate(init_neg["stderr"]),
                    },
                    "serve_neg": {
                        "rc": serve_neg_proc.returncode,
                        "still_alive_before_kill": sn_alive,
                        "listened_ports": sorted(sn_listened),
                        "elapsed_ms": now_ms() - sn_t0,
                        "stdout": redactor.truncate(sn_out),
                        "stderr": redactor.truncate(sn_err),
                    },
                }
            )
            acl_neg_res["pass"] = (
                grant.returncode == 0
                and not init_neg["timed_out"]
                and init_neg["rc"] != 0
                and not sn_alive
                and serve_neg_proc.returncode != 0
                and len(sn_listened) == 0
            )
        else:
            acl_neg_res["pass"] = False
            acl_neg_res["setup_stderr"] = redactor.truncate(acl_neg_init["stderr"])

        # Hardlink negative: create hardlink to lock file, verify init and serve fail closed, remove, verify init recovers
        link_neg_init = run_cli(
            tracker, node_bin, env, ["--data-dir", str(dir_link_neg), "--json", "init", "--name", "linkneg"], timeout_s=45.0
        )
        link_neg_res: dict[str, Any] = {"setup_rc": link_neg_init["rc"], "setup_elapsed_ms": link_neg_init["elapsed_ms"]}
        if link_neg_init["rc"] == 0:
            target_lock = dir_link_neg / "peerpact.replica-writer.lock"
            if not target_lock.is_file():
                target_lock = dir_link_neg / "peerpact.replica-mode.lock"
            sibling = target_lock.with_name(target_lock.name + ".hl")
            link_neg_res["target_lock"] = target_lock.name
            try:
                os.link(target_lock, sibling)
                init_neg = run_cli(
                    tracker, node_bin, env, ["--data-dir", str(dir_link_neg), "--json", "init", "--name", "linkneg2"], timeout_s=30.0
                )
                serve_neg_proc = tracker.spawn(
                    [str(node_bin), "--data-dir", str(dir_link_neg), *ports_link.cli_args(), "serve"],
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                sn_t0 = now_ms()
                sn_deadline = time.monotonic() + 30.0
                sn_listened = set()
                while time.monotonic() < sn_deadline and serve_neg_proc.poll() is None:
                    hit = probe_any_port_listening(ports_link.as_list(), wait_s=0.05)
                    if hit:
                        sn_listened.update(hit)
                        break
                    time.sleep(0.05)
                sn_alive = serve_neg_proc.poll() is None
                if sn_alive:
                    serve_neg_proc.kill()
                sn_out, sn_err = serve_neg_proc.communicate(timeout=5.0)
            finally:
                if sibling.exists():
                    sibling.unlink()
            init_recover = run_cli(
                tracker, node_bin, env, ["--data-dir", str(dir_link_neg), "--json", "init", "--name", "linkneg3"], timeout_s=45.0
            )
            link_neg_res.update(
                {
                    "init_neg": {
                        "rc": init_neg["rc"],
                        "timed_out": init_neg["timed_out"],
                        "elapsed_ms": init_neg["elapsed_ms"],
                        "stdout": redactor.truncate(init_neg["stdout"]),
                        "stderr": redactor.truncate(init_neg["stderr"]),
                    },
                    "serve_neg": {
                        "rc": serve_neg_proc.returncode,
                        "still_alive_before_kill": sn_alive,
                        "listened_ports": sorted(sn_listened),
                        "elapsed_ms": now_ms() - sn_t0,
                        "stdout": redactor.truncate(sn_out),
                        "stderr": redactor.truncate(sn_err),
                    },
                    "init_recover": {
                        "rc": init_recover["rc"],
                        "timed_out": init_recover["timed_out"],
                        "elapsed_ms": init_recover["elapsed_ms"],
                    },
                    "pass": (
                        not init_neg["timed_out"]
                        and init_neg["rc"] != 0
                        and not sn_alive
                        and serve_neg_proc.returncode != 0
                        and len(sn_listened) == 0
                        and not init_recover["timed_out"]
                        and init_recover["rc"] == 0
                    ),
                }
            )
        else:
            link_neg_res["pass"] = False
            link_neg_res["setup_stderr"] = redactor.truncate(link_neg_init["stderr"])

        gates["acl_and_dpapi_not_weakened"] = {
            "pass": inspect_ok and acl_neg_res["pass"] and link_neg_res["pass"],
            "dpapi_note": "DPAPI protection/unprotection is verified via native Rust tests win_acl:: and hosted_renewal:: (not invoked directly by CLI lock probe).",
            "inspections": acl_inspections,
            "acl_negative_everyone_read": acl_neg_res,
            "hardlink_negative_and_recovery": link_neg_res,
        }
    finally:
        for p in acl_restore_paths:
            if p.exists():
                subprocess.run(
                    [str(icacls), str(p), "/remove", "*S-1-1-0"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    creationflags=CREATE_NO_WINDOW,
                    check=False,
                )
        survivors_count, survivor_pids = tracker.reap_all()
        cleanup_ok, cleanup_err = cleanup_temp_dir(td)

    all_pass = all(g.get("pass") is True for g in gates.values()) and len(gates) == 5 and survivors_count == 0 and cleanup_ok
    report = {
        "schema": "pp-win-06.writer-lock.v1",
        "commit": args.commit,
        "node_bin_name": node_bin.name,
        "node_bytes": node_bytes,
        "node_sha256": node_sha256,
        "elapsed_ms": now_ms() - suite_t0,
        "overall_pass": all_pass,
        "gates_summary": {name: bool(data.get("pass")) for name, data in gates.items()},
        "gates": gates,
        "hygiene": {
            "children_spawned": tracker.spawned_count,
            "children_reaped": tracker.reaped_count,
            "survivors_count": survivors_count,
            "survivor_pids": survivor_pids,
            "temp_cleanup_ok": cleanup_ok,
            "temp_cleanup_error": redactor.truncate(cleanup_err),
        },
    }

    args.report_out.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(report, indent=2) + "\n"
    # Final safety guard: never write a raw self SID into the report JSON.
    if self_sid in rendered:
        rendered = rendered.replace(self_sid, "<SELF_SID>")
    args.report_out.write_text(rendered, encoding="utf-8")
    print(json.dumps({
        "commit": args.commit,
        "overall_pass": all_pass,
        "gates_summary": report["gates_summary"],
        "hygiene": report["hygiene"],
        "report_out": str(args.report_out),
        "report_sha256": sha256_file(args.report_out),
        "elapsed_ms": report["elapsed_ms"],
    }, indent=2))
    return 0 if all_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
