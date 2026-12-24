#!/usr/bin/env python3
"""QA02-M4 PeerPact 2048 MiB (32,768 chunks) artifact resume & integrity endurance harness.

Scope & Labels:
- TEST-ONLY / release_approval: "BLOCKED"
- Single-host loopback ONLY (127.0.0.1); NO WAN, NO cross-host, NO public relays,
  NO SSH tunnels, NO AI models, NO TCP_NODELAY patch.
- Drives exact compiled release binaries from commit d665383a (`target/release/peerpact-node`
  and optionally durable `target/release/peerpact-relay server`) inside isolated 0700 scratch dirs.
- Never prints or writes bearer tokens, control tokens, private keys, host keys,
  trycloudflare URLs, or operator-private home paths to evidence.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import http.client
import json
import math
import os
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SOURCE_COMMIT = "d665383a7886ac6344d842a2df9da5d9de5d5e63"
SOURCE_TREE = "c1c3ef929379e1466a0a70cd22ba4d9a1638d4ba"
CHUNK_BYTES = 64 * 1024
TWO_GIB_BYTES = 2 * 1024 * 1024 * 1024
TWO_GIB_CHUNKS = TWO_GIB_BYTES // CHUNK_BYTES
PEER_BYTES_PER_SECOND = 8 * 1024 * 1024
NODE_BYTES_PER_SECOND = 16 * 1024 * 1024
RECEIVER_PULL_SLEEP_MS = 20
THEORETICAL_SLEEP_CEILING_MIB_S = (CHUNK_BYTES / (RECEIVER_PULL_SLEEP_MS / 1000.0)) / (1024 * 1024)
MAX_COMMITTED_RECEIPTS_PER_PEER = 256
DEFAULT_PROJECT_ID = "pp-remote-qa-02-artifact-2g"
RESERVED_PORTS = frozenset({8787, 8788, 8789, 8790})
FORBIDDEN_MARKERS = ("2f72f9d1", "wakewait", "waketrial")
MIN_FREE_GIB_HARD = 10.0
MAX_RSS_GIB_HARD = 2.0
MAX_WALL_TIMEOUT_S_HARD = 5400.0
OFFICIAL_BLAKE3_EMPTY = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
OFFICIAL_BLAKE3_1025 = "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"

_BEARER_RE = re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)(\S+)")
_ENV_SECRET_RE = re.compile(
    r"(?i)((?:PEERPACT_RELAY_TOKEN|PEERPACT_CONTROL_TOKEN|GH_TOKEN|GITHUB_TOKEN)\s*[:=]\s*)(\S+)"
)
_GH_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{12,}\b")
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
_TRYCLOUDFLARE_RE = re.compile(r"(?i)\b[a-z0-9-]+\.trycloudflare\.com\b")
_SSH_KEY_RE = re.compile(r"\bssh-(?:ed25519|rsa|ecdsa-[a-z0-9-]+)\s+[A-Za-z0-9+/=]{20,}")
_SENSITIVE_KEY_SUBSTRINGS = (
    "token",
    "secret",
    "private",
    "password",
    "signing_key",
    "authorization",
    "cookie",
    "host_key",
    "tunnel_url",
)

_NONZERO_TRANS = bytes(1 if b == 0 else (254 if b == 255 else b) for b in range(256))

OFFICIAL_BLAKE3_102400 = "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085"

_RUST_BLAKE3_EXTERN_SRC = r"""
use std::env;
use std::fs::File;
use std::io::{self, Read};

fn main() -> io::Result<()> {
    let path = env::args().nth(1).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "usage: b3sum_qa02 <path>")
    })?;
    let mut f = File::open(&path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    println!("{} {}", hasher.finalize().to_hex(), total);
    Ok(())
}
"""

_RUST_BLAKE3_STANDALONE_SRC = r"""
use std::env;
use std::fs::File;
use std::io::{self, Read};

const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;
const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[inline(always)]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline(always)]
fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

#[inline(always)]
fn compress(cv: &[u32; 8], block_words: &[u32; 16], block_len: u32, counter: u64, flags: u32) -> [u32; 16] {
    let mut state = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        IV[0], IV[1], IV[2], IV[3],
        counter as u32, (counter >> 32) as u32, block_len, flags,
    ];
    let mut m = *block_words;
    for r in 0..7 {
        round(&mut state, &m);
        if r != 6 {
            let mut next = [0u32; 16];
            for i in 0..16 {
                next[i] = m[MSG_PERM[i]];
            }
            m = next;
        }
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

#[inline(always)]
fn words_from_block(block: &[u8]) -> [u32; 16] {
    let mut padded = [0u8; BLOCK_LEN];
    padded[..block.len()].copy_from_slice(block);
    let mut w = [0u32; 16];
    for i in 0..16 {
        let o = i * 4;
        w[i] = u32::from_le_bytes([padded[o], padded[o + 1], padded[o + 2], padded[o + 3]]);
    }
    w
}

#[inline(always)]
fn first_8(s: [u32; 16]) -> [u32; 8] {
    [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]
}

#[derive(Clone, Copy)]
struct Output {
    cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Output {
    fn chaining_value(&self) -> [u32; 8] {
        first_8(compress(&self.cv, &self.block_words, self.block_len, self.counter, self.flags))
    }
    fn root_digest(&self) -> [u8; 32] {
        let words = compress(&self.cv, &self.block_words, self.block_len, 0, self.flags | ROOT);
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4..(i + 1) * 4].copy_from_slice(&words[i].to_le_bytes());
        }
        out
    }
}

struct ChunkState {
    cv: [u32; 8],
    chunk_counter: u64,
    buf: [u8; BLOCK_LEN],
    buf_len: usize,
    blocks_compressed: u8,
}

impl ChunkState {
    fn new(chunk_counter: u64) -> Self {
        Self { cv: IV, chunk_counter, buf: [0u8; BLOCK_LEN], buf_len: 0, blocks_compressed: 0 }
    }
    fn len(&self) -> usize {
        BLOCK_LEN * (self.blocks_compressed as usize) + self.buf_len
    }
    fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 { CHUNK_START } else { 0 }
    }
    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.buf_len == BLOCK_LEN {
                let words = words_from_block(&self.buf);
                self.cv = first_8(compress(&self.cv, &words, BLOCK_LEN as u32, self.chunk_counter, self.start_flag()));
                self.blocks_compressed += 1;
                self.buf_len = 0;
            }
            let take = (BLOCK_LEN - self.buf_len).min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
        }
    }
    fn output(&self) -> Output {
        Output {
            cv: self.cv,
            block_words: words_from_block(&self.buf[..self.buf_len]),
            counter: self.chunk_counter,
            block_len: self.buf_len as u32,
            flags: self.start_flag() | CHUNK_END,
        }
    }
}

fn parent_output(left: [u32; 8], right: [u32; 8]) -> Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left);
    block_words[8..].copy_from_slice(&right);
    Output { cv: IV, block_words, counter: 0, block_len: BLOCK_LEN as u32, flags: PARENT }
}

struct Hasher {
    chunk: ChunkState,
    stack: Vec<[u32; 8]>,
}

impl Hasher {
    fn new() -> Self {
        Self { chunk: ChunkState::new(0), stack: Vec::with_capacity(64) }
    }
    fn add_chunk_cv(&mut self, mut new_cv: [u32; 8], mut total_chunks: u64) {
        while (total_chunks & 1) == 0 {
            let left = self.stack.pop().expect("balanced stack");
            new_cv = parent_output(left, new_cv).chaining_value();
            total_chunks >>= 1;
        }
        self.stack.push(new_cv);
    }
    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.chunk.len() == CHUNK_LEN {
                let cv = self.chunk.output().chaining_value();
                let total_chunks = self.chunk.chunk_counter + 1;
                self.add_chunk_cv(cv, total_chunks);
                self.chunk = ChunkState::new(total_chunks);
            }
            let take = (CHUNK_LEN - self.chunk.len()).min(input.len());
            self.chunk.update(&input[..take]);
            input = &input[take..];
        }
    }
    fn finalize(&self) -> [u8; 32] {
        let mut out = self.chunk.output();
        for left in self.stack.iter().rev() {
            out = parent_output(*left, out.chaining_value());
        }
        out.root_digest()
    }
}

fn main() -> io::Result<()> {
    let path = env::args().nth(1).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "usage: b3sum_qa02 <path>")
    })?;
    let mut f = File::open(&path)?;
    let mut hasher = Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    let digest = hasher.finalize();
    for b in digest {
        print!("{b:02x}");
    }
    println!(" {total}");
    Ok(())
}
"""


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
    require(parsed.port not in RESERVED_PORTS, f"reserved port rejected: {parsed.port}")
    return url


def check_safe_path(path: Path) -> None:
    low = str(path).lower()
    for marker in FORBIDDEN_MARKERS:
        require(marker not in low, f"refusing path containing forbidden marker {marker!r}")


def validate_guardrails(
    size_bytes: int,
    interrupt_fraction: float,
    min_free_gib: float,
    max_rss_gib: float,
    wall_timeout_s: float,
) -> dict[str, Any]:
    require(1 <= size_bytes <= TWO_GIB_BYTES, f"size_bytes out of bounds: {size_bytes}")
    require(0.10 <= interrupt_fraction <= 0.90, f"interrupt_fraction out of bounds: {interrupt_fraction}")
    require(min_free_gib >= MIN_FREE_GIB_HARD, f"min_free_gib must be >= {MIN_FREE_GIB_HARD}")
    require(0.25 <= max_rss_gib <= MAX_RSS_GIB_HARD, f"max_rss_gib must be <= {MAX_RSS_GIB_HARD}")
    require(10.0 <= wall_timeout_s <= MAX_WALL_TIMEOUT_S_HARD, f"wall_timeout_s must be <= {MAX_WALL_TIMEOUT_S_HARD}")
    total_chunks = max(1, math.ceil(size_bytes / CHUNK_BYTES))
    interrupt_target = max(1, math.floor(total_chunks * interrupt_fraction))
    require(interrupt_target < total_chunks, "interrupt_target must be < total_chunks")
    return {
        "total_chunks": total_chunks,
        "interrupt_target": interrupt_target,
    }


def redact_text(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    out = _PEM_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    out = _BEARER_RE.sub(r"\1[REDACTED]", out)
    out = _ENV_SECRET_RE.sub(r"\1[REDACTED]", out)
    out = _GH_TOKEN_RE.sub("[REDACTED_GH_TOKEN]", out)
    out = _TRYCLOUDFLARE_RE.sub("[REDACTED_TUNNEL_HOST]", out)
    out = _SSH_KEY_RE.sub("[REDACTED_SSH_KEY]", out)
    for sec in extra_secrets:
        if sec and len(sec) >= 8:
            out = out.replace(sec, "[REDACTED]")
    home_str = str(Path.home())
    if home_str:
        out = out.replace(home_str, "<HOME>")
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


def verify_worktree_commit(worktree: Path, expected_commit: str = SOURCE_COMMIT, expected_tree: str = SOURCE_TREE) -> dict[str, str]:
    head = subprocess.check_output(["git", "-C", str(worktree), "rev-parse", "HEAD"], text=True).strip()
    tree = subprocess.check_output(["git", "-C", str(worktree), "rev-parse", f"{expected_commit}^{{tree}}"], text=True).strip()
    require(tree == expected_tree, f"unexpected source tree {tree[:12]} != {expected_tree[:12]}")
    rc_anc = subprocess.run(
        ["git", "-C", str(worktree), "merge-base", "--is-ancestor", expected_commit, head],
        check=False,
    ).returncode
    require(rc_anc == 0, f"HEAD {head[:12]} does not descend from {expected_commit[:12]}")
    diff_out = subprocess.check_output(
        ["git", "-C", str(worktree), "diff", "--name-only", expected_commit, head, "--", "crates/", "plugin/", "Cargo.toml", "Cargo.lock"],
        text=True,
    ).strip()
    require(diff_out == "", f"product runtime files changed since {expected_commit[:12]}: {diff_out}")
    return {"head": expected_commit, "tree": tree, "worktree_head": head}


def parse_b3sum_output(stdout_text: str) -> tuple[str, int]:
    parts = stdout_text.strip().split()
    require(len(parts) == 2, f"unexpected b3sum helper output: {stdout_text!r}")
    digest, size_s = parts
    require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None, "invalid BLAKE3 hex digest from helper")
    require(size_s.isdigit(), "invalid byte length from helper")
    return digest, int(size_s)


def compile_standalone_blake3_helper(
    worktree: Path,
    scratch_dir: Path,
    allow_pure_rust_fallback: bool = True,
) -> dict[str, Any]:
    """Compile a tiny Rust BLAKE3 helper strictly inside scratch_dir.

    Prefers linking target/release/deps/libblake3-*.rlib when present; otherwise
    compiles a zero-dependency pure-safe-Rust BLAKE3 reference implementation
    (self-tested against 3 official BLAKE3-team/BLAKE3 test vectors). Never writes
    into the repository.
    """
    check_safe_path(scratch_dir)
    require(
        scratch_dir.resolve() != worktree.resolve() and worktree.resolve() not in scratch_dir.resolve().parents,
        "refusing to compile helper inside repo worktree",
    )
    scratch_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    rustc = shutil.which("rustc")
    if not rustc:
        return {
            "available": False,
            "mode": None,
            "binary_path": None,
            "fallback_reason": "rustc not found on PATH",
        }

    deps_dir = worktree / "target" / "release" / "deps"
    rlibs = sorted(glob.glob(str(deps_dir / "libblake3-*.rlib")))
    mode: str
    rlib_name: str | None = None
    src_text: str
    compile_cmd: list[str]
    src_path = scratch_dir / "b3sum_qa02.rs"
    bin_path = scratch_dir / "b3sum_qa02"

    if rlibs:
        rlib = sorted(rlibs, key=lambda p: os.path.getmtime(p), reverse=True)[0]
        mode = "linked_libblake3_rlib"
        rlib_name = Path(rlib).name
        src_text = _RUST_BLAKE3_EXTERN_SRC
        compile_cmd = [
            rustc,
            "--edition",
            "2021",
            "-O",
            str(src_path),
            "-L",
            f"dependency={deps_dir}",
            "--extern",
            f"blake3={rlib}",
            "-o",
            str(bin_path),
        ]
    elif allow_pure_rust_fallback:
        mode = "standalone_pure_rust_blake3"
        src_text = _RUST_BLAKE3_STANDALONE_SRC
        compile_cmd = [
            rustc,
            "--edition",
            "2021",
            "-O",
            str(src_path),
            "-o",
            str(bin_path),
        ]
    else:
        return {
            "available": False,
            "mode": None,
            "binary_path": None,
            "fallback_reason": "no libblake3-*.rlib found in target/release/deps",
        }

    src_path.write_text(src_text, encoding="utf-8")
    try:
        res = subprocess.run(compile_cmd, capture_output=True, text=True, timeout=120, check=False)
        if res.returncode != 0:
            err_tail = redact_text((res.stderr or "")[-400:])
            return {
                "available": False,
                "mode": None,
                "binary_path": None,
                "fallback_reason": f"rustc rc={res.returncode}: {err_tail}",
            }
        # Self-test against official BLAKE3-team/BLAKE3 test vectors.
        with tempfile.TemporaryDirectory(dir=scratch_dir) as td:
            empty_p = Path(td) / "empty.bin"
            empty_p.write_bytes(b"")
            v1025_p = Path(td) / "v1025.bin"
            v1025_p.write_bytes(bytes(i % 251 for i in range(1025)))
            v102400_p = Path(td) / "v102400.bin"
            v102400_p.write_bytes(bytes(i % 251 for i in range(102400)))
            for test_p, exp_hash, exp_len in (
                (empty_p, OFFICIAL_BLAKE3_EMPTY, 0),
                (v1025_p, OFFICIAL_BLAKE3_1025, 1025),
                (v102400_p, OFFICIAL_BLAKE3_102400, 102400),
            ):
                chk = subprocess.run([str(bin_path), str(test_p)], capture_output=True, text=True, timeout=30, check=False)
                if chk.returncode != 0:
                    return {
                        "available": False,
                        "mode": None,
                        "binary_path": None,
                        "fallback_reason": f"self-test exec rc={chk.returncode}",
                    }
                got_hash, got_len = parse_b3sum_output(chk.stdout)
                if got_hash != exp_hash or got_len != exp_len:
                    return {
                        "available": False,
                        "mode": None,
                        "binary_path": None,
                        "fallback_reason": f"self-test vector mismatch len={exp_len}",
                    }
        return {
            "available": True,
            "mode": mode,
            "binary_path": str(bin_path),
            "rlib_name": rlib_name,
            "self_test_vectors": ["empty", "1025B_mod251", "102400B_mod251"],
            "fallback_reason": None,
        }
    except (OSError, subprocess.SubprocessError, QaFailure) as exc:
        return {
            "available": False,
            "mode": None,
            "binary_path": None,
            "fallback_reason": redact_text(f"{type(exc).__name__}: {exc}"),
        }
    finally:
        try:
            if src_path.exists():
                src_path.unlink()
        except OSError:
            pass


def run_blake3_helper(binary_path: str, file_path: Path, timeout_s: float = 180.0) -> tuple[str, int, float]:
    t0 = time.monotonic()
    res = subprocess.run([binary_path, str(file_path)], capture_output=True, text=True, timeout=timeout_s, check=False)
    require(res.returncode == 0, f"b3sum helper failed rc={res.returncode}")
    digest, length = parse_b3sum_output(res.stdout)
    return digest, length, time.monotonic() - t0


def allocate_loopback_ports(count: int) -> list[int]:
    sockets: list[socket.socket] = []
    ports: list[int] = []
    try:
        for _ in range(count):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
            require(port not in RESERVED_PORTS, "avoided reserved default port")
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


def parse_proc_rss_kib(status_text: str) -> tuple[int | None, int | None]:
    rss: int | None = None
    hwm: int | None = None
    for line in status_text.splitlines():
        if line.startswith("VmRSS:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                rss = int(parts[1])
        elif line.startswith("VmHWM:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                hwm = int(parts[1])
    return rss, hwm


def sample_pid_rss_kib(pid: int | None) -> tuple[int | None, int | None]:
    if pid is None or pid <= 0:
        return None, None
    try:
        text = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="ignore")
        return parse_proc_rss_kib(text)
    except OSError:
        return None, None


def file_size_or_zero(path: Path) -> int:
    try:
        return path.stat().st_size if path.is_file() else 0
    except OSError:
        return 0


def write_deterministic_payload(path: Path, size_bytes: int, chunk_bytes: int = 1024 * 1024) -> dict[str, Any]:
    """Stream deterministic non-zero bytes in bounded RAM, strictly invariant to chunk_bytes."""
    require(size_bytes >= 0, "size_bytes must be non-negative")
    require(chunk_bytes >= 1024, "chunk_bytes too small")
    sha = hashlib.sha256()
    written = 0
    sub_block = 65536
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
                raw = hashlib.shake_256(f"pp-remote-qa-02:{block_idx}".encode("ascii")).digest(sub_block)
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
    conn = sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=10)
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
        "db_bytes": file_size_or_zero(db_path),
        "wal_bytes": file_size_or_zero(wal_path),
        "shm_bytes": file_size_or_zero(shm_path),
        "page_count": page_count,
        "page_size": page_size,
        "journal_mode": journal_mode,
        "wal_autocheckpoint": wal_autocheckpoint,
        "peer_pins": [
            {"fingerprint": r[0], "role": r[1], "trust_state": r[2], "pubkey_len": r[3]}
            for r in peer_pin_rows
        ],
    }


def compute_progress_sample(
    phase: str,
    elapsed_s: float,
    received_chunks: int,
    prev_elapsed_s: float,
    prev_chunks: int,
    rss_a_kib: int | None,
    rss_b_kib: int | None,
    hwm_a_kib: int | None,
    hwm_b_kib: int | None,
    free_gib: float,
    scratch_bytes: int,
    db_bytes_a: int,
    wal_bytes_a: int,
    db_bytes_b: int,
    wal_bytes_b: int,
) -> dict[str, Any]:
    dt = max(0.001, elapsed_s - prev_elapsed_s)
    dc = received_chunks - prev_chunks
    window_ms = round((dt / dc) * 1000.0, 3) if dc > 0 else None
    overall_mib_s = round(((received_chunks * CHUNK_BYTES) / (1024 * 1024)) / max(0.001, elapsed_s), 4)
    return {
        "phase": phase,
        "elapsed_s": round(elapsed_s, 2),
        "received_chunks": received_chunks,
        "overall_mib_per_s": overall_mib_s,
        "window_chunks": dc,
        "window_ms_per_chunk": window_ms,
        "rss_a_kib": rss_a_kib,
        "rss_b_kib": rss_b_kib,
        "hwm_a_kib": hwm_a_kib,
        "hwm_b_kib": hwm_b_kib,
        "free_disk_gib": round(free_gib, 3),
        "scratch_bytes": scratch_bytes,
        "db_bytes_a": db_bytes_a,
        "wal_bytes_a": wal_bytes_a,
        "db_bytes_b": db_bytes_b,
        "wal_bytes_b": wal_bytes_b,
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
        self.probe_interval_s = probe_interval_s
        self.fp: str | None = None
        self.proc: subprocess.Popen[bytes] | None = None
        self.log_path = data_dir / f"{name}.log"
        self._log_file: Any = None
        self.hwm_kib_samples: list[int] = []
        self.all_pids: list[int] = []

    def _base_env(self) -> dict[str, str]:
        return {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.data_dir),
            "PEERPACT_PEER_BIND": "127.0.0.1",
            "PEERPACT_CONTROL_TOKEN": self.control_token,
            "PEERPACT_PROBE_INTERVAL_S": str(self.probe_interval_s),
            "PEERPACT_LOG_LEVEL": "warn",
        }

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
        data = self._cli("init", "--name", f"QA02{self.name}")
        fp = str(data["device_fp"])
        require(re.fullmatch(r"[0-9a-f]{8}", fp) is not None, f"{self.name} invalid fingerprint")
        self.fp = fp
        return fp

    def set_project_mode(self, project_id: str, mode: str) -> dict[str, Any]:
        require(self.proc is None or self.proc.poll() is not None, f"{self.name} must be stopped before project-mode")
        self._cli("project-mode", "--project-id", project_id, "--mode", mode, "--confirm")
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
                    self.record_rss()
                    return
            except (OSError, http.client.HTTPException, QaFailure):
                time.sleep(0.1)
        raise QaFailure(f"{self.name} failed readiness timeout")

    def record_rss(self) -> tuple[int | None, int | None]:
        pid = self.proc.pid if self.proc is not None else None
        rss, hwm = sample_pid_rss_kib(pid)
        if hwm is not None:
            self.hwm_kib_samples.append(hwm)
        return rss, hwm

    def peak_hwm_kib(self) -> int | None:
        self.record_rss()
        return max(self.hwm_kib_samples) if self.hwm_kib_samples else None

    def kill_hard(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.record_rss()
            self.proc.kill()
            self.proc.wait(timeout=10)
        self.proc = None
        if self._log_file is not None:
            self._log_file.close()
            self._log_file = None

    def stop_graceful(self, timeout_s: float = 10.0) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.record_rss()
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
        require(
            payload.get("ok") is True and not result.get("isError"),
            f"{self.name} {tool_name} refused: {payload.get('error', {}).get('code')}",
        )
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

    def wal_path(self) -> Path:
        return self.data_dir / "replica.db-wal"

    def transfer_dir(self) -> Path:
        return self.data_dir / "artifact-transfer-v1"


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def run_trial(args: argparse.Namespace) -> dict[str, Any]:
    worktree = Path(args.worktree).resolve()
    scratch_root = Path(args.scratch_root).resolve()
    evidence_dir = Path(args.evidence_dir).resolve()
    check_safe_path(scratch_root)
    check_safe_path(evidence_dir)
    bounds = validate_guardrails(
        size_bytes=args.size_bytes,
        interrupt_fraction=args.interrupt_fraction,
        min_free_gib=args.min_free_gib,
        max_rss_gib=args.max_rss_gib,
        wall_timeout_s=args.wall_timeout_s,
    )
    total_chunks = bounds["total_chunks"]
    interrupt_target = bounds["interrupt_target"]

    evidence_dir.mkdir(parents=True, exist_ok=True)
    scratch_root.mkdir(parents=True, exist_ok=True, mode=0o700)

    commit_info = verify_worktree_commit(worktree)
    node_bin = worktree / "target" / "release" / "peerpact-node"
    relay_bin = worktree / "target" / "release" / "peerpact-relay"
    node_before = binary_fingerprint(node_bin)
    relay_before = binary_fingerprint(relay_bin)

    run_dir = scratch_root / f"run-{args.label}-{int(time.time())}"
    require(not run_dir.exists(), f"run dir already exists: {run_dir}")
    run_dir.mkdir(parents=True, mode=0o700)

    tok_a = secrets.token_hex(32)
    tok_b = secrets.token_hex(32)
    secret_values = (tok_a, tok_b)

    node_a: NodeProc | None = None
    node_b: NodeProc | None = None
    all_pids: list[int] = []
    progress_samples: list[dict[str, Any]] = []
    min_free_gib = free_disk_gib(scratch_root)
    peak_scratch_bytes = 0
    started_at_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    b3_helper: dict[str, Any] = {"available": False, "fallback_reason": "not_attempted"}

    def check_watchdogs(deadline_mono: float) -> tuple[float, int, tuple[int | None, int | None], tuple[int | None, int | None]]:
        nonlocal min_free_gib, peak_scratch_bytes
        fg = free_disk_gib(scratch_root)
        min_free_gib = min(min_free_gib, fg)
        require(fg >= args.min_free_gib, f"free disk {fg:.2f} GiB fell below hard guard {args.min_free_gib:.2f} GiB")
        sz = dir_size_bytes(run_dir)
        peak_scratch_bytes = max(peak_scratch_bytes, sz)
        max_rss_kib = int(args.max_rss_gib * 1024 * 1024)
        ra = node_a.record_rss() if node_a is not None else (None, None)
        rb = node_b.record_rss() if node_b is not None else (None, None)
        for label_n, (_, hwm) in (("node_a", ra), ("node_b", rb)):
            if hwm is not None:
                require(hwm < max_rss_kib, f"{label_n} RSS HWM {hwm} KiB reached/exceeded {max_rss_kib} KiB")
        require(time.monotonic() <= deadline_mono, f"wall-clock cap {args.wall_timeout_s:.1f}s exceeded")
        return fg, sz, ra, rb

    report: dict[str, Any] = {
        "schema": "pp-remote-qa-02.artifact-2g.v1",
        "kind": "test-only",
        "test_only": True,
        "release_approval": "BLOCKED",
        "source_commit": commit_info["head"],
        "source_tree": commit_info["tree"],
        "label": args.label,
        "started_at_utc": started_at_utc,
        "scope": "single_host_loopback_synthetic_2gib_d665383a",
        "not_covered": [
            "multi_machine_wan",
            "public_relay",
            "real_ai_model_calls",
            "windows_acl_dpapi",
            "tcp_nodelay_patch_c2a3eaab",
        ],
        "config": {
            "size_bytes": args.size_bytes,
            "total_chunks_expected": total_chunks,
            "chunk_bytes": CHUNK_BYTES,
            "transport": "direct",
            "interrupt_fraction": args.interrupt_fraction,
            "interrupt_target_chunks": interrupt_target,
            "poll_interval_s": args.poll_interval_s,
            "watchdog_interval_s": args.watchdog_interval_s,
            "progress_sample_interval_s": args.progress_sample_interval_s,
            "min_free_gib_hard": args.min_free_gib,
            "max_rss_gib_hard": args.max_rss_gib,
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
        wall_deadline = time.monotonic() + args.wall_timeout_s
        # Check disk up front before generating 2 GiB payload.
        check_watchdogs(wall_deadline)

        # Compile standalone Rust BLAKE3 helper strictly inside scratch (outside repo).
        b3_helper = compile_standalone_blake3_helper(worktree, run_dir / "helper")
        report["blake3_helper"] = {
            "available": b3_helper["available"],
            "mode": b3_helper.get("mode"),
            "rlib_name": b3_helper.get("rlib_name"),
            "self_test_vectors": b3_helper.get("self_test_vectors"),
            "fallback_reason": b3_helper.get("fallback_reason"),
        }

        ports = allocate_loopback_ports(8)
        a_mcp, a_peer, a_metrics, a_ing = ports[0:4]
        b_mcp, b_peer, b_metrics, b_ing = ports[4:8]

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
            probe_interval_s=args.probe_interval_s,
        )

        fp_a = node_a.init()
        fp_b = node_b.init()
        node_a.start()
        node_b.start()
        all_pids.extend(node_a.all_pids)
        all_pids.extend(node_b.all_pids)

        node_a.call_tool("peerpact_workspace_bind", {"project_id": DEFAULT_PROJECT_ID, "abs_root": str(node_a.workspace_dir)})
        node_b.call_tool("peerpact_workspace_bind", {"project_id": DEFAULT_PROJECT_ID, "abs_root": str(node_b.workspace_dir)})

        opening = node_a.call_tool(
            "peerpact_auth_export",
            {
                "format": "json",
                "bound_mode": "open",
                "project_id": DEFAULT_PROJECT_ID,
                "display_name": "QA02A",
                "endpoint": f"127.0.0.1:{a_peer}",
            },
        )["content"]
        reply = node_b.call_tool(
            "peerpact_auth_export",
            {
                "format": "json",
                "bound_mode": "reply",
                "project_id": DEFAULT_PROJECT_ID,
                "display_name": "QA02B",
                "bound_opening": opening,
                "role": "collaborator",
                "endpoint": f"127.0.0.1:{b_peer}",
            },
        )["content"]
        imp = node_a.call_tool(
            "peerpact_auth_import",
            {
                "format": "json",
                "bound_mode": "reply",
                "project_id": DEFAULT_PROJECT_ID,
                "content": reply,
                "role": "collaborator",
            },
        )
        require(imp.get("session_established") is True, "bound pairing did not establish session")

        node_a.stop_graceful()
        node_b.stop_graceful()
        mode_a = node_a.set_project_mode(DEFAULT_PROJECT_ID, "p2p-only")
        mode_b = node_b.set_project_mode(DEFAULT_PROJECT_ID, "p2p-only")
        node_a.start()
        node_b.start()

        report["pairing"] = {
            "node_a_fp": fp_a,
            "node_b_fp": fp_b,
            "mode_a": mode_a.get("deployment", {}).get("mode"),
            "mode_b": mode_b.get("deployment", {}).get("mode"),
        }

        payload_name = "payload-2g.bin"
        src_path = node_a.workspace_dir / payload_name
        gen_info = write_deterministic_payload(src_path, args.size_bytes)
        src_blake3_ind: str | None = None
        if b3_helper["available"] and b3_helper["binary_path"]:
            src_blake3_ind, src_b3_len, src_b3_s = run_blake3_helper(b3_helper["binary_path"], src_path)
            require(src_b3_len == args.size_bytes, f"helper source length mismatch: {src_b3_len}")
            gen_info["blake3_helper_elapsed_s"] = round(src_b3_s, 4)
        report["payload_generation"] = gen_info
        check_watchdogs(wall_deadline)

        # Offer artifact (includes snapshot + fail-closed egress scan + BLAKE3 + fsync).
        t_offer = time.monotonic()
        offer_res = node_a.call_tool(
            "peerpact_artifact_transfer",
            {
                "action": "offer",
                "project_id": DEFAULT_PROJECT_ID,
                "peer_fp": fp_b,
                "rel_path": payload_name,
            },
            timeout_s=900.0,
        )
        offer_elapsed_s = time.monotonic() - t_offer
        transfer_id = str(offer_res["id"])
        offer_hash = str(offer_res["hash"])
        actual_total_chunks = int(offer_res["total_chunks"])
        require(actual_total_chunks == total_chunks, f"chunk count mismatch: {actual_total_chunks} != {total_chunks}")
        if src_blake3_ind is not None:
            require(offer_hash == src_blake3_ind, "offer BLAKE3 mismatch vs standalone Rust BLAKE3 helper")

        # Wait for receiver to observe offered state.
        deadline_offer = min(wall_deadline, time.monotonic() + 120.0)
        b_offered: dict[str, Any] | None = None
        while time.monotonic() < deadline_offer:
            check_watchdogs(wall_deadline)
            res = node_b.call_tool("peerpact_artifact_transfer", {"action": "list", "project_id": DEFAULT_PROJECT_ID})
            for t in res.get("transfers", []):
                if t.get("id") == transfer_id and t.get("state") == "offered":
                    b_offered = t
                    break
            if b_offered is not None:
                break
            time.sleep(0.25)
        require(b_offered is not None, "receiver did not observe offered state")
        require(b_offered.get("hash") == offer_hash, "receiver offered hash mismatch")

        # Accept auto:true and monitor until >= interrupt_target chunks.
        t_transfer_start = time.monotonic()
        node_b.call_tool(
            "peerpact_artifact_transfer",
            {"action": "accept", "project_id": DEFAULT_PROJECT_ID, "id": transfer_id, "auto": True},
        )
        last_watchdog = time.monotonic()
        last_sample_t = t_transfer_start
        last_sample_chunks = 0
        pre_status: dict[str, Any] | None = None

        while True:
            now_m = time.monotonic()
            st = node_b.call_tool(
                "peerpact_artifact_transfer",
                {"action": "status", "project_id": DEFAULT_PROJECT_ID, "id": transfer_id},
            )
            cur_chunks = int(st.get("received_chunks", 0))
            if now_m - last_watchdog >= args.watchdog_interval_s:
                fg, sz, ra, rb = check_watchdogs(wall_deadline)
                last_watchdog = now_m
                if now_m - last_sample_t >= args.progress_sample_interval_s:
                    progress_samples.append(
                        compute_progress_sample(
                            "pre_interrupt",
                            now_m - t_transfer_start,
                            cur_chunks,
                            last_sample_t - t_transfer_start,
                            last_sample_chunks,
                            ra[0],
                            rb[0],
                            ra[1],
                            rb[1],
                            fg,
                            sz,
                            file_size_or_zero(node_a.db_path()),
                            file_size_or_zero(node_a.wal_path()),
                            file_size_or_zero(node_b.db_path()),
                            file_size_or_zero(node_b.wal_path()),
                        )
                    )
                    last_sample_t = now_m
                    last_sample_chunks = cur_chunks
            if cur_chunks >= interrupt_target or st.get("state") == "complete":
                pre_status = st
                break
            time.sleep(args.poll_interval_s)

        pre_interrupt_elapsed_s = time.monotonic() - t_transfer_start
        fg, sz, ra, rb = check_watchdogs(wall_deadline)
        interrupted_chunks = int(pre_status["received_chunks"])
        progress_samples.append(
            compute_progress_sample(
                "pre_interrupt_final",
                pre_interrupt_elapsed_s,
                interrupted_chunks,
                last_sample_t - t_transfer_start,
                last_sample_chunks,
                ra[0],
                rb[0],
                ra[1],
                rb[1],
                fg,
                sz,
                file_size_or_zero(node_a.db_path()),
                file_size_or_zero(node_a.wal_path()),
                file_size_or_zero(node_b.db_path()),
                file_size_or_zero(node_b.wal_path()),
            )
        )
        require(pre_status.get("state") == "receiving", f"expected receiving at interrupt, got {pre_status.get('state')}")
        require(interrupted_chunks < total_chunks, "transfer completed before interrupt could fire")

        # Hard kill receiver B at ~60% and verify .part + persisted cursor.
        t_kill = time.monotonic()
        node_b.kill_hard()
        b_part = node_b.transfer_dir() / f"{transfer_id}.part"
        a_part = node_a.transfer_dir() / f"{transfer_id}.part"
        require(b_part.is_file(), "receiver .part file missing after interrupt")
        b_part_size_at_interrupt = b_part.stat().st_size
        b_rec_raw = json.loads((node_b.transfer_dir() / f"{transfer_id}.json").read_text(encoding="utf-8"))
        require(b_rec_raw.get("state") == "receiving", f"persisted receiver state not receiving: {b_rec_raw.get('state')}")
        interrupted_persisted_chunks = int(b_rec_raw.get("next", -1))
        require(interrupted_persisted_chunks >= interrupt_target, f"persisted chunks {interrupted_persisted_chunks} < {interrupt_target}")
        require(a_part.is_file(), "sender staging .part file missing while incomplete")

        # Restart receiver B with EXACT same state dir, identity, pin, and ports.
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
        last_sample_t = t_resume
        last_sample_chunks = interrupted_persisted_chunks
        sa_final: dict[str, Any] | None = None
        sb_final: dict[str, Any] | None = None

        while True:
            now_m = time.monotonic()
            sb = node_b.call_tool(
                "peerpact_artifact_transfer",
                {"action": "status", "project_id": DEFAULT_PROJECT_ID, "id": transfer_id},
            )
            sa = node_a.call_tool(
                "peerpact_artifact_transfer",
                {"action": "status", "project_id": DEFAULT_PROJECT_ID, "id": transfer_id},
            )
            cur_chunks = int(sb.get("received_chunks", 0))
            if now_m - last_watchdog >= args.watchdog_interval_s:
                fg, sz, ra, rb = check_watchdogs(wall_deadline)
                last_watchdog = now_m
                if now_m - last_sample_t >= args.progress_sample_interval_s:
                    progress_samples.append(
                        compute_progress_sample(
                            "post_restart",
                            now_m - t_transfer_start,
                            cur_chunks,
                            last_sample_t - t_transfer_start,
                            last_sample_chunks,
                            ra[0],
                            rb[0],
                            ra[1],
                            rb[1],
                            fg,
                            sz,
                            file_size_or_zero(node_a.db_path()),
                            file_size_or_zero(node_a.wal_path()),
                            file_size_or_zero(node_b.db_path()),
                            file_size_or_zero(node_b.wal_path()),
                        )
                    )
                    last_sample_t = now_m
                    last_sample_chunks = cur_chunks
            if sb.get("state") == "complete" and sa.get("state") == "complete":
                sa_final, sb_final = sa, sb
                break
            time.sleep(args.poll_interval_s)

        t_complete = time.monotonic()
        recovery_elapsed_s = t_complete - t_resume
        total_transfer_elapsed_s = t_complete - t_transfer_start
        fg, sz, ra, rb = check_watchdogs(wall_deadline)
        progress_samples.append(
            compute_progress_sample(
                "complete",
                total_transfer_elapsed_s,
                int(sb_final["received_chunks"]),
                last_sample_t - t_transfer_start,
                last_sample_chunks,
                ra[0],
                rb[0],
                ra[1],
                rb[1],
                fg,
                sz,
                file_size_or_zero(node_a.db_path()),
                file_size_or_zero(node_a.wal_path()),
                file_size_or_zero(node_b.db_path()),
                file_size_or_zero(node_b.wal_path()),
            )
        )

        # Materialize on B and verify integrity.
        dest_name = "received-2g.bin"
        t_mat = time.monotonic()
        node_b.call_tool(
            "peerpact_artifact_transfer",
            {
                "action": "materialize",
                "project_id": DEFAULT_PROJECT_ID,
                "id": transfer_id,
                "rel_path": dest_name,
            },
            timeout_s=900.0,
        )
        materialize_elapsed_s = time.monotonic() - t_mat
        dest_path = node_b.workspace_dir / dest_name
        require(dest_path.is_file(), "materialized file missing")
        mat_sha256, mat_size = sha256_file(dest_path)
        require(mat_size == args.size_bytes, f"materialized size mismatch: {mat_size} != {args.size_bytes}")
        require(mat_sha256 == gen_info["sha256"], "materialized SHA-256 mismatch vs source")

        mat_blake3_ind: str | None = None
        if b3_helper["available"] and b3_helper["binary_path"]:
            mat_blake3_ind, mat_b3_len, mat_b3_s = run_blake3_helper(b3_helper["binary_path"], dest_path)
            require(mat_b3_len == args.size_bytes, f"helper materialized length mismatch: {mat_b3_len}")
            require(mat_blake3_ind == offer_hash, "materialized BLAKE3 mismatch vs offer.hash")
            blake3_mode = "independent_rust_blake3_helper_and_node_cross_check"
            mat_b3_elapsed: float | None = round(mat_b3_s, 4)
        else:
            blake3_mode = "node_hash_cross_check_plus_independent_sha256"
            mat_b3_elapsed = None

        a_part_exists_after = a_part.exists()
        b_part_exists_after = b_part.exists()
        require(not a_part_exists_after, "sender .part staging file not cleaned up")
        require(not b_part_exists_after, "receiver .part file not cleaned up")
        require(src_path.is_file() and src_path.stat().st_size == args.size_bytes, "sender source file altered")

        conn_a = node_a.connection_report(DEFAULT_PROJECT_ID)
        conn_b = node_b.connection_report(DEFAULT_PROJECT_ID)
        path_a = next((p.get("transport_path") for p in conn_a.get("peers", []) if p.get("fingerprint") == fp_b), None)
        path_b = next((p.get("transport_path") for p in conn_b.get("peers", []) if p.get("fingerprint") == fp_a), None)

        check_watchdogs(wall_deadline)
        node_a.stop_graceful()
        node_b.stop_graceful()

        db_a = inspect_node_db(node_a.db_path(), DEFAULT_PROJECT_ID, fp_b, offer_hash)
        db_b = inspect_node_db(node_b.db_path(), DEFAULT_PROJECT_ID, fp_a, offer_hash)

        require(db_a["receipts"]["within_cap_256"], "sender committed receipts exceeded 256 cap")
        require(db_b["receipts"]["within_cap_256"], "receiver committed receipts exceeded 256 cap")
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
        pre_mib_s = ((interrupted_chunks * CHUNK_BYTES) / (1024 * 1024)) / max(0.001, pre_interrupt_elapsed_s)
        pre_avg_ms = (max(0.001, pre_interrupt_elapsed_s) / max(1, interrupted_chunks)) * 1000.0
        post_chunks = total_chunks - interrupted_persisted_chunks
        post_avg_ms = (recovery_elapsed_s / max(1, post_chunks)) * 1000.0
        peer_cap_mib_s = PEER_BYTES_PER_SECOND / (1024 * 1024)

        report["interrupt"] = {
            "target_chunks": interrupt_target,
            "observed_chunks_pre_kill": interrupted_chunks,
            "persisted_chunks_on_disk": interrupted_persisted_chunks,
            "receiver_part_bytes_at_interrupt": b_part_size_at_interrupt,
            "sender_part_existed_at_interrupt": True,
            "receiver_cursor_after_restart": int(b_after_restart["received_chunks"]),
            "post_restart_chunks_remaining": post_chunks,
        }
        report["integrity"] = {
            "source_sha256": gen_info["sha256"],
            "materialized_sha256": mat_sha256,
            "sha256_match": mat_sha256 == gen_info["sha256"],
            "blake3_verification_mode": blake3_mode,
            "source_blake3_helper": src_blake3_ind,
            "materialized_blake3_helper": mat_blake3_ind,
            "materialized_blake3_helper_elapsed_s": mat_b3_elapsed,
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
            "configured_transport": "direct",
            "observed_path_a": path_a,
            "observed_path_b": path_b,
        }
        report["performance"] = {
            "offer_elapsed_s": round(offer_elapsed_s, 4),
            "offer_rate_mib_per_s": round(mib / max(0.001, offer_elapsed_s), 4),
            "pre_interrupt_elapsed_s": round(pre_interrupt_elapsed_s, 4),
            "pre_interrupt_mib_per_s": round(pre_mib_s, 4),
            "pre_interrupt_avg_ms_per_chunk": round(pre_avg_ms, 3),
            "interrupt_downtime_s": round(downtime_s, 4),
            "recovery_elapsed_s": round(recovery_elapsed_s, 4),
            "post_restart_avg_ms_per_chunk": round(post_avg_ms, 3),
            "total_transfer_elapsed_s": round(total_transfer_elapsed_s, 4),
            "total_transfer_minutes": round(total_transfer_elapsed_s / 60.0, 2),
            "active_transfer_elapsed_s": round(active_s, 4),
            "materialize_elapsed_s": round(materialize_elapsed_s, 4),
            "materialize_rate_mib_per_s": round(mib / max(0.001, materialize_elapsed_s), 4),
            "effective_mib_per_s": round(eff_mib_s, 4),
            "avg_ms_per_chunk": round(avg_ms_chunk, 3),
            "pct_of_peer_cap_8mib_s": round((eff_mib_s / peer_cap_mib_s) * 100.0, 2),
            "pct_of_20ms_sleep_ceiling": round((eff_mib_s / THEORETICAL_SLEEP_CEILING_MIB_S) * 100.0, 2),
            "peak_rss_hwm_kib": {
                "node_a": node_a.peak_hwm_kib(),
                "node_b": node_b.peak_hwm_kib(),
            },
            "peak_scratch_bytes": peak_scratch_bytes,
            "peak_scratch_gib": round(peak_scratch_bytes / (1024**3), 3),
            "min_free_disk_gib": round(min_free_gib, 3),
        }
        report["progress_samples"] = progress_samples
        report["sqlite_and_receipts"] = {
            "node_a": db_a,
            "node_b": db_b,
        }
        report["status"] = "PASS"
    except Exception as exc:
        report["status"] = "FAIL"
        report["error"] = redact_text(f"{type(exc).__name__}: {exc}", secret_values)
        if progress_samples:
            report["progress_samples"] = progress_samples
    finally:
        if node_a is not None:
            node_a.stop_graceful()
        if node_b is not None:
            node_b.stop_graceful()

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

        log_lines: list[str] = []
        for label_p, lp in (
            ("node_a", run_dir / "node-a" / "node_a.log"),
            ("node_b", run_dir / "node-b" / "node_b.log"),
        ):
            if lp.is_file():
                try:
                    tail = lp.read_text(encoding="utf-8", errors="replace").splitlines()[-50:]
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
    p = argparse.ArgumentParser(description="PeerPact QA02-M4 2048 MiB artifact endurance harness")
    p.add_argument("--worktree", required=True)
    p.add_argument("--scratch-root", required=True)
    p.add_argument("--evidence-dir", required=True)
    p.add_argument("--label", default="2gib-direct-d665383a")
    p.add_argument("--size-bytes", type=int, default=TWO_GIB_BYTES)
    p.add_argument("--interrupt-fraction", type=float, default=0.60)
    p.add_argument("--poll-interval-s", type=float, default=2.0)
    p.add_argument("--watchdog-interval-s", type=float, default=10.0)
    p.add_argument("--progress-sample-interval-s", type=float, default=60.0)
    p.add_argument("--min-free-gib", type=float, default=MIN_FREE_GIB_HARD)
    p.add_argument("--max-rss-gib", type=float, default=MAX_RSS_GIB_HARD)
    p.add_argument("--wall-timeout-s", type=float, default=MAX_WALL_TIMEOUT_S_HARD)
    p.add_argument("--probe-interval-s", type=int, default=0)
    p.add_argument("--compile-blake3-only", action="store_true")
    p.add_argument("--keep-scratch", action="store_true")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.compile_blake3_only:
        wt = Path(args.worktree).resolve()
        sr = Path(args.scratch_root).resolve()
        check_safe_path(sr)
        td = sr / "b3-compile-check"
        try:
            info = compile_standalone_blake3_helper(wt, td)
            print(json.dumps(redact_value(info), sort_keys=True))
            return 0
        finally:
            if td.exists():
                shutil.rmtree(td)
    result = run_trial(args)
    summary = {
        "label": result["label"],
        "status": result["status"],
        "error": result.get("error"),
        "blake3_mode": result.get("integrity", {}).get("blake3_verification_mode"),
        "effective_mib_per_s": result.get("performance", {}).get("effective_mib_per_s"),
        "total_transfer_minutes": result.get("performance", {}).get("total_transfer_minutes"),
        "receipts_a": result.get("sqlite_and_receipts", {}).get("node_a", {}).get("receipts", {}).get("count"),
        "receipts_b": result.get("sqlite_and_receipts", {}).get("node_b", {}).get("receipts", {}).get("count"),
        "cleanup_ok": result.get("cleanup", {}).get("children_stopped") and result.get("cleanup", {}).get("scratch_removed"),
    }
    print(json.dumps(summary, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
