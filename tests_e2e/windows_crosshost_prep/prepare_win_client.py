#!/usr/bin/env python3
"""Offline preparation & validation kit for PP-WIN-06 M4 cross-host acceptance.

Python 3.11+, standard library only. Strictly offline: opens zero network
sockets, spawns zero child processes, invokes zero AI models, and never touches
production or trial data directories.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
APPROVAL_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{2,127}$")
DNS_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/-]*$")
NUMERIC_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|\d+)$")
WINDOWS_DRIVE_RE = re.compile(r"^([A-Za-z]):[\\/]")
WINDOWS_USERS_DOT_PEERPACT_RE = re.compile(r"^[a-z]:/users/[^/]+/\.peerpact(?:/|$)")
POSIX_USERS_DOT_PEERPACT_RE = re.compile(r"^/(?:home/[^/]+|root)/\.peerpact(?:/|$)")
HEX32_RE = re.compile(r"[0-9a-fA-F]{32,}")
SID_RE = re.compile(r"S-1-\d+(?:-\d+)+", re.IGNORECASE)
SECRET_OUTPUT_PATTERNS = (
    SID_RE,
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bBearer\s+\S+", re.IGNORECASE),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"://[^/\s@]+@"),
)

MAX_MANIFEST_BYTES = 65_536
MAX_BINARY_BYTES = 512 * 1024 * 1024
MAX_RELAY_URL_LEN = 2048
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
PE_MACHINE_X86_64 = 0x8664

PLACEHOLDER_APPROVALS = frozenset(
    {"tbd", "todo", "pending", "none", "null", "placeholder", "unapproved", "n/a", "na"}
)

ALLOWED_PRIVATE_V4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),  # RFC 6598 / Tailscale CGNAT
)

FORBIDDEN_EXACT_PREFIXES = (
    "d:/peerpact-wakewait-1224-trial",
    "d:/ai-community",
)

FORBIDDEN_SUBSTRINGS = (
    "2f72f9d1",
)

EXISTING_REPLICA_MARKERS = frozenset(
    {
        "replica.db",
        "replica.db-wal",
        "replica.db-shm",
        "identity.key",
        "identity.dpapi",
        "peerpact.replica-mode.lock",
        "peerpact.replica-writer.lock",
    }
)

MANIFEST_REQUIRED_STR_KEYS = (
    "source_commit",
    "node_bin",
    "node_sha256",
    "data_dir",
    "relay_url",
    "project_id",
    "approval_ref",
)
MANIFEST_BOOL_KEYS = ("allow_private_ip", "fresh_lab")
MANIFEST_ALLOWED_KEYS = frozenset((*MANIFEST_REQUIRED_STR_KEYS, *MANIFEST_BOOL_KEYS))

BASE_SCOPE = {
    "linux_relay_storage": "durable",
    "windows_local_storage": "volatile_test_only",
    "model_invoked": False,
    "live_execution": "NOT_RUN_AWAITING_SHIRO_LOCK",
    "network_sockets_opened": 0,
    "processes_spawned": 0,
    "secrets_stored": False,
}

CHECKLIST_TEMPLATE: tuple[dict[str, Any], ...] = (
    {
        "index": 1,
        "id": "two_way_board_delivery",
        "name": "2-way Board delivery",
        "status": "NOT_RUN",
        "requires_approval": True,
        "storage_scope": "windows_volatile_client_to_linux_durable_relay",
        "verification": (
            "Send one fresh synthetic Board message A->B, verify exact message ID/author/project "
            "on B, reply B->A referencing parent ID, verify exact reply link on A."
        ),
    },
    {
        "index": 2,
        "id": "v2_bound_pairing_pin_invariance",
        "name": "V2 bound-pairing pin invariance across Windows restart",
        "status": "NOT_RUN",
        "requires_approval": True,
        "storage_scope": "windows_volatile_test_only",
        "verification": (
            "Record full peer fingerprints, collaborator roles, and pin digest before and after "
            "stopping/restarting Windows client; assert zero drift and zero re-pairing."
        ),
    },
    {
        "index": 3,
        "id": "server_outage_queue_retention_and_flush",
        "name": "Server-outage queue retention & flush",
        "status": "NOT_RUN",
        "requires_approval": True,
        "storage_scope": "windows_volatile_client_outbox",
        "verification": (
            "In server-only mode, drop approved relay path, assert zero direct TCP attempts and "
            "pending retained in Windows outbox via read-only inspection, restore relay and confirm flush."
        ),
    },
    {
        "index": 4,
        "id": "linux_durable_relay_restart_persistence",
        "name": "Linux durable relay restart persistence",
        "status": "NOT_RUN",
        "requires_approval": True,
        "storage_scope": "linux_durable_relay_state_dir",
        "verification": (
            "While Windows recipient is stopped, submit via Linux relay, stop and restart Linux "
            "relay using the same durable --state-dir, restart Windows recipient, verify exact ID arrives."
        ),
    },
    {
        "index": 5,
        "id": "exactly_once_ack_zero_duplicates",
        "name": "Exactly-once ACK / zero duplicates",
        "status": "NOT_RUN",
        "requires_approval": True,
        "storage_scope": "cross_host_end_to_end",
        "verification": (
            "Track transport ACK, outbox acked_at, and recipient durable Board count separately; "
            "confirm matching ID sets, 0 duplicates, and 0 pending rows after settle."
        ),
    },
    {
        "index": 6,
        "id": "graph_observation",
        "name": "Graph observation",
        "status": "NOT_RUN",
        "requires_approval": True,
        "storage_scope": "windows_loopback_mcp",
        "verification": (
            "Query authenticated loopback /v1/graph on Windows MCP port and /health on metrics port; "
            "confirm expected paired nodes/edges and zero unapproved endpoints."
        ),
    },
    {
        "index": 7,
        "id": "wake_wait_mention_mock",
        "name": "Mention mock (wake_wait mock, zero real model calls)",
        "status": "NOT_RUN",
        "requires_approval": True,
        "storage_scope": "windows_loopback_mock_only",
        "verification": (
            "Exercise wake_wait mock only: wrong session rejected, non-target mention ignored, "
            "signed target mention wakes once, duplicate replay denied; model_invoked remains false."
        ),
    },
)


class ValidationError(Exception):
    """Fixed error code and static message only; never carries secrets or raw inputs."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def utc_now() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds")


def sha256_prefix(text: str, length: int = 16) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:length]


def no_duplicate_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValidationError("manifest_duplicate_key", "manifest contains duplicate JSON keys")
        out[key] = value
    return out


def is_symlink_or_reparse(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise ValidationError("path_stat_failed", "unable to inspect path metadata") from exc
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    return bool(file_attrs & FILE_ATTRIBUTE_REPARSE_POINT)


def ensure_no_reparse_in_chain(path: Path) -> None:
    current = path
    seen: set[str] = set()
    while True:
        key = str(current).lower()
        if key in seen:
            break
        seen.add(key)
        if is_symlink_or_reparse(current):
            raise ValidationError(
                "path_symlink_or_reparse_refused",
                "symlinks and reparse points are not allowed in validated paths",
            )
        parent = current.parent
        if parent == current:
            break
        current = parent


def normalize_slash_lower(raw: str) -> str:
    return raw.replace("\\", "/").rstrip("/").lower()


def _is_forbidden_normalized(norm: str, home_dot_peerpact: list[str]) -> str | None:
    if not norm:
        return "data_dir_empty"
    segments = [seg for seg in norm.split("/") if seg]
    if ".peerpact" in segments:
        return "data_dir_prod_peerpact_refused"
    if WINDOWS_USERS_DOT_PEERPACT_RE.match(norm) or POSIX_USERS_DOT_PEERPACT_RE.match(norm):
        return "data_dir_prod_peerpact_refused"
    for blocked in home_dot_peerpact:
        if norm == blocked or norm.startswith(blocked + "/"):
            return "data_dir_prod_peerpact_refused"
    for prefix in FORBIDDEN_EXACT_PREFIXES:
        if norm == prefix or norm.startswith(prefix + "/"):
            if "wakewait" in prefix:
                return "data_dir_waketrial_refused"
            return "data_dir_ai_community_refused"
    for token in FORBIDDEN_SUBSTRINGS:
        if token in norm:
            return "data_dir_waketrial_refused"
    return None


def _collect_home_dot_peerpact() -> list[str]:
    candidates: list[Path] = []
    try:
        candidates.append(Path.home() / ".peerpact")
    except RuntimeError:
        pass
    for env_key in ("USERPROFILE", "HOME"):
        val = os.environ.get(env_key)
        if val:
            candidates.append(Path(val) / ".peerpact")
    normalized: list[str] = []
    for cand in candidates:
        raw_norm = normalize_slash_lower(str(cand))
        if raw_norm and raw_norm not in normalized:
            normalized.append(raw_norm)
        try:
            resolved_norm = normalize_slash_lower(str(cand.resolve(strict=False)))
        except OSError:
            resolved_norm = ""
        if resolved_norm and resolved_norm not in normalized:
            normalized.append(resolved_norm)
    return normalized


def _is_absolute_local_path(raw: str) -> bool:
    if raw.startswith("\\\\") or raw.startswith("//"):
        return False  # Refuse UNC and Windows device paths
    if WINDOWS_DRIVE_RE.match(raw):
        return True
    if os.name != "nt" and raw.startswith("/"):
        return True
    # Also accept POSIX absolute paths in offline validation on Windows so ~/.peerpact
    # and /home/.../.peerpact tests behave deterministically.
    return raw.startswith("/")


def redact_path_display(raw_or_resolved: str) -> str:
    text = raw_or_resolved.replace("\\", "/")
    text = re.sub(r"(?i)^([a-z]:/users/)[^/]+", r"\1<USER>", text)
    text = re.sub(r"(?i)^(/home/)[^/]+", r"\1<USER>", text)
    text = SID_RE.sub("<SID>", text)
    return text


def assert_not_forbidden_output_path(path: Path) -> None:
    if is_symlink_or_reparse(path):
        raise ValidationError(
            "report_out_symlink_refused",
            "report output path must not be a symlink or reparse point",
        )
    home_blocked = _collect_home_dot_peerpact()
    raw_norm = normalize_slash_lower(str(path))
    resolved_norm = normalize_slash_lower(str(path.resolve(strict=False)))
    for candidate in (raw_norm, resolved_norm):
        reason = _is_forbidden_normalized(candidate, home_blocked)
        if reason is not None:
            raise ValidationError(
                "report_out_forbidden_dir",
                "report output path points into a forbidden production or trial directory",
            )


def validate_data_dir(raw: str, *, fresh_lab: bool) -> dict[str, Any]:
    if not isinstance(raw, str) or not raw or raw.strip() != raw:
        raise ValidationError("data_dir_invalid", "data_dir must be a non-empty trimmed path")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValidationError("data_dir_control_char", "data_dir must not contain control characters")

    expanded = raw
    if raw == "~" or raw.startswith("~/") or raw.startswith("~\\"):
        try:
            home_dir = str(Path.home())
        except RuntimeError as exc:
            raise ValidationError("data_dir_home_unknown", "unable to expand home directory") from exc
        suffix = raw[1:].lstrip("/\\")
        expanded = str(Path(home_dir) / suffix) if suffix else home_dir

    if expanded.startswith("\\\\") or expanded.startswith("//"):
        raise ValidationError("data_dir_unc_refused", "UNC and device paths are not allowed for data_dir")
    if not _is_absolute_local_path(expanded):
        raise ValidationError("data_dir_must_be_absolute", "data_dir must be an absolute local path")

    split_parts = [part for part in re.split(r"[\\/]+", expanded) if part]
    if ".." in split_parts:
        raise ValidationError("data_dir_traversal_refused", "data_dir must not contain '..' segments")

    home_blocked = _collect_home_dot_peerpact()
    raw_norm = normalize_slash_lower(expanded)
    reason = _is_forbidden_normalized(raw_norm, home_blocked)
    if reason is not None:
        raise ValidationError(reason, "data_dir is inside a forbidden production or trial location")

    if os.name != "nt" and WINDOWS_DRIVE_RE.match(expanded):
        # Cross-platform dry-run on POSIX cannot stat a Windows drive path.
        return {
            "exists": False,
            "fresh_lab": fresh_lab,
            "storage_class": "volatile_test_only",
            "path_sha256_16": sha256_prefix(raw_norm),
            "path_redacted": redact_path_display(expanded),
        }

    path = Path(expanded)
    resolved_norm = normalize_slash_lower(str(path.resolve(strict=False)))
    reason = _is_forbidden_normalized(resolved_norm, home_blocked)
    if reason is not None:
        raise ValidationError(reason, "resolved data_dir is inside a forbidden production or trial location")

    ensure_no_reparse_in_chain(path)

    exists = path.exists()
    entry_count = 0
    if exists:
        if not path.is_dir():
            raise ValidationError("data_dir_not_directory", "existing data_dir path is not a directory")
        try:
            entries = list(path.iterdir())
        except OSError as exc:
            raise ValidationError("data_dir_unreadable", "unable to list existing data_dir") from exc
        entry_count = len(entries)
        if entry_count > 0:
            lower_names = {entry.name.lower() for entry in entries}
            if lower_names & EXISTING_REPLICA_MARKERS:
                raise ValidationError(
                    "data_dir_existing_replica_refused",
                    "existing data_dir contains PeerPact replica state files",
                )
            if not fresh_lab:
                raise ValidationError(
                    "data_dir_non_empty_refused",
                    "existing non-empty data_dir refused unless --fresh-lab is explicitly set",
                )

    return {
        "exists": exists,
        "entry_count": entry_count,
        "fresh_lab": fresh_lab,
        "storage_class": "volatile_test_only",
        "path_sha256_16": sha256_prefix(resolved_norm),
        "path_redacted": redact_path_display(str(path.resolve(strict=False))),
    }


def _looks_like_obfuscated_ipv4(host: str) -> bool:
    labels = host.split(".")
    return bool(labels) and all(NUMERIC_LABEL_RE.match(label) for label in labels)


def validate_relay_url(raw: str, *, allow_private_ip: bool) -> dict[str, Any]:
    if not isinstance(raw, str) or not raw or len(raw) > MAX_RELAY_URL_LEN:
        raise ValidationError("relay_url_invalid_length", "relay_url must be 1..2048 characters")
    if "\\" in raw:
        raise ValidationError("relay_url_backslash_refused", "relay_url must not contain backslashes")
    if any(ord(ch) <= 32 or ord(ch) == 127 or ch.isspace() for ch in raw):
        raise ValidationError(
            "relay_url_whitespace_or_control",
            "relay_url must not contain whitespace or control characters",
        )
    if "?" in raw:
        raise ValidationError("relay_url_query_refused", "relay_url must not contain a query string")
    if "#" in raw:
        raise ValidationError("relay_url_fragment_refused", "relay_url must not contain a fragment")
    if "://" not in raw:
        raise ValidationError("relay_url_missing_scheme", "relay_url must include an explicit scheme")

    raw_scheme, rest = raw.split("://", 1)
    if raw_scheme not in ("http", "https"):
        raise ValidationError(
            "relay_url_scheme_refused",
            "relay_url scheme must be lowercase https:// or loopback http://127.0.0.1:<port>",
        )
    raw_authority = rest.split("/", 1)[0]
    if not raw_authority:
        raise ValidationError("relay_url_missing_host", "relay_url must specify a host")
    if "@" in raw_authority:
        raise ValidationError(
            "relay_url_userinfo_refused",
            "relay_url must not contain embedded userinfo or credentials",
        )
    if "%" in raw_authority:
        raise ValidationError(
            "relay_url_authority_encoding_refused",
            "relay_url authority must not contain percent-encoding or zone identifiers",
        )
    if raw_authority.endswith(":"):
        raise ValidationError("relay_url_empty_port", "relay_url must not have an empty port")

    parsed = urlsplit(raw)
    if parsed.scheme != raw_scheme:
        raise ValidationError("relay_url_scheme_mismatch", "relay_url scheme parsing mismatch")
    if parsed.username is not None or parsed.password is not None:
        raise ValidationError(
            "relay_url_userinfo_refused",
            "relay_url must not contain embedded userinfo or credentials",
        )
    if parsed.query or parsed.fragment:
        raise ValidationError("relay_url_query_or_fragment_refused", "relay_url query/fragment refused")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise ValidationError("relay_url_invalid_port", "relay_url port is invalid") from exc
    if explicit_port is not None and not (1 <= explicit_port <= 65535):
        raise ValidationError("relay_url_invalid_port", "relay_url port must be in 1..65535")

    host = parsed.hostname
    if not host:
        raise ValidationError("relay_url_missing_host", "relay_url must specify a valid host")
    if host.endswith("."):
        raise ValidationError("relay_url_trailing_dot_refused", "relay_url host must not end with '.'")

    path = parsed.path
    if path:
        if not SAFE_PATH_RE.match(path) or "//" in path:
            raise ValidationError("relay_url_invalid_path", "relay_url path contains unsafe characters")
        path_parts = [seg for seg in path.split("/") if seg]
        if any(seg in (".", "..") for seg in path_parts):
            raise ValidationError("relay_url_path_traversal_refused", "relay_url path must not contain dot segments")
    canonical_path = path.rstrip("/")

    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        if _looks_like_obfuscated_ipv4(host):
            raise ValidationError(
                "relay_url_obfuscated_ip_refused",
                "non-canonical numeric IP hosts are not allowed",
            )

    if raw_scheme == "http":
        if host != "127.0.0.1":
            raise ValidationError(
                "relay_url_http_non_loopback_refused",
                "http:// is only permitted for exact SSH-forwarded loopback http://127.0.0.1:<port>",
            )
        if explicit_port is None:
            raise ValidationError(
                "relay_url_http_port_required",
                "http://127.0.0.1 relay URL requires an explicit port",
            )
        transport_class = "ssh_loopback_forward"
        effective_port = explicit_port
    else:
        effective_port = explicit_port if explicit_port is not None else 443
        if ip_obj is not None:
            if ip_obj.is_unspecified:
                raise ValidationError(
                    "relay_url_unspecified_ip_refused",
                    "unspecified IP hosts such as 0.0.0.0 or :: are not allowed",
                )
            if not allow_private_ip:
                raise ValidationError(
                    "relay_url_bare_ip_refused",
                    "bare IP relay URLs are refused unless --allow-private-ip is set for RFC1918/Tailscale",
                )
            if not isinstance(ip_obj, ipaddress.IPv4Address):
                raise ValidationError(
                    "relay_url_ipv6_ip_refused",
                    "only RFC1918 or Tailscale 100.64.0.0/10 IPv4 literals are allowed with --allow-private-ip",
                )
            if not any(ip_obj in net for net in ALLOWED_PRIVATE_V4_NETS):
                raise ValidationError(
                    "relay_url_non_private_ip_refused",
                    "bare IP is outside RFC1918 and Tailscale 100.64.0.0/10",
                )
            transport_class = "private_https_ip_rfc1918_or_tailscale"
        else:
            if not DNS_HOST_RE.match(host):
                raise ValidationError(
                    "relay_url_invalid_hostname",
                    "https:// host must be a lowercase multi-label DNS hostname",
                )
            if host == "localhost" or host.endswith(".localhost"):
                raise ValidationError(
                    "relay_url_localhost_dns_refused",
                    "use http://127.0.0.1:<port> for SSH loopback forwarding instead of localhost DNS",
                )
            last_label = host.rsplit(".", 1)[-1]
            if last_label.isdigit():
                raise ValidationError(
                    "relay_url_obfuscated_ip_refused",
                    "numeric TLD / non-canonical IP hosts are not allowed",
                )
            transport_class = "approved_private_https_dns"

    canonical_for_hash = f"{raw_scheme}://{host}:{effective_port}{canonical_path}"
    return {
        "scheme": raw_scheme,
        "port": effective_port,
        "explicit_port": explicit_port is not None,
        "has_base_path": bool(canonical_path),
        "transport_class": transport_class,
        "allow_private_ip": allow_private_ip,
        "endpoint_sha256_16": sha256_prefix(canonical_for_hash),
    }


def validate_node_binary(raw_path: str, expected_sha256: str) -> dict[str, Any]:
    if not isinstance(expected_sha256, str) or not SHA256_RE.match(expected_sha256):
        raise ValidationError(
            "node_sha256_invalid",
            "node_sha256 must be a 64-character lowercase hex SHA-256 digest",
        )
    if not isinstance(raw_path, str) or not raw_path or raw_path.strip() != raw_path:
        raise ValidationError("node_bin_invalid", "node_bin must be a non-empty trimmed path")

    path = Path(raw_path)
    if is_symlink_or_reparse(path):
        raise ValidationError("node_bin_symlink_refused", "node_bin must not be a symlink or reparse point")
    if not path.is_file():
        raise ValidationError("node_bin_missing", "node_bin does not exist or is not a regular file")

    size = path.stat().st_size
    if size < 64 or size > MAX_BINARY_BYTES:
        raise ValidationError("node_bin_size_invalid", "node_bin size is outside allowed bounds")

    with path.open("rb") as handle:
        actual_sha256 = hashlib.file_digest(handle, "sha256").hexdigest()
        if not hmac.compare_digest(actual_sha256, expected_sha256):
            raise ValidationError("node_sha256_mismatch", "node_bin SHA-256 does not match node_sha256")

        handle.seek(0)
        dos = handle.read(64)
        if len(dos) < 64 or dos[:2] != b"MZ":
            raise ValidationError("node_bin_not_pe", "node_bin is missing the MZ/PE Windows header")
        pe_offset = int.from_bytes(dos[60:64], "little")
        if pe_offset < 64 or pe_offset + 6 > size:
            raise ValidationError("node_bin_corrupt_pe_offset", "node_bin has an invalid PE header offset")

        handle.seek(pe_offset)
        pe_header = handle.read(6)
        if len(pe_header) < 6 or pe_header[:4] != b"PE\x00\x00":
            raise ValidationError("node_bin_not_pe", "node_bin is missing the PE signature")
        machine = int.from_bytes(pe_header[4:6], "little")
        if machine != PE_MACHINE_X86_64:
            raise ValidationError(
                "node_bin_arch_mismatch",
                "node_bin PE machine type is not x86_64 (0x8664)",
            )

        pe_format = "unknown"
        if pe_offset + 26 <= size:
            handle.seek(pe_offset + 24)
            opt_magic = handle.read(2)
            if len(opt_magic) == 2:
                magic_val = int.from_bytes(opt_magic, "little")
                if magic_val == 0x020B:
                    pe_format = "PE32+"
                elif magic_val == 0x010B:
                    pe_format = "PE32"

    return {
        "file_name": path.name,
        "bytes": size,
        "sha256": actual_sha256,
        "pe_x86_64": True,
        "pe_machine_hex": "0x8664",
        "pe_format": pe_format,
    }


def validate_commit(raw: str) -> str:
    if not isinstance(raw, str) or not COMMIT_RE.match(raw):
        raise ValidationError(
            "source_commit_invalid",
            "source_commit must be a 40-character lowercase hex Git commit SHA",
        )
    return raw


def validate_project_id(raw: str) -> str:
    if not isinstance(raw, str) or not PROJECT_ID_RE.match(raw):
        raise ValidationError(
            "project_id_invalid",
            "project_id must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}",
        )
    if HEX32_RE.search(raw):
        raise ValidationError("project_id_secret_like", "project_id must not embed 32+ hex token strings")
    return raw


def validate_approval_ref(raw: str) -> str:
    if not isinstance(raw, str) or not APPROVAL_REF_RE.match(raw):
        raise ValidationError(
            "approval_ref_invalid",
            "approval_ref is missing or does not match safe reference format",
        )
    if raw.lower() in PLACEHOLDER_APPROVALS:
        raise ValidationError(
            "approval_ref_placeholder_refused",
            "approval_ref must reference an explicit Shiro lock, not a placeholder",
        )
    if HEX32_RE.search(raw):
        raise ValidationError(
            "approval_ref_secret_like",
            "approval_ref must not contain 32+ hex strings resembling tokens or keys",
        )
    return raw


def build_checklist() -> list[dict[str, Any]]:
    return [dict(item) for item in CHECKLIST_TEMPLATE]


def assert_clean_output(payload: dict[str, Any]) -> str:
    serialized = json.dumps(payload, indent=2, ensure_ascii=True)
    for pattern in SECRET_OUTPUT_PATTERNS:
        if pattern.search(serialized):
            raise ValidationError(
                "output_redaction_check_failed",
                "output failed redaction guard; refusing to emit potential secret or SID",
            )
    return serialized


def load_manifest(manifest_path: Path, expected_sha256: str | None) -> tuple[dict[str, Any], str]:
    if is_symlink_or_reparse(manifest_path):
        raise ValidationError("manifest_symlink_refused", "manifest must not be a symlink or reparse point")
    if not manifest_path.is_file():
        raise ValidationError("manifest_missing", "manifest file does not exist")
    size = manifest_path.stat().st_size
    if size <= 0 or size > MAX_MANIFEST_BYTES:
        raise ValidationError("manifest_size_invalid", "manifest file size is outside allowed bounds")

    raw = manifest_path.read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    if expected_sha256 is not None:
        if not SHA256_RE.match(expected_sha256):
            raise ValidationError(
                "manifest_sha256_invalid",
                "manifest_sha256 must be a 64-character lowercase hex SHA-256 digest",
            )
        if not hmac.compare_digest(actual_sha, expected_sha256):
            raise ValidationError("manifest_sha256_mismatch", "manifest SHA-256 mismatch")

    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicate_fields)
    except ValidationError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError("manifest_invalid_json", "manifest is not valid UTF-8 JSON") from exc

    if not isinstance(data, dict):
        raise ValidationError("manifest_not_object", "manifest JSON root must be an object")
    unknown = set(data) - MANIFEST_ALLOWED_KEYS
    if unknown:
        raise ValidationError("manifest_unknown_keys", "manifest contains unexpected keys")
    for key in MANIFEST_REQUIRED_STR_KEYS:
        if key not in data or not isinstance(data[key], str):
            raise ValidationError("manifest_missing_field", f"manifest missing string field '{key}'")
    for key in MANIFEST_BOOL_KEYS:
        if key in data and type(data[key]) is not bool:
            raise ValidationError("manifest_invalid_bool", f"manifest field '{key}' must be boolean")
    return data, actual_sha


def validate_config(
    *,
    source_commit: str | None,
    node_bin: str | None,
    node_sha256: str | None,
    data_dir: str | None,
    relay_url: str | None,
    project_id: str | None,
    approval_ref: str | None,
    allow_private_ip: bool = False,
    fresh_lab: bool = False,
    manifest_sha256: str | None = None,
) -> dict[str, Any]:
    missing = [
        name
        for name, value in (
            ("source_commit", source_commit),
            ("node_bin", node_bin),
            ("node_sha256", node_sha256),
            ("data_dir", data_dir),
            ("relay_url", relay_url),
            ("project_id", project_id),
            ("approval_ref", approval_ref),
        )
        if value is None
    ]
    if missing:
        raise ValidationError("missing_required_arg", f"missing required input '{missing[0]}'")

    assert source_commit is not None
    assert node_bin is not None
    assert node_sha256 is not None
    assert data_dir is not None
    assert relay_url is not None
    assert project_id is not None
    assert approval_ref is not None

    clean_commit = validate_commit(source_commit)
    clean_project = validate_project_id(project_id)
    clean_approval = validate_approval_ref(approval_ref)
    data_info = validate_data_dir(data_dir, fresh_lab=fresh_lab)
    relay_info = validate_relay_url(relay_url, allow_private_ip=allow_private_ip)
    bin_info = validate_node_binary(node_bin, node_sha256)

    return {
        "schema": 1,
        "kit": "pp-win-06-m4-crosshost-prep",
        "mode": "dry-run",
        "status": "PASS",
        "generated_at_utc": utc_now(),
        "manifest_sha256": manifest_sha256,
        "source_commit": clean_commit,
        "project_id": clean_project,
        "approval_ref": clean_approval,
        "node_binary": bin_info,
        "data_dir": data_info,
        "relay": relay_info,
        "scope": dict(BASE_SCOPE),
        "checklist": build_checklist(),
    }


def make_synthetic_pe(path: Path, *, machine: int = PE_MACHINE_X86_64, magic: int = 0x020B) -> str:
    pe_offset = 0x80
    buf = bytearray(pe_offset + 64)
    buf[0:2] = b"MZ"
    buf[60:64] = pe_offset.to_bytes(4, "little")
    buf[pe_offset : pe_offset + 4] = b"PE\x00\x00"
    buf[pe_offset + 4 : pe_offset + 6] = machine.to_bytes(2, "little")
    buf[pe_offset + 24 : pe_offset + 26] = magic.to_bytes(2, "little")
    path.write_bytes(bytes(buf))
    return hashlib.sha256(bytes(buf)).hexdigest()


def run_self_tests() -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    valid_commit = "c7915b86a68e35255ddd088d5663fb311f737dc6"
    valid_project = "pp06-crosshost-lab"
    valid_approval = "SHIRO-LOCK-20261224-01"

    with tempfile.TemporaryDirectory(prefix="pp-win06-m4-selftest-") as tmp:
        root = Path(tmp)
        pe_path = root / "peerpact-node.exe"
        pe_sha = make_synthetic_pe(pe_path)
        arm_pe_path = root / "peerpact-node-arm64.exe"
        arm_pe_sha = make_synthetic_pe(arm_pe_path, machine=0xAA64)
        elf_path = root / "peerpact-node-elf"
        elf_bytes = b"\x7fELF\x02\x01" + b"\x00" * 128
        elf_path.write_bytes(elf_bytes)
        elf_sha = hashlib.sha256(elf_bytes).hexdigest()

        fresh_dir = root / "fresh-win-lab"
        non_empty_clean = root / "non-empty-clean"
        non_empty_clean.mkdir()
        (non_empty_clean / "note.txt").write_text("lab marker", encoding="utf-8")
        non_empty_db = root / "non-empty-db"
        non_empty_db.mkdir()
        (non_empty_db / "replica.db").write_bytes(b"SQLite format 3\x00")

        base_kwargs = {
            "source_commit": valid_commit,
            "node_bin": str(pe_path),
            "node_sha256": pe_sha,
            "data_dir": str(fresh_dir),
            "relay_url": "http://127.0.0.1:18443",
            "project_id": valid_project,
            "approval_ref": valid_approval,
        }

        def expect_pass(name: str, overrides: dict[str, Any], check_fn=None) -> None:
            kwargs = {**base_kwargs, **overrides}
            try:
                report = validate_config(**kwargs)
                serialized = assert_clean_output(report)
                if check_fn is not None:
                    check_fn(report, serialized)
                results.append({"test": name, "status": "PASS"})
            except Exception as exc:  # noqa: BLE001 - report test failure cleanly
                code = getattr(exc, "code", type(exc).__name__)
                results.append({"test": name, "status": "FAIL", "reason": code})

        def expect_refused(name: str, overrides: dict[str, Any], expected_code: str, forbid_substr: str = "") -> None:
            kwargs = {**base_kwargs, **overrides}
            try:
                validate_config(**kwargs)
                results.append({"test": name, "status": "FAIL", "reason": "unexpected_pass"})
            except ValidationError as exc:
                if exc.code != expected_code:
                    results.append(
                        {"test": name, "status": "FAIL", "reason": f"got_{exc.code}_want_{expected_code}"}
                    )
                    return
                if forbid_substr and (forbid_substr in exc.message or forbid_substr in exc.code):
                    results.append({"test": name, "status": "FAIL", "reason": "secret_leaked_in_error"})
                    return
                results.append({"test": name, "status": "PASS", "rejected_code": exc.code})

        def check_scope_and_checklist(report: dict[str, Any], _serialized: str) -> None:
            scope = report["scope"]
            assert scope["linux_relay_storage"] == "durable"
            assert scope["windows_local_storage"] == "volatile_test_only"
            assert scope["model_invoked"] is False
            assert scope["live_execution"] == "NOT_RUN_AWAITING_SHIRO_LOCK"
            assert scope["network_sockets_opened"] == 0
            assert scope["processes_spawned"] == 0
            assert scope["secrets_stored"] is False
            checklist = report["checklist"]
            assert len(checklist) == 7
            assert [item["index"] for item in checklist] == [1, 2, 3, 4, 5, 6, 7]
            assert all(item["status"] == "NOT_RUN" for item in checklist)
            assert report["node_binary"]["pe_x86_64"] is True
            assert report["node_binary"]["pe_format"] == "PE32+"

        expect_pass("valid_loopback_forward_config", {}, check_scope_and_checklist)
        expect_pass(
            "valid_https_private_dns_config",
            {"relay_url": "https://relay.internal.example:8443/"},
            lambda r, _s: _assert(r["relay"]["transport_class"] == "approved_private_https_dns"),
        )
        expect_pass(
            "valid_https_rfc1918_with_flag",
            {"relay_url": "https://10.20.30.40:8443", "allow_private_ip": True},
            lambda r, _s: _assert(r["relay"]["transport_class"] == "private_https_ip_rfc1918_or_tailscale"),
        )
        expect_pass(
            "valid_https_tailscale_cgnat_with_flag",
            {"relay_url": "https://100.64.12.34:8443", "allow_private_ip": True},
            lambda r, _s: _assert(r["relay"]["transport_class"] == "private_https_ip_rfc1918_or_tailscale"),
        )
        expect_pass(
            "valid_non_empty_fresh_lab_opt_in",
            {"data_dir": str(non_empty_clean), "fresh_lab": True},
        )

        expect_refused("refuses_tilde_prod_peerpact", {"data_dir": "~/.peerpact"}, "data_dir_prod_peerpact_refused")
        expect_refused(
            "refuses_windows_users_prod_peerpact",
            {"data_dir": r"C:\Users\ExampleUser\.peerpact\sub"},
            "data_dir_prod_peerpact_refused",
        )
        expect_refused(
            "refuses_waketrial_root",
            {"data_dir": r"D:\PeerPact-WakeWait-1224-trial"},
            "data_dir_waketrial_refused",
        )
        expect_refused(
            "refuses_waketrial_hash_token",
            {"data_dir": str(root / "copy-2f72f9d1-lab")},
            "data_dir_waketrial_refused",
        )
        expect_refused(
            "refuses_ai_community",
            {"data_dir": r"D:\AI-Community\peerpact"},
            "data_dir_ai_community_refused",
        )
        expect_refused(
            "refuses_non_empty_without_fresh_lab",
            {"data_dir": str(non_empty_clean), "fresh_lab": False},
            "data_dir_non_empty_refused",
        )
        expect_refused(
            "refuses_existing_replica_even_with_fresh_lab",
            {"data_dir": str(non_empty_db), "fresh_lab": True},
            "data_dir_existing_replica_refused",
        )
        expect_refused(
            "refuses_unc_data_dir",
            {"data_dir": r"\\server\share\lab"},
            "data_dir_unc_refused",
        )
        expect_refused(
            "refuses_http_public_host",
            {"relay_url": "http://public.example.com"},
            "relay_url_http_non_loopback_refused",
        )
        expect_refused(
            "refuses_http_private_ip_even_with_flag",
            {"relay_url": "http://10.0.0.5:8080", "allow_private_ip": True},
            "relay_url_http_non_loopback_refused",
        )
        expect_refused(
            "refuses_http_loopback_missing_port",
            {"relay_url": "http://127.0.0.1"},
            "relay_url_http_port_required",
        )
        expect_refused(
            "refuses_http_zero_addr",
            {"relay_url": "http://0.0.0.0:8080"},
            "relay_url_http_non_loopback_refused",
        )
        expect_refused(
            "refuses_https_zero_addr_even_with_flag",
            {"relay_url": "https://0.0.0.0:8443", "allow_private_ip": True},
            "relay_url_unspecified_ip_refused",
        )
        expect_refused(
            "refuses_https_bare_ip_without_flag",
            {"relay_url": "https://10.20.30.40:8443", "allow_private_ip": False},
            "relay_url_bare_ip_refused",
        )
        expect_refused(
            "refuses_https_public_ip_with_flag",
            {"relay_url": "https://8.8.8.8:8443", "allow_private_ip": True},
            "relay_url_non_private_ip_refused",
        )
        expect_refused(
            "refuses_obfuscated_decimal_ip",
            {"relay_url": "https://2130706433:8443", "allow_private_ip": True},
            "relay_url_obfuscated_ip_refused",
        )
        expect_refused(
            "refuses_query_in_url",
            {"relay_url": "https://relay.internal.example/v1?x=1"},
            "relay_url_query_refused",
        )
        expect_refused(
            "refuses_fragment_in_url",
            {"relay_url": "https://relay.internal.example/#frag"},
            "relay_url_fragment_refused",
        )
        expect_refused(
            "refuses_userinfo_in_url_without_echo",
            {"relay_url": "https://alice:topsecretpass@relay.internal.example"},
            "relay_url_userinfo_refused",
            forbid_substr="topsecretpass",
        )
        expect_refused(
            "refuses_wrong_sha256",
            {"node_sha256": "0" * 64},
            "node_sha256_mismatch",
        )
        expect_refused(
            "refuses_wrong_pe_arch_arm64",
            {"node_bin": str(arm_pe_path), "node_sha256": arm_pe_sha},
            "node_bin_arch_mismatch",
        )
        expect_refused(
            "refuses_non_pe_elf_binary",
            {"node_bin": str(elf_path), "node_sha256": elf_sha},
            "node_bin_not_pe",
        )
        expect_refused(
            "refuses_missing_commit",
            {"source_commit": None},
            "missing_required_arg",
        )
        expect_refused(
            "refuses_short_commit",
            {"source_commit": "c7915b86"},
            "source_commit_invalid",
        )
        expect_refused(
            "refuses_missing_approval",
            {"approval_ref": None},
            "missing_required_arg",
        )
        expect_refused(
            "refuses_placeholder_approval",
            {"approval_ref": "TBD"},
            "approval_ref_placeholder_refused",
        )
        expect_refused(
            "refuses_secret_like_approval",
            {"approval_ref": "a" * 32},
            "approval_ref_secret_like",
        )

        # Manifest tests (duplicate JSON keys & valid manifest with pinned SHA-256)
        manifest_path = root / "crosshost-manifest.json"
        manifest_body = json.dumps(base_kwargs, indent=2).encode("utf-8")
        manifest_path.write_bytes(manifest_body)
        manifest_sha = hashlib.sha256(manifest_body).hexdigest()
        try:
            loaded, actual_sha = load_manifest(manifest_path, manifest_sha)
            assert actual_sha == manifest_sha
            report = validate_config(**loaded, manifest_sha256=actual_sha)
            assert_clean_output(report)
            results.append({"test": "valid_manifest_with_pinned_sha256", "status": "PASS"})
        except Exception as exc:  # noqa: BLE001
            results.append(
                {"test": "valid_manifest_with_pinned_sha256", "status": "FAIL", "reason": str(exc)}
            )

        dup_manifest = root / "dup-manifest.json"
        dup_manifest.write_text(
            '{"source_commit":"' + valid_commit + '","source_commit":"' + valid_commit + '"}',
            encoding="utf-8",
        )
        try:
            load_manifest(dup_manifest, None)
            results.append({"test": "refuses_duplicate_manifest_keys", "status": "FAIL", "reason": "unexpected_pass"})
        except ValidationError as exc:
            ok = exc.code == "manifest_duplicate_key"
            results.append(
                {
                    "test": "refuses_duplicate_manifest_keys",
                    "status": "PASS" if ok else "FAIL",
                    "rejected_code": exc.code,
                }
            )

        # Redaction guard test: synthetic SID must be blocked before output
        try:
            fake_sid = "S-1-5-21-" + "1234567890-1234567890-1234567890-1001"
            assert_clean_output({"leak": fake_sid})
            results.append({"test": "redaction_guard_blocks_raw_sid", "status": "FAIL", "reason": "unexpected_pass"})
        except ValidationError as exc:
            ok = exc.code == "output_redaction_check_failed"
            results.append(
                {
                    "test": "redaction_guard_blocks_raw_sid",
                    "status": "PASS" if ok else "FAIL",
                    "rejected_code": exc.code,
                }
            )

    passed = sum(1 for item in results if item["status"] == "PASS")
    failed = len(results) - passed
    return {
        "schema": 1,
        "kit": "pp-win-06-m4-crosshost-prep",
        "mode": "self-test",
        "status": "PASS" if failed == 0 else "FAIL",
        "total": len(results),
        "passed": passed,
        "failed": failed,
        "scope": dict(BASE_SCOPE),
        "results": results,
    }


def _assert(condition: bool) -> None:
    if not condition:
        raise ValidationError("assertion_failed", "self-test assertion failed")


def _merge_manifest_and_args(args: argparse.Namespace) -> dict[str, Any]:
    manifest_sha: str | None = None
    manifest_data: dict[str, Any] = {}
    if args.manifest is not None:
        manifest_data, manifest_sha = load_manifest(Path(args.manifest), args.manifest_sha256)

    merged: dict[str, Any] = {}
    for key in MANIFEST_REQUIRED_STR_KEYS:
        cli_val = getattr(args, key)
        man_val = manifest_data.get(key)
        if man_val is not None and cli_val is not None and man_val != cli_val:
            raise ValidationError(
                "manifest_cli_conflict",
                f"CLI argument '{key}' disagrees with manifest value",
            )
        merged[key] = cli_val if cli_val is not None else man_val

    for key in MANIFEST_BOOL_KEYS:
        cli_val = bool(getattr(args, key))
        man_val = bool(manifest_data.get(key, False))
        merged[key] = cli_val or man_val

    merged["manifest_sha256"] = manifest_sha
    return merged


def write_report(report_out: str, serialized: str) -> None:
    out_path = Path(report_out)
    assert_not_forbidden_output_path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(serialized + "\n")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Offline preparation validator for PP-WIN-06 M4 Windows <-> Linux cross-host acceptance."
    )
    parser.add_argument(
        "--mode",
        choices=("dry-run", "self-test"),
        default="dry-run",
        help="Execution mode (default: dry-run; both modes are strictly offline).",
    )
    parser.add_argument("--manifest", help="Optional JSON manifest file containing run parameters.")
    parser.add_argument("--manifest-sha256", help="Optional pinned SHA-256 of --manifest.")
    parser.add_argument("--source-commit", help="40-hex lowercase source commit locked by Shiro.")
    parser.add_argument("--node-bin", help="Path to Windows x86_64 peerpact-node.exe binary.")
    parser.add_argument("--node-sha256", help="Expected 64-hex lowercase SHA-256 of --node-bin.")
    parser.add_argument("--data-dir", help="Fresh lab Windows data directory (never prod/trial).")
    parser.add_argument(
        "--relay-url",
        help="Approved private https:// relay URL or http://127.0.0.1:<port> SSH forward.",
    )
    parser.add_argument("--project-id", help="Synthetic lab project identifier.")
    parser.add_argument("--approval-ref", help="Shiro scope/endpoint/source approval reference ID.")
    parser.add_argument(
        "--allow-private-ip",
        action="store_true",
        help="Allow bare IPv4 literals only within RFC1918 or Tailscale 100.64.0.0/10 (https:// only).",
    )
    parser.add_argument(
        "--fresh-lab",
        action="store_true",
        help="Explicitly allow an existing non-empty directory that contains no PeerPact replica files.",
    )
    parser.add_argument("--report-out", help="Optional output path for the redacted JSON report.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.mode == "self-test":
            payload = run_self_tests()
            serialized = assert_clean_output(payload)
            if args.report_out:
                write_report(args.report_out, serialized)
            print(serialized)
            return 0 if payload["status"] == "PASS" else 1

        merged = _merge_manifest_and_args(args)
        payload = validate_config(**merged)
        serialized = assert_clean_output(payload)
        if args.report_out:
            write_report(args.report_out, serialized)
        print(serialized)
        return 0
    except ValidationError as exc:
        failure_payload = {
            "schema": 1,
            "kit": "pp-win-06-m4-crosshost-prep",
            "mode": args.mode,
            "status": "FAIL",
            "generated_at_utc": utc_now(),
            "error_code": exc.code,
            "error": exc.message,
            "scope": dict(BASE_SCOPE),
        }
        serialized = assert_clean_output(failure_payload)
        if args.report_out:
            try:
                write_report(args.report_out, serialized)
            except ValidationError:
                pass
        print(serialized)
        return 1


if __name__ == "__main__":
    sys.exit(main())
