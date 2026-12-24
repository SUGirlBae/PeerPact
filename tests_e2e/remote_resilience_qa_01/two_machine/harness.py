#!/usr/bin/env python3
"""Fail-closed cross-platform harness for PeerPact two-machine acceptance.

Scope: Windows client (peerpact-node.exe) <-> Linux durable relay
(peerpact-relay server), plus optional second Linux peer.

This script uses Python 3.11+ standard library only and NEVER:
  - invokes wake_wait, wake-wait-mcp.mjs, adapters, hooks, or AI models
  - binds peerpact-relay server to 0.0.0.0 or any non-loopback address
  - touches historical trial data (e.g. 2f72f9d1, WakeWait, WakeTrial)
  - logs bearer tokens, private keys, signing secrets, capabilities, or
    operator-private paths
  - grants release approval (release_approval is always "BLOCKED")
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import platform
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

BASELINE_COMMIT = "fb8e8f4f32b71f421406d30cdbd41e1557c50383"
PRODUCTION_PORTS = frozenset({8787, 8788, 8789, 8790})
TRIAL_MARKERS = (
    "2f72f9d1",
    "wakewait",
    "waketrial",
    "wake-wait-1224",
    "wake_trial",
)
FORBIDDEN_ACTIONS = frozenset(
    {
        "wake_wait",
        "wake-wait",
        "wake-wait-mcp",
        "wake-wait-mcp.mjs",
        "adapter",
        "invoke_adapter",
        "run_wake_wait",
        "model_call",
        "call_model",
        "retry_historical",
        "reissue_auth_card",
        "reset_queue",
    }
)
PLACEHOLDER_APPROVALS = frozenset(
    {
        "tbd",
        "todo",
        "none",
        "n/a",
        "na",
        "pending",
        "unknown",
        "placeholder",
        "example",
        "test",
    }
)
ALLOWED_MODES = frozenset({"p2p_only", "server_only", "hybrid"})
NODE_WAKE_MARKERS = (
    b"/v1/wake/register-wait",
    b"/v1/wake/wait",
    b"wake_wait.v1.",
)
ADAPTER_WAKE_MARKERS = (
    b"wake_wait",
    b"/v1/wake/wait",
)
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
FP8_RE = re.compile(r"^[0-9a-f]{8}$")
SENSITIVE_KEY_RE = re.compile(
    r"(token|secret|private[_-]?key|signing[_-]?key|signing[_-]?secret|"
    r"bearer|password|passwd|capability|capabilities|authorization|"
    r"api[_-]?key|auth[_-]?card|cookie|session[_-]?key|credential)",
    re.IGNORECASE,
)
# Patterns assembled cleanly so static secret scanners never mistake regexes for secrets.
PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
AUTH_BEARER_RE = re.compile(
    r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;}]+"
)
BEARER_RE = re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{6,}")
TOKEN_PREFIX_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|sk-[A-Za-z0-9_-]{8,})"
)
SENSITIVE_KV_RE = re.compile(
    r"(?i)\b((?:PEERPACT_)?(?:RELAY_TOKEN|CONTROL_TOKEN|BEARER_TOKEN|API_KEY|"
    r"SIGNING_SECRET|PRIVATE_KEY|CAPABILITY|PASSWORD)\s*[=:]\s*)([\"']?)[^\s\"',;}]+\2"
)
UNIX_USER_PATH_RE = re.compile(r"(?:/home|/Users)/[A-Za-z0-9._-]+(?:/[^\s\"',;)}\]]*)?")
WIN_USER_PATH_RE = re.compile(
    r"[A-Za-z]:\\Users\\[^\\/:*?\"<>|\r\n]+(?:\\[^\s\"',;)}\]]*)?"
)
WIN_TRIAL_PATH_RE = re.compile(r"[A-Za-z]:\\PeerPact-[^\s\"',;)}\]]*", re.IGNORECASE)
SAFE_DIGEST_KEYS = frozenset(
    {
        "sha256",
        "manifest_sha256",
        "node_sha256",
        "relay_sha256",
        "wake_wait_sha256",
        "commit",
        "approved_commit",
        "pubkey_hex",
        "message_id_sha256",
    }
)


class GuardrailError(ValueError):
    """Raised when any fail-closed safety or verification guardrail fails."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _sha256_file(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            total += len(chunk)
            digest.update(chunk)
    return total, digest.hexdigest()


def _detect_host_os_arch() -> tuple[str, str]:
    sys_name = platform.system().lower()
    if sys_name == "windows":
        os_name = "windows"
    elif sys_name == "linux":
        os_name = "linux"
    else:
        os_name = sys_name
    machine = platform.machine().lower()
    if machine in {"x86_64", "amd64"}:
        arch = "x86_64"
    elif machine in {"aarch64", "arm64"}:
        arch = "aarch64"
    else:
        arch = machine
    return os_name, arch


def refuse_forbidden_action(action: str) -> None:
    normalized = action.strip().lower().replace("-", "_")
    raw_lower = action.strip().lower()
    if (
        normalized in FORBIDDEN_ACTIONS
        or raw_lower in FORBIDDEN_ACTIONS
        or "wake_wait" in normalized
        or "wake-wait-mcp" in raw_lower
    ):
        raise GuardrailError(f"forbidden action refused: {action}")


def check_no_trial_markers(value: str, label: str) -> None:
    lowered = value.lower()
    for marker in TRIAL_MARKERS:
        if marker in lowered:
            raise GuardrailError(
                f"{label} matches forbidden historical trial marker '{marker}'"
            )


def validate_project_id(project_id: str) -> str:
    if (
        not project_id
        or len(project_id) > 256
        or project_id.strip() != project_id
        or any(ord(c) < 32 or ord(c) == 127 or c in "/\\" for c in project_id)
    ):
        raise GuardrailError("invalid project_id")
    check_no_trial_markers(project_id, "project_id")
    return project_id


def _validate_url_common(raw: str, allowed_schemes: frozenset[str], label: str) -> str:
    if (
        not raw
        or len(raw) > 2048
        or "\\" in raw
        or "?" in raw
        or "#" in raw
        or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in raw)
    ):
        raise GuardrailError(f"invalid {label}")
    check_no_trial_markers(raw, label)
    if "://" not in raw:
        raise GuardrailError(f"invalid {label}: missing scheme")
    scheme, rest = raw.split("://", 1)
    if scheme not in allowed_schemes:
        raise GuardrailError(f"invalid {label}: unsupported scheme")
    authority = rest.split("/", 1)[0]
    if "@" in authority or not authority:
        raise GuardrailError(f"invalid {label}: credentials or empty host forbidden")
    parsed = urllib.parse.urlsplit(raw)
    if (
        parsed.scheme != scheme
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or not parsed.hostname
    ):
        raise GuardrailError(f"invalid {label}")
    if ".." in parsed.path.split("/"):
        raise GuardrailError(f"invalid {label}: path traversal forbidden")
    try:
        port = parsed.port
    except ValueError as exc:
        raise GuardrailError(f"invalid {label}: bad port") from exc
    if port == 0:
        raise GuardrailError(f"invalid {label}: port 0 forbidden")
    if scheme == "http":
        host = parsed.hostname.strip("[]")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError as exc:
            raise GuardrailError(
                f"invalid {label}: plain http requires numeric loopback IP"
            ) from exc
        if not ip.is_loopback or ip.is_unspecified:
            raise GuardrailError(
                f"invalid {label}: plain http requires numeric loopback IP"
            )
    return raw.rstrip("/")


def validate_approved_endpoint(raw: str) -> str:
    """Accept remote TLS (https://, wss://) or numeric loopback http:// (SSH forward)."""
    return _validate_url_common(
        raw, frozenset({"https", "wss", "http"}), "approved_endpoint"
    )


def validate_project_server_base(raw: str) -> str:
    """Mirror crates/peerpact-node/src/project_transport_policy.rs canonical_server."""
    return _validate_url_common(raw, frozenset({"https", "http"}), "server_base")


def validate_loopback_mcp_url(raw: str) -> str:
    canonical = _validate_url_common(raw, frozenset({"http"}), "mcp_base_url")
    parsed = urllib.parse.urlsplit(canonical)
    if parsed.path not in ("", "/"):
        raise GuardrailError("invalid mcp_base_url: unexpected path")
    port = parsed.port
    if port is None or port in PRODUCTION_PORTS:
        raise GuardrailError(
            "invalid mcp_base_url: explicit non-production loopback port required (refusing 8787..8790)"
        )
    return canonical


def validate_operator_approval_ref(ref: str | None) -> str:
    if ref is None:
        raise GuardrailError(
            "live mode requires explicit --operator-approval-ref from Hung or Shiro"
        )
    cleaned = ref.strip()
    if len(cleaned) < 6 or len(cleaned) > 256:
        raise GuardrailError("operator_approval_ref must be 6..256 characters")
    if any(ord(c) < 32 or ord(c) == 127 for c in cleaned):
        raise GuardrailError("operator_approval_ref contains control characters")
    check_no_trial_markers(cleaned, "operator_approval_ref")
    lowered = cleaned.lower()
    if lowered in PLACEHOLDER_APPROVALS:
        raise GuardrailError("operator_approval_ref cannot be a placeholder")
    if not any(approver in lowered for approver in ("hung", "hùng", "shiro")):
        raise GuardrailError(
            "operator_approval_ref must reference explicit Hung or Shiro approval"
        )
    return cleaned


def validate_live_approval(
    approved_endpoint: str | None, operator_approval_ref: str | None
) -> tuple[str, str]:
    if not approved_endpoint:
        raise GuardrailError(
            "live mode requires both --approved-endpoint and --operator-approval-ref"
        )
    endpoint = validate_approved_endpoint(approved_endpoint)
    approval = validate_operator_approval_ref(operator_approval_ref)
    return endpoint, approval


def validate_relay_bind(bind_ip: str, port: int) -> tuple[str, int]:
    if not bind_ip or any(c.isspace() for c in bind_ip):
        raise GuardrailError("relay bind address must be a numeric loopback IP")
    try:
        ip = ipaddress.ip_address(bind_ip)
    except ValueError as exc:
        raise GuardrailError(
            f"relay bind address must be numeric loopback IP (got non-IP)"
        ) from exc
    if ip.is_unspecified or not ip.is_loopback:
        raise GuardrailError(
            "refusing non-loopback bind on peerpact-relay server; use 127.0.0.1 or ::1"
        )
    if not _is_int(port) or not (1 <= port <= 65535):
        raise GuardrailError("relay port must be an integer in 1..65535")
    if port in PRODUCTION_PORTS:
        raise GuardrailError(
            f"refusing default production port {port}; use an isolated lab port"
        )
    return str(ip), port


def validate_relay_token_env(token: str | None) -> None:
    """Validate PEERPACT_RELAY_TOKEN without ever including its value in errors."""
    if token is None:
        raise GuardrailError("PEERPACT_RELAY_TOKEN environment variable is required")
    raw = token.encode("utf-8", errors="strict")
    if not (32 <= len(raw) <= 256) or not all(0x21 <= b <= 0x7E for b in raw):
        raise GuardrailError(
            "PEERPACT_RELAY_TOKEN must be 32..256 visible ASCII bytes"
        )


def validate_state_dir(
    state_dir: Path | str,
    *,
    require_empty: bool = True,
    allow_existing_relay_state: bool = False,
) -> Path:
    raw = str(state_dir)
    if not raw:
        raise GuardrailError("state_dir is required")
    check_no_trial_markers(raw, "state_dir")
    path = Path(raw)
    if not path.is_absolute():
        raise GuardrailError("state_dir must be an absolute path")
    if path.is_symlink():
        raise GuardrailError("state_dir must not be a symlink")
    if path.exists():
        if not path.is_dir():
            raise GuardrailError("state_dir exists and is not a directory")
        entries = list(path.iterdir())
        if entries:
            if allow_existing_relay_state:
                names = {entry.name for entry in entries}
                if names != {"state.v1", "state.lock"}:
                    raise GuardrailError(
                        "existing relay state_dir contains unexpected entries"
                    )
                for entry in entries:
                    if entry.is_symlink() or not entry.is_file():
                        raise GuardrailError(
                            "existing relay state_dir entries must be regular files"
                        )
            elif require_empty:
                raise GuardrailError("state_dir must be empty for a fresh lab run")
    return path


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise GuardrailError(f"duplicate JSON key in manifest: {key}")
        obj[key] = value
    return obj


def _validate_rel_artifact_path(rel: str) -> list[str]:
    if not isinstance(rel, str) or not rel:
        raise GuardrailError("artifact path must be a non-empty string")
    if "\\" in rel or rel.startswith("/") or ":" in rel:
        raise GuardrailError("artifact path must be relative POSIX path")
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise GuardrailError("artifact path contains invalid segment")
    return parts


def _check_binary_magic(path: Path, target_os: str, role: str) -> None:
    with path.open("rb") as handle:
        head = handle.read(4)
    if target_os == "linux" and not head.startswith(b"\x7fELF"):
        raise GuardrailError(f"{role} artifact is not a valid Linux ELF binary")
    if target_os == "windows" and not head.startswith(b"MZ"):
        raise GuardrailError(f"{role} artifact is not a valid Windows PE binary")


def _check_static_markers(path: Path, markers: tuple[bytes, ...], role: str) -> dict[str, bool]:
    data = path.read_bytes()
    results: dict[str, bool] = {}
    for marker in markers:
        present = marker in data
        results[marker.decode("ascii")] = present
        if not present:
            raise GuardrailError(
                f"{role} artifact missing required static wake marker: {marker.decode('ascii')}"
            )
    return results


def verify_manifest(
    manifest_path: Path,
    expected_manifest_sha256: str,
    approved_commit: str,
    *,
    package_dir: Path | None = None,
    expect_os: str | None = None,
    expect_arch: str | None = None,
    check_markers: bool = True,
) -> dict[str, Any]:
    if not HEX64_RE.match(expected_manifest_sha256):
        raise GuardrailError("manifest_sha256 must be 64 lowercase hex chars")
    if not HEX40_RE.match(approved_commit):
        raise GuardrailError("approved_commit must be 40 lowercase hex chars")
    if approved_commit == BASELINE_COMMIT:
        raise GuardrailError("approved_commit cannot be legacy baseline fb8e8f4f")
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise GuardrailError("manifest path must be an existing regular file")

    raw_bytes = manifest_path.read_bytes()
    actual_manifest_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_manifest_sha != expected_manifest_sha256:
        raise GuardrailError("manifest SHA-256 mismatch")

    try:
        manifest = json.loads(
            raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys
        )
    except GuardrailError:
        raise
    except Exception as exc:
        raise GuardrailError("manifest is not valid UTF-8 JSON") from exc

    if not isinstance(manifest, dict):
        raise GuardrailError("manifest root must be a JSON object")
    if manifest.get("schema") != 1 or not _is_int(manifest.get("schema")):
        raise GuardrailError("manifest schema must be integer 1")
    if manifest.get("kind") != "rc":
        raise GuardrailError("manifest kind must be 'rc'")
    commit = manifest.get("commit")
    if not isinstance(commit, str) or not HEX40_RE.match(commit):
        raise GuardrailError("manifest commit must be 40 lowercase hex chars")
    if commit != approved_commit:
        raise GuardrailError("manifest commit does not match approved_commit")

    target_os = manifest.get("os")
    target_arch = manifest.get("arch")
    if target_os not in {"linux", "windows"}:
        raise GuardrailError("manifest os must be 'linux' or 'windows'")
    if target_arch not in {"x86_64", "aarch64"}:
        raise GuardrailError("manifest arch must be 'x86_64' or 'aarch64'")
    if expect_os and target_os != expect_os:
        raise GuardrailError(f"manifest os mismatch: expected {expect_os}, got {target_os}")
    if expect_arch and target_arch != expect_arch:
        raise GuardrailError(
            f"manifest arch mismatch: expected {expect_arch}, got {target_arch}"
        )

    pkg_root = (package_dir or manifest_path.parent).resolve()
    suffix = ".exe" if target_os == "windows" else ""
    expected_names = {
        "node": f"peerpact-node{suffix}",
        "relay": f"peerpact-relay{suffix}",
        "wake_wait": "wake-wait-mcp.mjs",
    }

    verified_artifacts: dict[str, Any] = {}
    static_markers: dict[str, Any] = {}

    for key in ("node", "relay", "wake_wait"):
        entry = manifest.get(key)
        if not isinstance(entry, dict):
            raise GuardrailError(f"manifest missing object '{key}'")
        parts = _validate_rel_artifact_path(entry.get("path", ""))
        if parts[-1] != expected_names[key]:
            raise GuardrailError(
                f"manifest {key} filename must be '{expected_names[key]}'"
            )
        expected_size = entry.get("size")
        expected_sha = entry.get("sha256")
        if not _is_int(expected_size) or expected_size <= 0:
            raise GuardrailError(f"manifest {key}.size must be a positive integer")
        if not isinstance(expected_sha, str) or not HEX64_RE.match(expected_sha):
            raise GuardrailError(f"manifest {key}.sha256 must be 64 lowercase hex chars")

        candidate = pkg_root.joinpath(*parts)
        if candidate.is_symlink():
            raise GuardrailError(f"manifest {key} artifact must not be a symlink")
        resolved = candidate.resolve()
        try:
            resolved.relative_to(pkg_root)
        except ValueError as exc:
            raise GuardrailError(f"manifest {key} escapes package_dir") from exc
        if not resolved.is_file():
            raise GuardrailError(f"manifest {key} artifact missing")

        actual_size, actual_sha = _sha256_file(resolved)
        if actual_size != expected_size:
            raise GuardrailError(f"manifest {key} byte size mismatch")
        if actual_sha != expected_sha:
            raise GuardrailError(f"manifest {key} SHA-256 mismatch")

        if key in ("node", "relay"):
            _check_binary_magic(resolved, target_os, key)
        if check_markers and key == "node":
            static_markers["node"] = _check_static_markers(
                resolved, NODE_WAKE_MARKERS, "node"
            )
        elif check_markers and key == "wake_wait":
            static_markers["wake_wait"] = _check_static_markers(
                resolved, ADAPTER_WAKE_MARKERS, "wake_wait"
            )

        verified_artifacts[key] = {
            "relative_path": "/".join(parts),
            "size": actual_size,
            "sha256": actual_sha,
        }

    return {
        "schema": 1,
        "kind": "rc",
        "commit": commit,
        "os": target_os,
        "arch": target_arch,
        "manifest_sha256": actual_manifest_sha,
        "artifacts": verified_artifacts,
        "static_markers": static_markers,
        "release_approval": "BLOCKED",
    }


def redact_text(value: str) -> str:
    redacted = PEM_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", value)
    redacted = AUTH_BEARER_RE.sub(r"\1[REDACTED]", redacted)
    redacted = BEARER_RE.sub(r"\1[REDACTED]", redacted)
    redacted = TOKEN_PREFIX_RE.sub("[REDACTED_TOKEN]", redacted)
    redacted = SENSITIVE_KV_RE.sub(r"\1\2[REDACTED]\2", redacted)
    redacted = WIN_TRIAL_PATH_RE.sub("<REDACTED_PATH>", redacted)
    redacted = WIN_USER_PATH_RE.sub("<REDACTED_PATH>", redacted)
    redacted = UNIX_USER_PATH_RE.sub("<REDACTED_PATH>", redacted)
    return redacted


def redact_obj(obj: Any, *, _key: str | None = None) -> Any:
    if _key is not None and _key.lower() not in SAFE_DIGEST_KEYS:
        if SENSITIVE_KEY_RE.search(_key):
            return "[REDACTED]"
    if isinstance(obj, dict):
        return {str(k): redact_obj(v, _key=str(k)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_obj(item) for item in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj


def unwrap_envelope(payload: dict[str, Any], label: str) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise GuardrailError(f"{label} must be a JSON object")
    if payload.get("ok") is not True:
        raise GuardrailError(f"{label} returned ok != true")
    data = payload.get("data")
    if not isinstance(data, dict):
        raise GuardrailError(f"{label} missing object 'data'")
    return data


def _normalize_pins(raw_pins: Any, label: str) -> dict[str, str]:
    if not isinstance(raw_pins, dict) or not raw_pins:
        raise GuardrailError(f"{label} must be a non-empty object of fp -> 64-hex pubkey")
    normalized: dict[str, str] = {}
    for fp, pubkey in raw_pins.items():
        if not isinstance(fp, str) or not FP8_RE.match(fp.lower()):
            raise GuardrailError(f"{label} contains invalid 8-hex fingerprint")
        if not isinstance(pubkey, str) or not HEX64_RE.match(pubkey.lower()):
            raise GuardrailError(f"{label} requires full 32-byte (64-hex) pin for {fp}")
        normalized[fp.lower()] = pubkey.lower()
    return normalized


def evaluate_identity_and_pins(pre: dict[str, Any], post: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    pre_fp = str(pre.get("device_fp", "")).lower()
    post_fp = str(post.get("device_fp", "")).lower()
    if not FP8_RE.match(pre_fp) or pre_fp != post_fp:
        errors.append("device_fp missing, invalid, or changed across restart")
    pre_proj = pre.get("project_id")
    post_proj = post.get("project_id")
    if not isinstance(pre_proj, str) or not pre_proj or pre_proj != post_proj:
        errors.append("project_id missing or changed across restart")
    try:
        pre_pins = _normalize_pins(pre.get("pins"), "pre.pins")
        post_pins = _normalize_pins(post.get("pins"), "post.pins")
        if pre_pins != post_pins:
            errors.append("full peer pubkey pins changed across restart")
    except GuardrailError as exc:
        errors.append(str(exc))
    return {"passed": not errors, "errors": errors}


def evaluate_mode_consistency(
    *,
    expected_mode: str,
    expected_revision: int,
    expected_server_base: str | None,
    report_payload: dict[str, Any],
    deck_payload: dict[str, Any],
    observed_route: str | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    if expected_mode not in ALLOWED_MODES:
        errors.append(f"invalid expected_mode: {expected_mode}")
    if not _is_int(expected_revision) or expected_revision < 1:
        errors.append("expected_revision must be integer >= 1")

    expected_relays: list[str] = []
    if expected_mode == "p2p_only":
        if expected_server_base is not None:
            errors.append("p2p_only must not specify server_base")
    else:
        if expected_server_base is None:
            errors.append(f"{expected_mode} requires expected_server_base")
        else:
            try:
                expected_relays = [validate_project_server_base(expected_server_base)]
            except GuardrailError as exc:
                errors.append(str(exc))

    try:
        report = unwrap_envelope(report_payload, "connection_report")
        deck = unwrap_envelope(deck_payload, "deck")
    except GuardrailError as exc:
        return {"passed": False, "mode": expected_mode, "errors": [str(exc)]}

    for source_name, data in (("connection_report", report), ("deck", deck)):
        policy = data.get("transport_policy")
        if not isinstance(policy, dict):
            errors.append(f"{source_name}.transport_policy missing")
            continue
        if policy.get("mode") != expected_mode:
            errors.append(
                f"{source_name}.transport_policy.mode != {expected_mode}"
            )
        rev = policy.get("revision")
        if not _is_int(rev) or rev != expected_revision:
            errors.append(
                f"{source_name}.transport_policy.revision != {expected_revision}"
            )
        relays = policy.get("approved_relays")
        if relays != expected_relays:
            errors.append(
                f"{source_name}.transport_policy.approved_relays mismatch"
            )

    if observed_route is not None:
        if expected_mode == "p2p_only" and observed_route in {"shared_relay", "peer_relay"}:
            errors.append("p2p_only leaked traffic onto relay route")
        elif expected_mode == "server_only" and observed_route == "direct_tcp":
            errors.append("server_only leaked traffic onto direct_tcp route")
        elif expected_mode == "hybrid" and observed_route not in {
            "direct_tcp",
            "shared_relay",
            "peer_relay",
            "offline_outbox",
        }:
            errors.append(f"unexpected hybrid observed_route: {observed_route}")

    return {"passed": not errors, "mode": expected_mode, "errors": errors}


def _valid_digest_list(value: Any) -> list[str] | None:
    if not isinstance(value, list) or not value:
        return None
    if not all(isinstance(x, str) and HEX64_RE.match(x) for x in value):
        return None
    return sorted(value)


def evaluate_relay_restart_persistence(snap: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    queued = snap.get("queued_before_restart")
    delivered = snap.get("delivered_after_restart")
    if not _is_int(queued) or queued < 1:
        errors.append("queued_before_restart must be integer >= 1")
    if snap.get("relay_restarted") is not True:
        errors.append("relay_restarted must be true")
    if snap.get("relay_state_dir_preserved") is not True:
        errors.append("relay_state_dir_preserved must be true")
    if not _is_int(delivered) or delivered != queued:
        errors.append("delivered_after_restart must equal queued_before_restart")
    if snap.get("duplicate_count") != 0 or not _is_int(snap.get("duplicate_count")):
        errors.append("duplicate_count must be integer 0")
    if snap.get("lost_count") != 0 or not _is_int(snap.get("lost_count")):
        errors.append("lost_count must be integer 0")
    if snap.get("outbox_pending_final") != 0 or not _is_int(
        snap.get("outbox_pending_final")
    ):
        errors.append("outbox_pending_final must be integer 0")
    before = _valid_digest_list(snap.get("message_id_digests_before"))
    after = _valid_digest_list(snap.get("message_id_digests_after"))
    if before is None or after is None or before != after:
        errors.append("message_id_digests before/after missing, invalid, or mismatched")
    if snap.get("recipient_board_persisted") is not True:
        errors.append("recipient_board_persisted must be true")
    return {
        "passed": not errors,
        "errors": errors,
        "evidence_levels": {
            "relay_ack_observed": bool(snap.get("relay_ack_observed")),
            "recipient_board_persisted": snap.get("recipient_board_persisted") is True,
            "signed_receipt_verified": snap.get("signed_receipt_verified") is True,
        },
    }


def evaluate_offline_recovery_and_dedup(snap: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    sent = snap.get("sent_count")
    rows = snap.get("recipient_rows_after_recovery")
    if not _is_int(sent) or sent < 1:
        errors.append("sent_count must be integer >= 1")
    if snap.get("client_restarted") is not True:
        errors.append("client_restarted must be true")
    if snap.get("ack_dropped_or_outage") is not True:
        errors.append("ack_dropped_or_outage must be true")
    if not _is_int(rows) or rows != sent:
        errors.append("recipient_rows_after_recovery must equal sent_count")
    if snap.get("duplicate_board_rows") != 0 or not _is_int(
        snap.get("duplicate_board_rows")
    ):
        errors.append("duplicate_board_rows must be integer 0")
    if snap.get("outbox_pending_final") != 0 or not _is_int(
        snap.get("outbox_pending_final")
    ):
        errors.append("outbox_pending_final must be integer 0")
    if snap.get("reply_ref_matches_root") is not True:
        errors.append("reply_ref_matches_root must be true")
    if snap.get("new_wake_events_on_replay") != 0 or not _is_int(
        snap.get("new_wake_events_on_replay")
    ):
        errors.append("new_wake_events_on_replay must be integer 0")
    sender = _valid_digest_list(snap.get("message_id_digests_sender"))
    recipient = _valid_digest_list(snap.get("message_id_digests_recipient"))
    if sender is None or recipient is None or sender != recipient:
        errors.append("sender/recipient message_id_digests missing, invalid, or mismatched")
    return {"passed": not errors, "errors": errors}


def evaluate_cleanup(snap: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    if snap.get("children_stopped") is not True:
        errors.append("children_stopped must be true")
    if snap.get("leftover_pids") != 0 or not _is_int(snap.get("leftover_pids")):
        errors.append("leftover_pids must be integer 0")
    if snap.get("scratch_removed") is not True:
        errors.append("scratch_removed must be true")
    if snap.get("production_untouched") is not True:
        errors.append("production_untouched must be true")
    if snap.get("historical_trial_untouched") is not True:
        errors.append("historical_trial_untouched must be true")
    return {"passed": not errors, "errors": errors}


def evaluate_all_snapshots(snapshots: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(snapshots, dict):
        raise GuardrailError("snapshots payload must be a JSON object")
    check_no_trial_markers(json.dumps(snapshots, sort_keys=True), "snapshots")

    identity_pre = snapshots.get("identity_pre")
    identity_post = snapshots.get("identity_post")
    identity = evaluate_identity_and_pins(
        identity_pre if isinstance(identity_pre, dict) else {},
        identity_post if isinstance(identity_post, dict) else {},
    )
    modes_in = snapshots.get("modes")
    mode_results: dict[str, Any] = {}
    if (
        not isinstance(modes_in, list)
        or not all(isinstance(item, dict) for item in modes_in)
        or len(modes_in) != len(ALLOWED_MODES)
        or {item.get("expected_mode") for item in modes_in} != ALLOWED_MODES
    ):
        modes_passed = False
        mode_results["_matrix"] = {
            "passed": False,
            "errors": ["modes must be a list of exactly 3 objects covering p2p_only, server_only, and hybrid"],
        }
    else:
        modes_passed = True
        for item in modes_in:
            res = evaluate_mode_consistency(
                expected_mode=item.get("expected_mode", ""),
                expected_revision=item.get("expected_revision", 0),
                expected_server_base=item.get("expected_server_base"),
                report_payload=item.get("connection_report", {}),
                deck_payload=item.get("deck", {}),
                observed_route=item.get("observed_route"),
            )
            mode_results[str(item.get("expected_mode", "unknown"))] = res
            modes_passed = modes_passed and res["passed"]

    relay_restart_in = snapshots.get("relay_restart")
    offline_in = snapshots.get("offline_recovery")
    cleanup_in = snapshots.get("cleanup")
    relay_restart = evaluate_relay_restart_persistence(
        relay_restart_in if isinstance(relay_restart_in, dict) else {}
    )
    offline_recovery = evaluate_offline_recovery_and_dedup(
        offline_in if isinstance(offline_in, dict) else {}
    )
    cleanup = evaluate_cleanup(cleanup_in if isinstance(cleanup_in, dict) else {})

    overall_pass = (
        identity["passed"]
        and modes_passed
        and relay_restart["passed"]
        and offline_recovery["passed"]
        and cleanup["passed"]
    )
    return redact_obj(
        {
            "scope": "two_machine_windows_client_linux_durable_relay",
            "live_two_machine": "PASS" if overall_pass else "FAIL",
            "release_approval": "BLOCKED",
            "checks": {
                "identity_and_pins": identity,
                "modes": mode_results,
                "relay_restart": relay_restart,
                "offline_recovery": offline_recovery,
                "cleanup": cleanup,
            },
        }
    )


def build_relay_command(
    relay_binary: Path, bind_ip: str, port: int, state_dir: Path
) -> list[str]:
    safe_ip, safe_port = validate_relay_bind(bind_ip, port)
    if not state_dir.is_absolute():
        raise GuardrailError("relay state_dir must be absolute")
    return [
        str(relay_binary),
        "server",
        "--bind",
        safe_ip,
        "--port",
        str(safe_port),
        "--state-dir",
        str(state_dir),
    ]


def fetch_loopback_json(
    mcp_base_url: str, path: str, control_token: str, *, timeout_s: float = 5.0
) -> dict[str, Any]:
    base = validate_loopback_mcp_url(mcp_base_url)
    if path not in ("/v1/connection/report", "/v1/deck") and not (
        path.startswith("/v1/connection/report?project_id=")
        or path.startswith("/v1/deck?project_id=")
    ):
        raise GuardrailError("only read-only /v1/connection/report and /v1/deck allowed")
    url = f"{base}{path}"
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {control_token}"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise GuardrailError(f"loopback GET failed: {exc}") from exc
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise GuardrailError("loopback response was not a JSON object")
    return data


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fail-closed harness for PeerPact two-machine acceptance."
    )
    parser.add_argument(
        "--role",
        choices=("linux-relay", "windows-client", "verifier"),
        default=None,
    )
    parser.add_argument("--preflight-only", action="store_true")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--approved-endpoint", default=None)
    parser.add_argument("--operator-approval-ref", default=None)
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument("--manifest-sha256", default=None)
    parser.add_argument("--approved-commit", default=None)
    parser.add_argument("--package-dir", type=Path, default=None)
    parser.add_argument("--expect-os", choices=("linux", "windows"), default=None)
    parser.add_argument("--expect-arch", choices=("x86_64", "aarch64"), default=None)
    parser.add_argument("--state-dir", default=None)
    parser.add_argument("--allow-existing-relay-state", action="store_true")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18888)
    parser.add_argument("--project-id", default=None)
    parser.add_argument("--snapshots-json", type=Path, default=None)
    parser.add_argument("--mcp-base-url", default=None)
    parser.add_argument("--control-token-file", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=None)
    # Explicit forbidden flags so attempts fail closed with clear guardrail errors.
    parser.add_argument("--invoke-adapter", action="store_true")
    parser.add_argument("--run-wake-wait", action="store_true")
    parser.add_argument("--call-model", action="store_true")
    parser.add_argument("--retry-historical", action="store_true")
    parser.add_argument("--reissue-auth-card", action="store_true")
    return parser


def _write_output(result: dict[str, Any], output_path: Path | None) -> None:
    rendered = json.dumps(redact_obj(result), indent=2, sort_keys=True) + "\n"
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


def run_cli(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        for flag_name, action in (
            ("invoke_adapter", "invoke_adapter"),
            ("run_wake_wait", "run_wake_wait"),
            ("call_model", "call_model"),
            ("retry_historical", "retry_historical"),
            ("reissue_auth_card", "reissue_auth_card"),
        ):
            if getattr(args, flag_name):
                refuse_forbidden_action(action)

        role = args.role or ("verifier" if args.preflight_only else None)
        if role is None:
            raise GuardrailError("--role is required in live mode")

        if args.project_id is not None:
            validate_project_id(args.project_id)

        host_os, host_arch = _detect_host_os_arch()
        expect_os = args.expect_os or (None if args.preflight_only else host_os)
        expect_arch = args.expect_arch or (None if args.preflight_only else host_arch)

        manifest_summary: dict[str, Any] | None = None
        if args.manifest or args.manifest_sha256 or args.approved_commit:
            if not (args.manifest and args.manifest_sha256 and args.approved_commit):
                raise GuardrailError(
                    "--manifest, --manifest-sha256, and --approved-commit must be provided together"
                )
            manifest_summary = verify_manifest(
                args.manifest,
                args.manifest_sha256,
                args.approved_commit,
                package_dir=args.package_dir,
                expect_os=expect_os,
                expect_arch=expect_arch,
            )

        if args.state_dir is not None:
            readonly_running_client = (
                role == "windows-client" and args.execute and not args.preflight_only
            )
            state_dir = validate_state_dir(
                args.state_dir,
                require_empty=not readonly_running_client,
                allow_existing_relay_state=args.allow_existing_relay_state
                and role == "linux-relay",
            )
        else:
            state_dir = None

        safe_bind, safe_port = validate_relay_bind(args.bind, args.port)

        if args.preflight_only:
            if args.approved_endpoint is not None:
                validate_approved_endpoint(args.approved_endpoint)
            if args.operator_approval_ref is not None:
                validate_operator_approval_ref(args.operator_approval_ref)
            if args.mcp_base_url is not None:
                validate_loopback_mcp_url(args.mcp_base_url)
            out = {
                "mode": "preflight_only",
                "role": role,
                "live_two_machine": "NOT RUN",
                "release_approval": "BLOCKED",
                "guardrails_passed": True,
                "bind": safe_bind,
                "port": safe_port,
                "project_id": args.project_id,
                "manifest_verified": manifest_summary is not None,
                "manifest": manifest_summary,
                "blockers": [
                    "Awaiting approved Windows client host",
                    "Awaiting approved Linux durable relay endpoint (SSH forward or TLS wss://)",
                    "Awaiting explicit Hung or Shiro approval reference",
                ],
            }
            _write_output(out, args.output)
            return 0

        # Live mode requires BOTH approved endpoint AND explicit Hung/Shiro approval ref.
        endpoint, approval_ref = validate_live_approval(
            args.approved_endpoint, args.operator_approval_ref
        )

        if role == "verifier":
            if args.snapshots_json is None:
                raise GuardrailError("--role verifier requires --snapshots-json")
            try:
                snapshots = json.loads(args.snapshots_json.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise GuardrailError(f"failed to read valid snapshots JSON: {exc}") from exc
            summary = evaluate_all_snapshots(snapshots)
            summary["role"] = "verifier"
            summary["approved_endpoint_scheme"] = urllib.parse.urlsplit(endpoint).scheme
            summary["approval_ref_present"] = bool(approval_ref)
            _write_output(summary, args.output)
            return 0 if summary["live_two_machine"] == "PASS" else 1

        # linux-relay and windows-client live roles require verified manifest + isolated state dir.
        if manifest_summary is None:
            raise GuardrailError(
                f"--role {role} requires --manifest, --manifest-sha256, and --approved-commit"
            )
        if state_dir is None:
            raise GuardrailError(f"--role {role} requires --state-dir")

        if role == "linux-relay":
            if manifest_summary["os"] != "linux":
                raise GuardrailError("linux-relay role requires a linux manifest")
            pkg_root = (args.package_dir or args.manifest.parent).resolve()
            relay_bin = pkg_root.joinpath(
                *manifest_summary["artifacts"]["relay"]["relative_path"].split("/")
            )
            cmd = build_relay_command(relay_bin, safe_bind, safe_port, state_dir)
            if not args.execute:
                _write_output(
                    {
                        "role": role,
                        "live_execution": "NOT_EXECUTED_PLAN_ONLY",
                        "live_two_machine": "NOT RUN",
                        "release_approval": "BLOCKED",
                        "approved_endpoint_scheme": urllib.parse.urlsplit(endpoint).scheme,
                        "relay_bind": safe_bind,
                        "relay_port": safe_port,
                        "requires_env": ["PEERPACT_RELAY_TOKEN"],
                        "command_argv_redacted": [
                            manifest_summary["artifacts"]["relay"]["relative_path"],
                            *cmd[1:-1],
                            "<REDACTED_STATE_DIR>",
                        ],
                        "manifest": manifest_summary,
                    },
                    args.output,
                )
                return 0
            validate_relay_token_env(os.environ.get("PEERPACT_RELAY_TOKEN"))
            # Re-verify binary SHA-256 immediately before launch.
            _, actual_sha = _sha256_file(relay_bin)
            if actual_sha != manifest_summary["artifacts"]["relay"]["sha256"]:
                raise GuardrailError("relay binary SHA-256 changed before launch")
            if host_os != "linux":
                raise GuardrailError(
                    "durable peerpact-relay server is unsupported outside Linux"
                )
            proc = subprocess.run(cmd, check=False)
            return proc.returncode

        # role == "windows-client"
        if manifest_summary["os"] != "windows":
            raise GuardrailError("windows-client role requires a windows manifest")
        if args.execute:
            if not args.mcp_base_url or not args.control_token_file or not args.project_id:
                raise GuardrailError(
                    "windows-client --execute performs read-only loopback inspection only and requires --mcp-base-url, --control-token-file, and --project-id"
                )
            safe_mcp_base = validate_loopback_mcp_url(args.mcp_base_url)
            check_no_trial_markers(str(args.control_token_file), "control_token_file")
            if args.control_token_file.is_symlink() or not args.control_token_file.is_file():
                raise GuardrailError("control token file must be an existing regular file")
            try:
                token = args.control_token_file.read_text(encoding="utf-8").strip()
            except (OSError, UnicodeDecodeError) as exc:
                raise GuardrailError(f"failed to read control token file: {exc}") from exc
            if not token:
                raise GuardrailError("control token file is empty")
            q = urllib.parse.urlencode({"project_id": args.project_id})
            report = fetch_loopback_json(
                safe_mcp_base, f"/v1/connection/report?{q}", token
            )
            deck = fetch_loopback_json(safe_mcp_base, f"/v1/deck?{q}", token)
            _write_output(
                {
                    "role": role,
                    "live_execution": "READ_ONLY_LOOPBACK_SNAPSHOT",
                    "live_two_machine": "NOT RUN",
                    "release_approval": "BLOCKED",
                    "project_id": args.project_id,
                    "connection_report": report,
                    "deck": deck,
                    "manifest": manifest_summary,
                },
                args.output,
            )
            return 0

        _write_output(
            {
                "role": role,
                "live_execution": "NOT_EXECUTED_PLAN_ONLY",
                "live_two_machine": "NOT RUN",
                "release_approval": "BLOCKED",
                "approved_endpoint_scheme": urllib.parse.urlsplit(endpoint).scheme,
                "durable_relay_server_on_windows": "UNSUPPORTED_FAIL_CLOSED",
                "manifest": manifest_summary,
            },
            args.output,
        )
        return 0
    except GuardrailError as exc:
        err_payload = {
            "ok": False,
            "error": redact_text(str(exc)),
            "live_two_machine": "NOT RUN",
            "release_approval": "BLOCKED",
        }
        sys.stderr.write(json.dumps(err_payload, sort_keys=True) + "\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(run_cli())
