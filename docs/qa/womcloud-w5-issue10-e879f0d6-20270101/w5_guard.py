"""W5 test-only observation adapter for synthetic disposable local replicas.
No real identities, no DB writes, no raw error, paths, keys, data or digests in observations.
"""
import json
import pathlib
import re
import stat
import subprocess
from rejection_report import verify_observation
from state_fingerprint import fingerprint

MARKERS = {
    "missing_pin": "restore_pin_missing",
    "wrong_pin": "restore_authority_mismatch",
    "wrong_expected_project": "restore_project_mismatch",
    "invalid_record": "restore_record_invalid",
    "stale_generation": "version_unsupported",
}
WRAPPERS = {
    "restore_pin_missing": "consent_required",
    "restore_authority_mismatch": "consent_required",
    "restore_record_invalid": "hash_mismatch",
}
KNOWN = set(MARKERS.values()) | set(WRAPPERS.values())

def error_shape(rc, envelope):
    """Accept only exact marker or fixed typed wrapper from the pinned source.
    Report separately whether literal first-field prefix equals the marker.
    The lead can adjudicate wrapper compatibility without losing raw shape.
    """
    err = envelope.get("error", {})
    if not isinstance(err, dict):
        err = {}
    code = err.get("code")
    msg = err.get("message")
    marker, outer, shape = None, None, "UNRECOGNIZED"
    if type(msg) is str and code == "cli_error":
        parts = msg.split(": ", 2)
        if len(parts) >= 2 and parts[0] in MARKERS.values():
            marker, outer, shape = parts[0], parts[0], "LITERAL"
        elif len(parts) == 3 and parts[1] in WRAPPERS and WRAPPERS[parts[1]] == parts[0]:
            marker, outer, shape = parts[1], parts[0], "TYPED_WRAPPER"
        stale_ok = marker == "version_unsupported" and len(parts) >= 2 and parts[1].startswith("stale membership generation ")
    else:
        stale_ok = False
    return {
        "returncode": rc,
        "envelope_ok_false": envelope.get("ok") is False,
        "error_code": code if code == "cli_error" else "UNRECOGNIZED",
        "outer_prefix": outer if outer in KNOWN else "UNRECOGNIZED",
        "marker": marker if marker in KNOWN else "UNRECOGNIZED",
        "shape": shape,
        "literal_prefix_matches": marker is not None and marker == outer,
        "stale_message_match": bool(stale_ok),
    }

def metadata(root):
    """Track non-database filesystem side effects across all lab paths.
    SQLite physical page/log/SHM mutations are separately assessed via read-only
    semantic fingerprint; only exact DB/WAL/SHM/journal filenames are excluded.
    No file contents, private-key data or path names are published.
    """
    result = {}
    for path in sorted(pathlib.Path(root).rglob("*")):
        if path.name in {"replica.db", "replica.db-wal", "replica.db-shm", "replica.db-journal"}:
            continue
        s = path.lstat()
        rel = path.relative_to(root).as_posix()
        mode = stat.S_IFMT(s.st_mode) | stat.S_IMODE(s.st_mode)
        # Directory mtimes can change as SQLite creates and removes transient
        # sidecars; presence/type/mode are checked, not directory timestamps.
        result[rel] = (mode,) if stat.S_ISDIR(s.st_mode) else (mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    return result

def replica_set(root, target):
    """Other synthetic replicas must remain semantically unchanged too."""
    target = pathlib.Path(target).resolve()
    return {x.relative_to(root).as_posix():fingerprint(x)
            for x in sorted(pathlib.Path(root).rglob("replica.db"))
            if x.resolve()!=target and x.is_file() and not x.is_symlink()}

def effects(before, after):
    labels = []
    if after.keys() - before.keys():
        labels.append("persistent_path_added")
    if before.keys() - after.keys():
        labels.append("persistent_path_removed")
    if any(before[k] != after[k] for k in before.keys() & after.keys()):
        labels.append("persistent_path_metadata_changed")
    return labels

def digest(b3, raw):
    out = subprocess.run([str(b3), "64k", "-"], input=raw, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, check=True, timeout=10).stdout.decode("ascii").split()
    if len(out) != 2 or not re.fullmatch("[0-9a-f]{64}", out[0]) or out[1] != str(len(raw)):
        raise RuntimeError("b3_output_invalid")
    return out[0]

def invalid_record_fixture(bundle, b3, output):
    """Alter only a column of a fresh synthetic export to exercise validation.
    Verify canonical original digest first; never mutate an existing DB.
    """
    canonical = lambda p: json.dumps(p, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if digest(b3, canonical(bundle["payload"])) != bundle["checksum_blake3"]:
        raise RuntimeError("synthetic_original_canonical_digest_mismatch")
    changed = json.loads(json.dumps(bundle))
    row = changed["payload"]["project_memberships"][0]
    rec = json.loads(row["record_json"])
    if not row["role"] == rec["role"] == "collaborator":
        raise RuntimeError("synthetic_record_role_precondition")
    # Known valid role, inconsistent with the signed original; no re-signing.
    row["role"] = "observer"
    changed["checksum_blake3"] = digest(b3, canonical(changed["payload"]))
    if changed["checksum_blake3"] == bundle["checksum_blake3"]:
        raise RuntimeError("synthetic_fixture_unchanged")
    with output.open("x", encoding="utf-8") as f:
        json.dump(changed, f, ensure_ascii=False)
        f.write("\n")

def check_negative(label, restore_info, semantic_diff, side_effects):
    expected = MARKERS[label]
    observed = restore_info["shape"]
    checker_input = {
        "returncode": restore_info["returncode"],
        "result": {"code": restore_info["marker"]},
        "semantic_diff": semantic_diff,
        "side_effects": side_effects,
    }
    checked = verify_observation(expected, checker_input)
    strong = (checked["fields_valid"] and restore_info["returncode"] == 1
              and restore_info["envelope_ok_false"] is True and restore_info["error_code"] == "cli_error"
              and (label != "stale_generation" or restore_info["stale_message_match"])
              and observed in {"LITERAL", "TYPED_WRAPPER"})
    return {"expected_marker": expected, **checker_input, "observed_shape": restore_info,
            "checker": checked, "strong_pass": strong}
