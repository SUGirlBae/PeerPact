#!/usr/bin/env python3
"""Run all QA04 cases once. Keep probe reliability separate from eventual delivery."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from lab import QA_SOURCE, SHA, Failure, file_hash, no_duplicate_fields, require
from run import CONTROLS

CASES = ("lost-peer-ack-warm", "lost-peer-ack", "lost-server-ack", "matrix", *CONTROLS)
RUNNER = Path(__file__).resolve().with_name("run.py")


def accepted(case, result, pin):
    """Reject an empty, incomplete or misclassified run, including a failed cleanup."""
    package = result.get("package", {})
    checks = result.get("checks", [])
    return (
        result.get("case") == case
        and result.get("status") == "PASS"
        and result.get("cleanup") == "PASS"
        and result.get("children_stopped") is True
        and result.get("relay_storage") == "durable"
        and result.get("model_invoked") is False
        and result.get("release_approval") == "BLOCKED"
        and result.get("wake_wait_live") == "NOT_RUN_NO_APPROVAL"
        and result.get("direct_wake")
        == {
            "enabled": False,
            "grants_across_both": 0,
            "projections_across_both": 0,
        }
        and package.get("kind") == "source-candidate"
        and package.get("commit") == QA_SOURCE
        and package.get("manifest_sha256") == pin
        and bool(checks)
        and all(c["status"] == "PASS" for c in checks)
        and result.get("first_probe_reliability") in ("PASS", "FAIL")
    )


def run_case(case, manifest, pin, dest):
    temp = dest / ("scratch-" + case)
    temp.mkdir(mode=0o700)
    env = {
        k: v
        for k, v in os.environ.items()
        if k.upper() in {"LANG", "LC_ALL", "PATH", "SYSTEMROOT", "WINDIR"}
    }
    env.update(TMPDIR=str(temp), TEMP=str(temp), TMP=str(temp), HOME=str(temp))
    command = [
        sys.executable,
        "-B",
        str(RUNNER),
        "--source-candidate",
        "--case",
        case,
        "--manifest",
        str(manifest),
        "--manifest-sha256",
        pin,
    ]
    # run.py owns the child timeout and reaps its children before returning.
    child = subprocess.run(command, cwd=temp, env=env, capture_output=True, check=False)
    require(not any(temp.iterdir()), "unexpected files left in disposable run directory")
    temp.rmdir()
    try:
        result = json.loads(child.stdout, object_pairs_hook=no_duplicate_fields)
    except (ValueError, UnicodeError):
        raise Failure("missing or invalid runner report") from None
    with (dest / (case + ".json")).open("xb") as f:
        f.write(child.stdout)
    ok = child.returncode == 0 and accepted(case, result, pin)
    first = result.get("first_probe_reliability") == "PASS" and not result.get("probe_anomalies")
    return ok, first


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--results", type=Path, required=True, help="a new directory")
    args = parser.parse_args()
    manifest, pin = args.manifest.absolute(), args.manifest_sha256
    require(
        manifest.name == "PP-QA04-SOURCE.json"
        and not manifest.is_symlink()
        and SHA.fullmatch(pin)
        and file_hash(manifest) == pin,
        "wrong QA04 inventory",
    )
    dest = args.results.absolute()
    dest.mkdir(mode=0o700)
    functional = reliable = True
    for case in CASES:
        ok, first = run_case(case, manifest, pin, dest)
        functional &= ok
        reliable &= first
        print(
            case, "PASS" if ok else "FAIL", "first-probe", "PASS" if first else "FAIL", flush=True
        )
    return 1 if not functional else 0 if reliable else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Failure as err:
        raise SystemExit(str(err)) from None
