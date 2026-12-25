"""Run QA05 P0 / M1 tests. No relay build, networking suite or agent sessions."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from rust_checks import M1, artifacts, digest, require, selected, store_probe, test_executable
from source_gate import M1_PIN, unchanged, unpack
from writer import writer_fence

HERE = Path(__file__).resolve().parent


def now():
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds")


def save(path, value):
    with path.open("x", encoding="utf-8") as f:
        json.dump(value, f, ensure_ascii=True, indent=2)
        f.write("\n")


def cargo_env(work, *, remap=False):
    env = {
        k: v
        for k, v in os.environ.items()
        if k
        in {
            "PATH",
            "HOME",
            "USER",
            "LANG",
            "LC_ALL",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
        }
    }
    env.update(
        CARGO_TARGET_DIR=str(work / "target"),
        CARGO_PROFILE_DEV_DEBUG="0",
        CARGO_PROFILE_TEST_DEBUG="0",
        CARGO_BUILD_JOBS="4",
        CARGO_INCREMENTAL="0",
        CARGO_NET_OFFLINE="true",
        CARGO_TERM_COLOR="never",
    )
    if remap:
        env["RUSTFLAGS"] = f"--remap-path-prefix={work}=/qa05"
    return env


def compile_target(work, target, args, *, remap=False):
    log = work / (target + ".jsonl")
    command = ["cargo", args[0], "--offline", "--locked", "-j4", *args[1:], "--message-format=json"]
    start = now()
    with log.open("xb") as output, (work / (target + ".stderr")).open("xb") as diagnostics:
        proc = subprocess.run(
            command,
            env=cargo_env(work, remap=remap),
            cwd=work / "source",
            stdout=output,
            stderr=diagnostics,
            stdin=subprocess.DEVNULL,
            timeout=7200,
        )
    codes = set()
    with log.open() as messages:
        for line in messages:
            message = json.loads(line).get("message", {})
            code = (message.get("code") or {}).get("code", "")
            if re.fullmatch(r"E\d{4}", code):
                codes.add(code)
    return {
        "command": " ".join(command),
        "started_utc": start,
        "ended_utc": now(),
        "status": "PASS" if proc.returncode == 0 else "FAIL",
        "exit": proc.returncode,
        "rust_error_codes": sorted(codes),
    }


def compile_focus(work, output, *, remap=False):
    for name, (package, _) in M1.items():
        args = ["test", "-p", package, "--test", name, "--no-run"]
        summary = compile_target(work, name, args, remap=remap)
        save(output / (name + ".build.json"), summary)
        require(summary["status"] == "PASS", "focused compilation failed")


def node_artifact(rows, target):
    binaries = {
        Path(r["executable"])
        for r in rows
        if r.get("executable")
        and r["target"]["name"] == "peerpact-node"
        and not r["profile"]["test"]
    }
    require(len(binaries) == 1, "expected one node from the CLI test build")
    node = binaries.pop()
    require(
        not node.is_symlink() and node.resolve(strict=True).is_relative_to(target.resolve()),
        "node outside build directory",
    )
    return node


def checks(work, pin, output):
    source, target = work / "source", work / "target"
    unchanged(source, pin)
    groups = {name: artifacts(work / (name + ".jsonl")) for name in M1}
    node = node_artifact(groups["bound_auth_cli"], target)
    summary = {
        "source": pin,
        "started_utc": now(),
        "scope": "P0_M1_ONLY",
        "status": "FAIL",
        "node": {"sha256": digest(node), "bytes": node.stat().st_size},
        "platform": platform.system().lower(),
        "arch": platform.machine(),
        "groups": {},
        "signed_recipient_receipt": "NOT_VERIFIED",
        "model_invoked": False,
    }
    for name, (_, names) in M1.items():
        exe = test_executable(groups[name], name, target)
        result = selected(exe, names, work)
        save(output / (name + ".json"), result)
        summary["groups"][name] = result["status"]
    for name, call in (
        ("writer-fence", lambda: writer_fence(node, work)),
        (
            "store-probe",
            lambda: store_probe(source, target, groups["migration_v7_and_scope"], work),
        ),
    ):
        result = call()
        save(output / (name + ".json"), result)
        summary["groups"][name] = result["status"]
    unchanged(source, pin)
    require(summary["node"]["sha256"] == digest(node), "changed node during checks")
    summary["ended_utc"] = now()
    if all(v == "PASS" for v in summary["groups"].values()):
        summary["status"] = "PASS"
    save(output / "preflight.json", summary)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--m1-archive", type=Path, required=True)
    parser.add_argument(
        "--output", type=Path, required=True, help="fresh directory, summaries only"
    )
    options = parser.parse_args()
    os.umask(0o077)
    require(sys.platform == "linux", "Linux or WSL required")
    options.output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="qa05-preflight-") as tmp:
        work = Path(tmp).resolve()
        selection = {k: M1_PIN[k] for k in ("commit", "tree", "m2_merge")}
        pin = unpack(options.m1_archive, work / "source", selection)
        compile_focus(work, options.output)
        summary = checks(work, pin, options.output)
    require(not work.exists(), "workspace cleanup failed")
    print("P0/M1", summary["status"])
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
