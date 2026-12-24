#!/usr/bin/env python3
"""Build the fixed rehearsal inputs. This command cannot generate an RC manifest."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from pathlib import Path

from gates import digest
from lab import Failure, file_hash, require, resolve_base_ref, runtime_target

ROOT = Path(__file__).resolve().parents[2]


def check_checkout(base_commit: str):
    paths = ["crates", ".cargo", "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "build.rs"]
    unchanged = subprocess.run(["git", "diff", "--quiet", base_commit, "--", *paths], cwd=ROOT)
    require(unchanged.returncode == 0, "tracked build inputs differ from prescribed base")
    extra = subprocess.check_output(
        ["git", "ls-files", "--others", "--exclude-standard", "--", *paths], cwd=ROOT
    )
    require(not extra, "untracked build inputs present")


def describe(directory, base_commit: str):
    system, arch = runtime_target()
    manifest = dict(schema=1, kind="baseline", commit=base_commit, os=system, arch=arch)
    for kind in ("node", "relay"):
        path = directory / ("peerpact-" + kind + (".exe" if os.name == "nt" else ""))
        require(path.is_file() and not path.is_symlink(), "missing local binary")
        manifest[kind] = dict(path=path.name, size=path.stat().st_size, sha256=file_hash(path))
    return (json.dumps(manifest, indent=2) + "\n").encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="use cached Cargo dependencies only")
    parser.add_argument(
        "--base-ref",
        default=None,
        help="Git ref or 40-hex commit SHA to pin (defaults to PEER_BASE_REF or HEAD)",
    )
    args = parser.parse_args()
    base_ref = args.base_ref or os.environ.get("PEER_BASE_REF", "").strip() or "HEAD"
    base_commit = resolve_base_ref(base_ref, ROOT)
    check_checkout(base_commit)
    target = ROOT / "target" / "baseline"
    require(not target.is_symlink() and target.resolve().is_relative_to(ROOT), "unexpected output path")
    build = [
        "cargo",
        "build",
        "--locked",
        "-j4",
        "--bins",
        "-p",
        "peerpact-node",
        "-p",
        "peerpact-relay",
    ]
    if args.offline:
        build.append("--offline")
    env = dict(
        os.environ, CARGO_TARGET_DIR=str(target), CARGO_PROFILE_DEV_DEBUG="0", CARGO_INCREMENTAL="0"
    )
    subprocess.run(build, cwd=ROOT, env=env, check=True)
    check_checkout(base_commit)
    directory = target / "debug"
    manifest = describe(directory, base_commit)
    path = directory / "pp-win-03.json"
    if path.exists():
        require(
            not path.is_symlink() and path.read_bytes() == manifest,
            "local manifest differs, keep previous evidence and use a clean checkout",
        )
    else:
        with path.open("xb") as out:
            out.write(manifest)
    print("Baseline only", path.relative_to(ROOT).as_posix())
    print("Manifest SHA-256", digest(manifest))


if __name__ == "__main__":
    try:
        main()
    except Failure as err:
        raise SystemExit(str(err)) from None
