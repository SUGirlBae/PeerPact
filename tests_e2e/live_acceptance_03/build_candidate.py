#!/usr/bin/env python3
"""Rebuild only the QA04 Linux source candidate from a pinned Git archive."""

from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

from gates import digest
from lab import QA_ADAPTER, QA_SOURCE, Failure, file_hash, require, runtime_target

ARCHIVE = "e95a6220662ea8cd1b91599df5d4f895bc18a2d6ab65578b695874e27206ee44"
LOCK = "eab4143a35e1274d5616d3df9a34a196cabda2b6a6aaa723b9df029e0dd432a7"


def unpack(archive, root):
    """Accept only the uncompressed archive of the specified checkpoint."""
    require(archive.stat().st_size == 10649600, "unexpected Git archive size")
    data = archive.read_bytes()
    require(digest(data) == ARCHIVE, "wrong Git archive, check export settings and source commit")
    root.mkdir(mode=0o700)
    source = root / "source"
    source.mkdir(mode=0o700)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        require(tar.pax_headers.get("comment") == QA_SOURCE, "wrong source commit")
        require(all(m.isfile() or m.isdir() for m in tar), "unexpected archive entry")
        tar.extractall(source, filter="data")
    require(file_hash(source / "Cargo.lock") == LOCK, "wrong dependency lock")
    return source


def inventory(source, directory):
    require(file_hash(source / "Cargo.lock") == LOCK, "dependency lock changed")
    adapter = source / "plugin/scripts/wake-wait-mcp.mjs"
    require(file_hash(adapter) == QA_ADAPTER, "wrong checkpoint adapter")
    with (directory / adapter.name).open("xb") as out, adapter.open("rb") as src:
        shutil.copyfileobj(src, out)
    system, arch = runtime_target()
    manifest = dict(schema=1, kind="source-candidate", commit=QA_SOURCE, os=system, arch=arch)
    for kind, filename in (
        ("node", "peerpact-node"),
        ("relay", "peerpact-relay"),
        ("wake_wait", adapter.name),
    ):
        path = directory / filename
        require(path.is_file() and not path.is_symlink(), "missing build output")
        manifest[kind] = dict(path=filename, size=path.stat().st_size, sha256=file_hash(path))
    raw = (json.dumps(manifest, indent=2) + "\n").encode()
    with (directory / "PP-QA04-SOURCE.json").open("xb") as f:
        f.write(raw)
    return digest(raw)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    cli.add_argument("output", type=Path, help="a new, private directory on the Linux filesystem")
    args = cli.parse_args()
    require(runtime_target() == ("linux", "x86_64"), "requires Linux x86_64")
    require(hasattr(tarfile, "data_filter"), "Python with tarfile.data_filter required")
    root = args.output.absolute()
    source = unpack(args.archive, root)
    target = root / "build"
    env = dict(
        os.environ,
        CARGO_TARGET_DIR=str(target),
        CARGO_PROFILE_DEV_DEBUG="0",
        CARGO_INCREMENTAL="0",
        CARGO_BUILD_JOBS="4",
    )
    subprocess.run(
        [
            "cargo",
            "build",
            "--offline",
            "--locked",
            "-j4",
            "--bins",
            "-p",
            "peerpact-node",
            "-p",
            "peerpact-relay",
        ],
        check=True,
        cwd=source,
        env=env,
    )
    print(inventory(source, target / "debug"))


if __name__ == "__main__":
    try:
        main()
    except Failure as exc:
        raise SystemExit(str(exc)) from None
