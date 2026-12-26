"""Bind execution to the integration branch, Git tree and archived source bytes."""

from __future__ import annotations

import re
import subprocess
import tarfile
from pathlib import Path

from rust_checks import digest, require

INTEGRATION = "integration/peerpact-win06-writer-renewal-20261224"
REF = "refs/remotes/origin/" + INTEGRATION
M1 = "7e5b59fce5c9586dfa8b35296108edc0f30baf98"
M1_TREE = "e84eec5b4c5079b8e7381ffdd8c655e3859ac8b6"
M1_LOCK = "eab4143a35e1274d5616d3df9a34a196cabda2b6a6aaa723b9df029e0dd432a7"
M1_ADAPTER = "446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d"
M1_ARCHIVE = "c8d4cf61dc10843151e4164ad4aacbd77901813aaf196b22a2b11ae0e2f62946"
M1_PIN = {
    "commit": M1,
    "tree": M1_TREE,
    "m2_merge": None,
    "cargo_lock": M1_LOCK,
    "adapter": M1_ADAPTER,
    "archive": M1_ARCHIVE,
}
WAIT = "WAITING_FOR_M2_PUSH"
ADAPTER = "plugin/scripts/wake-wait-mcp.mjs"
OID = re.compile(r"[a-f0-9]{40}")
SHA = re.compile(r"[a-f0-9]{64}")


def git(repository, *args):
    return (
        subprocess.run(
            ["git", "-C", str(repository), *args], check=True, capture_output=True, timeout=120
        )
        .stdout.decode()
        .strip()
    )


def classify(commit, tree, history):
    """First-parent subjects after M1, excluding M1 itself. No guess based on dates."""
    require(all(OID.fullmatch(x) and int(x, 16) for x in (commit, tree)), "invalid Git pin")
    if commit == M1:
        require(tree == M1_TREE and not history, "M1 tree/history mismatch")
        return None
    require(tree != M1_TREE and history and history[0][0] == commit, "unknown integration head")
    for sha, title in history:
        require(OID.fullmatch(sha) and sha != M1, "invalid first-parent log")
        if re.match(r"^merge\(m2\)(?:!?:|\s|$)", title, re.I):
            return sha
    raise RuntimeError("unrecognized post-M1 state without merge(m2)")


def validate(pin, full=False):
    require(isinstance(pin, dict) and pin.keys() == M1_PIN.keys(), "incomplete source record")
    for field in ("commit", "tree"):
        require(
            isinstance(pin[field], str) and OID.fullmatch(pin[field]) and int(pin[field], 16),
            "invalid source id",
        )
    for field in ("cargo_lock", "adapter", "archive"):
        require(
            isinstance(pin[field], str) and SHA.fullmatch(pin[field]) and int(pin[field], 16),
            "invalid source checksum",
        )
    if pin["commit"] == M1:
        require(pin == M1_PIN, "M1 pin mismatch")
        require(not full, WAIT)
    else:
        require(
            isinstance(pin["m2_merge"], str)
            and OID.fullmatch(pin["m2_merge"])
            and int(pin["m2_merge"], 16)
            and pin["m2_merge"] != M1
            and pin["tree"] != M1_TREE
            and pin["archive"] != M1_ARCHIVE,
            "merge(m2) required",
        )


def select(repository, expected, tree, full):
    commit = git(repository, "rev-parse", "--verify", REF + "^{commit}")
    live_tree = git(repository, "rev-parse", commit + "^{tree}")
    require((commit, live_tree) == (expected, tree), "integration head changed")
    git(repository, "merge-base", "--is-ancestor", M1, commit)
    log = git(repository, "log", "--first-parent", "--format=%H%x09%s", M1 + ".." + commit)
    history = [row.split("\t", 1) for row in log.splitlines()]
    merge = classify(commit, live_tree, history)
    require(merge or not full, WAIT)
    require(not merge or full, "M2 present; select full acceptance")
    return {"commit": commit, "tree": live_tree, "m2_merge": merge}


RECORDINGS = {
    "b17bf97cafa2faa5a573685b666bba81cd366241": (
        "6311f862f24d9b8b7683e83d3a68b6e7ce463c1b",
        "6753f648cc72e6d4dd395d4d649f8f53cb5f499e46185944e23ff888c11e9c69",
    ),
    "d944bf7a50322945142883cf966354399464c3d6": (
        "272020b9f94633d10143ff7a9abb29579fde5b15",
        "a6bd9db88b5348b0e8e097c3298a0fd480b13fdeb33015e33aa65f8e06ca3f67",
    ),
    "1f04238f5ede9db1a80aef4c53521b18032222d7": (
        "c0aadcd0dada1adc30a50d249796e44150fdf14b",
        "af2b74d251c4a7ed28622012c708ef63a93fa43c517f5479bf33231c039105e6",
    ),
}


def recorded_selection(repository, commit, tree):
    """Reproduce a published snapshot without changing the remote-tracking ref."""
    require(commit in RECORDINGS and RECORDINGS[commit][0] == tree, "unknown historical target")
    require(git(repository, "rev-parse", commit + "^{tree}") == tree, "historical tree changed")
    git(repository, "merge-base", "--is-ancestor", commit, REF)
    git(repository, "merge-base", "--is-ancestor", M1, commit)
    log = git(repository, "log", "--first-parent", "--format=%H%x09%s", M1 + ".." + commit)
    merge = classify(commit, tree, [line.split("\t", 1) for line in log.splitlines()])
    require(
        merge == "003e10ff73be3f5ce3124e946ba4528007a93464", "wrong historical integration lineage"
    )
    return {"commit": commit, "tree": tree, "m2_merge": merge}


def create_archive(repository, ref, path):
    require(not path.exists() and not path.is_symlink() and OID.fullmatch(ref), "unsafe archive")
    git(repository, "archive", "--format=tar", "--output=" + str(path.resolve()), ref)


def unpack(archive, dest, selection):
    """Only fresh directories. Reject links, unusual tar entries and unpinned files."""
    require(not archive.is_symlink() and archive.is_file(), "expected source tar")
    require(not dest.exists() and not dest.is_symlink(), "fresh source directory needed")
    checksum = digest(archive)
    if selection["commit"] == M1:
        require(selection["tree"] == M1_TREE and checksum == M1_ARCHIVE, "wrong M1 archive")
    with tarfile.open(archive, "r:") as src:
        members = src.getmembers()
        require(src.pax_headers.get("comment") == selection["commit"], "wrong Git archive id")
        require(
            all(
                (m.isfile() or m.isdir())
                and not Path(m.name).is_absolute()
                and ".." not in Path(m.name).parts
                for m in members
            ),
            "unexpected archive path",
        )
        require(len({m.name for m in members}) == len(members), "duplicate tar member")
        dest.mkdir(mode=0o700)
        src.extractall(dest, members=members, filter="data")
    pin = dict(
        selection,
        archive=checksum,
        cargo_lock=digest(dest / "Cargo.lock"),
        adapter=digest(dest / ADAPTER),
    )
    validate(pin)
    return pin


def unchanged(source, pin):
    validate(pin)
    require(
        digest(source / "Cargo.lock") == pin["cargo_lock"]
        and digest(source / ADAPTER) == pin["adapter"],
        "source drift during test",
    )
