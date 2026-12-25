"""Local QA05 publication guard. Inspect changed blobs in every new commit without printing matches."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

from rust_checks import require

BASE = "1f04238f5ede9db1a80aef4c53521b18032222d7"

REPO = Path(__file__).resolve().parents[2]
QA = "tests_e2e/rc_acceptance_05/"
BRANCH = "test/peerpact-rc-acceptance-05"
FORBIDDEN = {
    "pem": r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----",
    "access": r"\b(?:gh[pousr]_|github_pat_|xox[baprs]-|sk-[a-zA-Z0-9_-]{3})[a-zA-Z0-9_-]{16,}",
    "cloud": r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    "embedded_login": r"(?:https?|ssh)://[^\s/]+:[^\s/@]+@",
    "credential_literal": r"""(?i)(?:bearer\s+[A-Za-z0-9._~-]{16,}|(?:password|api[_-]?key|access[_-]?token|secret|private[_-]?key)['"]?\s*[:=]\s*['"][0-9A-Za-z/_.=+-]{12,})""",
    "host_login": r"\bibssh_[a-z0-9]{12,}",
    "native_path": r"(?i)(?:[a-z]:[\\/]+users[\\/]|/ro[o]t/|/home/[a-z0-9_-]+/|/mnt/[a-z]/)",
    "private_address": r"(?<![\w.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2[0-9]|3[01]))\.\d{1,3}\.\d{1,3}(?![\w.])",
}
PRIVATE_FIELDS = {
    "body",
    "body_json",
    "text",
    "frame",
    "frame_blob",
    "ciphertext",
    "secret",
    "password",
    "token",
    "access_token",
    "control_token",
    "authorization",
    "sessionid",
    "native_session_id",
    "signing_key",
    "static_key",
    "pubkey",
    "private_key",
    "capability",
    "card",
    "signature",
    "msg_id",
    "project_id",
    "command_line",
    "address",
    "endpoint",
    "registration",
    "auth_card",
}


def git(*args):
    return subprocess.run(
        ["git", "-C", str(REPO), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=True,
        timeout=60,
    ).stdout


def safe_keys(data):
    if isinstance(data, list):
        return all(safe_keys(row) for row in data)
    if isinstance(data, dict):
        return not (set(map(str.lower, data)) & PRIVATE_FIELDS) and all(
            safe_keys(v) for v in data.values()
        )
    return True


def scan():
    require(git("branch", "--show-current").decode().strip() == BRANCH, "wrong QA branch")
    commits = git("rev-list", "--reverse", BASE + "..HEAD").decode().splitlines()
    require(commits and git("rev-parse", commits[0] + "^").decode().strip() == BASE, "wrong source")
    baseline = git("show", BASE + ":HANDOFF.md")
    parent = BASE
    checked = 0
    for sha in commits:
        require(
            git("show", "-s", "--format=%P", sha).decode().strip() == parent, "merge outside QA"
        )
        paths = git("diff", "--no-renames", "--name-only", "-z", parent, sha).decode().split("\0")
        for path in filter(None, paths):
            require(path == "HANDOFF.md" or path.startswith(QA), "outside QA scope")
            require(
                re.fullmatch(r"[A-Za-z0-9_.\-/]+", path)
                and (
                    Path(path).suffix in {".md", ".py", ".rs", ".txt", ".json"}
                    or path == QA + "SHA256SUMS"
                ),
                "unexpected artifact",
            )
            mode = git("ls-tree", sha, "--", path)
            if not mode:
                # Only a byte-preserving move of the original M1 reports is allowed.
                prefix = QA + "evidence/"
                require(
                    path.startswith(prefix) and not path.startswith(prefix + "m1/"),
                    "unexpected removal",
                )
                moved = prefix + "m1/" + path[len(prefix) :]
                require(
                    git("show", parent + ":" + path) == git("show", sha + ":" + moved),
                    "historical report changed across move",
                )
                continue
            require(mode.startswith(b"100644 blob "), "unsafe mode")
            raw = git("show", sha + ":" + path)
            if path == "HANDOFF.md":
                require(raw.endswith(baseline), "historical handoff changed")
                raw = raw[: len(raw) - len(baseline)]
            require(
                len(raw) <= 200000
                and b"\0" not in raw
                and not raw.startswith((b"SQLite format 3", b"\x7fELF", b"MZ")),
                "binary file",
            )
            content = raw.decode()
            for name, pattern in FORBIDDEN.items():
                if re.search(pattern, content):
                    print("Review required", sha[:8], path, name)
                    raise ValueError("sensitive pattern")
            if path.endswith(".json"):
                require(safe_keys(json.loads(content)), "unsafe JSON metadata")
            checked += 1
        parent = sha
    print("QA scope and local secret scan PASS", len(commits), "commits", checked, "blob revisions")


if __name__ == "__main__":
    try:
        scan()
    except Exception as e:
        print("Scan failed", type(e).__name__, file=sys.stderr)
        sys.exit(1)
