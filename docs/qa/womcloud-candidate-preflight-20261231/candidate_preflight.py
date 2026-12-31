#!/usr/bin/env python3
"""Offline W3 preflight for an independently selected PeerPact candidate.

No candidate selection, remote fetch, release, daemon, or QA05 execution.
The independently supplied hashes are trust inputs, not inferred from the
local files. Keep output private until independently sanitized.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import signal
import subprocess
import sys
import tarfile
import tempfile
from datetime import UTC, datetime
from pathlib import Path

BASE = "eeb99f21b6096bf98f00ba4cb87204c045728168"
DONOR = "2b5441509ef2d945a723430c1ba8567893266cb0"
HARNESS = "474fc73529b1a2847f4b369e13b6d04791548472"
INTEGRATION = "refs/remotes/origin/integration/peerpact-win06-writer-renewal-20261224"
LOCK = "eab4143a35e1274d5616d3df9a34a196cabda2b6a6aaa723b9df029e0dd432a7"
W1_FILE = "crates/peerpact-node/src/peer/server/pairing_contract_tests.rs"
W1_SHA = "5e9f5d1a91a09ff628c919c968ce640723d8074bb555d64085a7105741141ccf"
BASELINE_FILE = "docs/qa/womcloud-issue11-pairing-contract-20261231/baseline.json"
BASELINE_SHA = "5cbdc976f1cd34e9f923e92f48d44d93b95ca3cd34476fd00082bbc2cac7f04c"
TEST_PREFIX = "peer::server::pairing_contract_tests::"
TESTS = {
    TEST_PREFIX + name for name in (
        "w1_bad_relay_proof_signature_never_counts_as_valid",
        "w1_pairing_positive_control_durable_row_audit_telemetry",
        "w1_record_peer_failure_must_not_report_pairing_complete",
        "w1_valid_relay_proof_must_not_be_resolution_unknown",
    )
}
W1_COMMAND = [
    "test", "--locked", "--offline", "-p", "peerpact-node", "--lib",
    "w1_", "--", "--test-threads=1",
]
QA05_FLAGS = ["--confirm-extensions", "--compare-observer", "--m53-local", "--trace-probes"]
CI_PLATFORMS = {"ubuntu-x64", "ubuntu-arm64", "windows-x64", "macos-x64", "macos-arm64"}
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
BASENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
VERSION = "1.100.1"
SCHEMA = "peerpact-w3-manifest-v1"


class CheckError(RuntimeError):
    """Named failures only: do not emit arbitrary inputs or paths."""


def require(ok, label):
    if not ok:
        raise CheckError(label)


def validhex(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None and int(value, 16) != 0


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(path):
    require(path.is_file() and not path.is_symlink(), "regular_file_required")
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def unique_json(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            require(key not in out, "duplicate_json_field")
            out[key] = value
        return out

    def invalid_constant(_value):
        raise CheckError("nonfinite_json")

    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid_constant)
    except (ValueError, UnicodeError) as exc:
        raise CheckError("invalid_json") from exc


def checked_json(path, expected_sha):
    require(validhex(expected_sha, HEX64), "independent_sha256_required")
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 1024 * 1024,
            "manifest_regular_bounded_file_required")
    raw = path.read_bytes()
    require(digest(raw) == expected_sha, "independent_manifest_digest_mismatch")
    value = unique_json(raw)
    require(isinstance(value, dict), "manifest_object_required")
    return value


def git(repo, *args, binary=False):
    # Use local Git objects only. Never invoke fetch, shell, filters, or a hook.
    proc = subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-C", str(repo), *args], capture_output=True, check=False,
        stdin=subprocess.DEVNULL, timeout=120,
        env={**{k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL") if k in os.environ},
             "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1",
             "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1",
             "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_LAZY_FETCH": "1"},
    )
    require(proc.returncode == 0, "git_local_object_or_ref_check_failed")
    return proc.stdout if binary else proc.stdout.decode("utf-8").strip()


def validate_source(repo, commit, tree):
    require(validhex(commit, HEX40) and validhex(tree, HEX40), "exact_candidate_pin_required")
    require(commit not in {BASE, DONOR}, "candidate_must_not_be_baseline_or_w1_donor")
    require(git(repo, "rev-parse", "--show-toplevel") == str(repo), "checkout_root_required")
    require(git(repo, "rev-parse", "HEAD^{commit}") == commit, "candidate_head_mismatch")
    require(git(repo, "rev-parse", "HEAD^{tree}") == tree, "candidate_tree_mismatch")
    require(not git(repo, "status", "--porcelain=v1", "--untracked-files=all"),
            "candidate_checkout_not_clean")
    git(repo, "merge-base", "--is-ancestor", BASE, commit)
    require(digest(git(repo, "show", f"{commit}:Cargo.lock", binary=True)) == LOCK,
            "candidate_lock_mismatch")
    require(digest(git(repo, "show", f"{commit}:{W1_FILE}", binary=True)) == W1_SHA,
            "w1_test_donor_bytes_mismatch")
    require(digest(git(repo, "show", f"{DONOR}:{BASELINE_FILE}", binary=True)) == BASELINE_SHA,
            "immutable_w1_baseline_evidence_mismatch")
    if git(repo, "ls-tree", commit, "--", BASELINE_FILE):
        require(digest(git(repo, "show", f"{commit}:{BASELINE_FILE}", binary=True)) == BASELINE_SHA,
                "candidate_w1_baseline_copy_changed")


def local_arch():
    return {"amd64": "x86_64", "aarch64": "arm64"}.get(platform.machine().lower(),
                                                          platform.machine().lower())


def validate_manifest(value, commit, tree, root):
    if value.get("schema") == SCHEMA:
        source_commit, source_tree = value.get("commit_sha"), value.get("tree_sha")
        lock = value.get("cargo_lock_sha256")
        artifacts = value.get("artifacts")
    elif type(value.get("schema")) is int and value["schema"] == 1 and value.get("kind") == "source-candidate":
        # Directly accept the pinned QA05-BUILD.json format, without rewriting
        # or hashing a normalized copy after the fact.
        source = value.get("source")
        require(isinstance(source, dict) and validhex(source.get("m2_merge"), HEX40)
                and validhex(source.get("archive"), HEX64) and validhex(source.get("adapter"), HEX64),
                "qa05_source_record")
        source_commit, source_tree, lock = source.get("commit"), source.get("tree"), source.get("cargo_lock")
        require(isinstance(value.get("wake_wait"), dict)
                and value["wake_wait"].get("sha256") == source["adapter"], "qa05_adapter_hash")
        artifacts = {"peerpact-node": value.get("node"), "peerpact-relay": value.get("relay"),
                     "wake-wait-mcp": value["wake_wait"]}
    else:
        raise CheckError("manifest_schema")
    require(source_commit == commit and source_tree == tree, "manifest_candidate_pin")
    require(lock == LOCK, "manifest_lock")
    require(value.get("os") == "linux" and value.get("arch") == local_arch(), "manifest_platform")
    require(isinstance(artifacts, dict) and {"peerpact-node", "peerpact-relay"} <= artifacts.keys()
            and len(artifacts) <= 16, "required_binary_artifacts")
    require(root.is_dir() and not root.is_symlink(), "artifact_root")
    seen = set()
    checked = {}
    for name, item in sorted(artifacts.items()):
        require(isinstance(name, str) and BASENAME.fullmatch(name) and isinstance(item, dict),
                "artifact_entry")
        filename, size, sha = item.get("path"), item.get("size"), item.get("sha256")
        require(isinstance(filename, str) and BASENAME.fullmatch(filename) and filename not in seen,
                "artifact_relative_unique_basename")
        require(type(size) is int and size > 0 and validhex(sha, HEX64), "artifact_size_hash")
        seen.add(filename)
        path = root / filename
        require(path.is_file() and not path.is_symlink() and path.resolve().parent == root,
                "artifact_safe_regular_file")
        require(path.stat().st_size == size and file_sha(path) == sha, "artifact_bytes_mismatch")
        checked[name] = {"size": size, "sha256": sha}
    return checked


def validate_manifest_source_adapter(value, repo, commit):
    if type(value.get("schema")) is int and value["schema"] == 1:
        require(digest(git(repo, "show", f"{commit}:plugin/scripts/wake-wait-mcp.mjs", binary=True))
                == value["source"]["adapter"], "qa05_adapter_source_drift")


def validate_harness(repo, commit, tree):
    require(git(repo, "rev-parse", "--show-toplevel") == str(repo), "harness_root")
    require(git(repo, "rev-parse", "HEAD^{commit}") == HARNESS, "harness_pin_mismatch")
    require(not git(repo, "status", "--porcelain=v1", "--untracked-files=all"),
            "harness_checkout_not_clean")
    # This is the actual source_gate.select requirement. A feature-branch
    # candidate may be W1-ready but not yet official QA05-eligible.
    try:
        ref_matches = (git(repo, "rev-parse", "--verify", INTEGRATION + "^{commit}") == commit
                       and git(repo, "rev-parse", commit + "^{tree}") == tree)
    except CheckError:
        ref_matches = False
    return ref_matches


def ci_fields(value, commit):
    require(value.get("commit_sha") == commit, "ci_candidate_pin")
    jobs = value.get("jobs")
    require(isinstance(jobs, list) and len(jobs) == len(CI_PLATFORMS), "ci_five_platforms")
    seen = set()
    for job in jobs:
        require(isinstance(job, dict), "ci_job")
        target = job.get("platform")
        require(isinstance(target, str) and target in CI_PLATFORMS and target not in seen,
                "ci_distinct_platform")
        require(job.get("head_sha") == commit and job.get("conclusion") == "success"
                and type(job.get("run_id")) is int and job["run_id"] > 0, "ci_green_exact_head")
        seen.add(target)
    require(seen == CI_PLATFORMS, "ci_all_platforms")


def w1_result(raw, status):
    """Require each exact libtest name once and one unambiguous 4/4 summary."""
    text = raw.decode("utf-8", errors="replace")
    rows = re.findall(r"(?m)^test (\S+) \.\.\. (ok|FAILED|ignored(?:,.*)?)\s*$", text)
    summaries = re.findall(
        r"(?m)^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;",
        text,
    )
    names = [name for name, _ in rows]
    exact = len(names) == 4 and set(names) == TESTS and len(set(names)) == 4
    pass4 = status == 0 and exact and all(outcome == "ok" for _, outcome in rows)
    pass4 = pass4 and summaries == [("ok", "4", "0", "0")]
    return {
        "status": "PASS" if pass4 else "FAIL",
        "exit": status,
        "expected_named_tests": 4,
        "observed_named_tests": len(set(names) & TESTS),
        "passed_named_tests": sum(name in TESTS and result == "ok" for name, result in rows),
        "exact_selector": exact,
        "exact_pass_summary": summaries == [("ok", "4", "0", "0")],
    }


def safe_extract(repo, commit, archive, dest):
    git(repo, "archive", "--format=tar", "--output=" + str(archive), commit)
    with tarfile.open(archive, "r:") as src:
        members = src.getmembers()
        require(src.pax_headers.get("comment") == commit, "archive_commit")
        require(all((m.isfile() or m.isdir()) and not Path(m.name).is_absolute()
                    and ".." not in Path(m.name).parts for m in members), "archive_member")
        require(len({m.name for m in members}) == len(members), "archive_duplicate")
        dest.mkdir(mode=0o700)
        src.extractall(dest, members=members, filter="data")
    require(file_sha(dest / "Cargo.lock") == LOCK and file_sha(dest / W1_FILE) == W1_SHA,
            "archived_lock_or_test_drift")


def tool_env(cargo_home, rustc, target):
    # No inherited tokens, cargo config env overrides, or compiler wrappers.
    env = {k: os.environ[k] for k in ("PATH", "LANG", "LC_ALL") if k in os.environ}
    home = target.parent / "home"
    home.mkdir(mode=0o700)
    env.update(HOME=str(home), CARGO_HOME=str(cargo_home), CARGO_TARGET_DIR=str(target), RUSTC=str(rustc),
               CARGO_NET_OFFLINE="true", CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS="4",
               CARGO_TERM_COLOR="never", RUST_BACKTRACE="0")
    return env


def run_w1(repo, commit, out, cargo, rustc, cargo_home):
    require(sys.platform == "linux", "local_linux_only")
    require(cargo.is_file() and os.access(cargo, os.X_OK) and rustc.is_file()
            and os.access(rustc, os.X_OK) and cargo_home.is_dir(), "offline_toolchain_or_cache_missing")
    with tempfile.TemporaryDirectory(prefix="w3-", dir=out) as td:
        work = Path(td).resolve()
        src = work / "source"
        env = tool_env(cargo_home, rustc, work / "target")
        for tool, name in ((cargo, "cargo"), (rustc, "rustc")):
            proc = subprocess.run([str(tool), "--version"], cwd=work, env=env,
                                  capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
            require(proc.returncode == 0 and proc.stdout.decode().split()[:2] == [name, VERSION],
                    "pinned_toolchain_version_mismatch")
        archive = work / "source.tar"
        safe_extract(repo, commit, archive, src)
        log = out / "w1.private.log"
        with log.open("xb") as f:
            proc = subprocess.Popen([str(cargo), *W1_COMMAND], cwd=src, env=env, stdout=f,
                                    stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                    start_new_session=True)
            try:
                code = proc.wait(timeout=1800)
            except BaseException as exc:
                # Only this owned process group; never kill unrelated jobs.
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=30)
                if isinstance(exc, subprocess.TimeoutExpired):
                    raise CheckError("w1_timeout") from exc
                raise
        require(log.stat().st_size <= 64 * 1024 * 1024, "w1_log_size_limit")
        result = w1_result(log.read_bytes(), code)
        require(file_sha(src / "Cargo.lock") == LOCK and file_sha(src / W1_FILE) == W1_SHA,
                "w1_postrun_source_drift")
        return result


def outside(path, root):
    return path != root and not path.is_relative_to(root)


def now():
    return datetime.now(UTC).isoformat(timespec="seconds")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--candidate-repo", type=Path, required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--tree", required=True)
    p.add_argument("--manifest", type=Path, required=True)
    p.add_argument("--manifest-sha256", required=True)
    p.add_argument("--artifacts-dir", type=Path, required=True)
    p.add_argument("--harness-repo", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True, help="new private directory outside all inputs")
    p.add_argument("--cargo", type=Path)
    p.add_argument("--rustc", type=Path)
    p.add_argument("--cargo-home", type=Path)
    p.add_argument("--ci-summary", type=Path)
    p.add_argument("--ci-summary-sha256")
    p.add_argument("--verify-only", action="store_true", help="metadata only; W1 remains NOT_RUN")
    a = p.parse_args(argv)
    os.umask(0o077)
    out = a.output.resolve()
    repo, harness, art = (x.resolve() for x in (a.candidate_repo, a.harness_repo, a.artifacts_dir))
    # Reject an existing/symlink output and never create it within input checkouts.
    require(not a.artifacts_dir.is_symlink(), "artifact_root_symlink")
    input_dirs = [repo, harness, art]
    if a.cargo_home is not None:
        input_dirs.append(a.cargo_home.resolve())
    require(not a.output.is_symlink() and not out.exists()
            and all(outside(out, x) for x in input_dirs), "fresh_isolated_output_required")
    out.mkdir(mode=0o700)
    report = {"schema": 1, "scope": "W3 local preflight only; no official QA05 or release",
              "started_utc": now(), "status": "FAIL", "metadata": "NOT_VERIFIED",
              "w1": {"status": "NOT_RUN"}, "ci_fields": "NOT_VERIFIED",
              "qa05": "NOT_RUN", "official_historical_qa05": "FAIL_7_OF_8",
              "g1_xh": "BLOCKED", "g8_full": "NOT_RUN", "release_approved": False,
              "w1_donor": DONOR, "w1_baseline_sha256": BASELINE_SHA, "harness_commit": HARNESS}
    rc = 1
    try:
        require(sys.platform == "linux", "local_linux_only")
        validate_source(repo, a.commit, a.tree)
        value = checked_json(a.manifest, a.manifest_sha256)
        artifacts = validate_manifest(value, a.commit, a.tree, art)
        validate_manifest_source_adapter(value, repo, a.commit)
        ref_matches = validate_harness(harness, a.commit, a.tree)
        report.update(metadata="PASS", commit_sha=a.commit, tree_sha=a.tree, cargo_lock_sha256=LOCK,
                      manifest_sha256=a.manifest_sha256, artifact_hashes=artifacts,
                      harness_integration_ref_matches=ref_matches)
        if a.ci_summary or a.ci_summary_sha256:
            require(a.ci_summary is not None and a.ci_summary_sha256 is not None,
                    "ci_summary_and_independent_digest_required")
            ci_fields(checked_json(a.ci_summary, a.ci_summary_sha256), a.commit)
            report["ci_fields"] = "REPORTED_PASS_REQUIRES_LIVE_VERIFICATION"
            report["ci_summary_sha256"] = a.ci_summary_sha256
        if a.verify_only:
            report["status"] = "METADATA_PASS_W1_NOT_RUN"
            rc = 0
        else:
            require(a.cargo is not None and a.rustc is not None and a.cargo_home is not None,
                    "offline_toolchain_paths_required")
            try:
                report["w1"] = run_w1(repo, a.commit, out, a.cargo.resolve(), a.rustc.resolve(),
                                      a.cargo_home.resolve())
            except CheckError as exc:
                report["w1"] = {
                    "status": "FAIL" if str(exc) in {"w1_timeout", "w1_log_size_limit",
                                                     "w1_postrun_source_drift"} else "NOT_RUN",
                    "reason": str(exc),
                }
                raise
            require(report["w1"]["status"] == "PASS", "w1_exact_four_tests_not_pass")
            report["status"] = "PASS"
            rc = 0
        # Re-read source, artifact and manifest after execution. No test can
        # turn drift or an untrusted local replacement into a PASS.
        validate_source(repo, a.commit, a.tree)
        require(checked_json(a.manifest, a.manifest_sha256) == value, "manifest_drift")
        require(validate_manifest(value, a.commit, a.tree, art) == artifacts, "artifact_drift")
        validate_manifest_source_adapter(value, repo, a.commit)
        require(validate_harness(harness, a.commit, a.tree) == ref_matches, "harness_ref_drift")
        if a.ci_summary is not None:
            ci_fields(checked_json(a.ci_summary, a.ci_summary_sha256), a.commit)
        report["postrun_recheck"] = "PASS"
        if (report["w1"]["status"] == "PASS" and ref_matches
                and report["ci_fields"] == "REPORTED_PASS_REQUIRES_LIVE_VERIFICATION"):
            report["qa05_prerequisite_fields"] = "READY_FOR_LEAD_AND_LIVE_CI_VERIFICATION"
        else:
            report["qa05_prerequisite_fields"] = "NOT_READY"
        report["qa05_command_template"] = [
            "python3", "tests_e2e/rc_acceptance_05/full.py", "--commit", a.commit,
            "--tree", a.tree, *QA05_FLAGS, "--output", "<FRESH_PRIVATE_OUTPUT>",
        ]
    except CheckError as exc:
        report["status"] = "FAIL"
        report["error"] = str(exc)
        rc = 1
    except (OSError, ValueError, TypeError, subprocess.SubprocessError, tarfile.TarError) as exc:
        report["status"] = "FAIL"
        report["error"] = type(exc).__name__
        rc = 1
    finally:
        report["ended_utc"] = now()
        with (out / "preflight.json").open("x", encoding="utf-8") as f:
            json.dump(report, f, sort_keys=True, indent=2)
            f.write("\n")
    print("W3", report["status"], "W1", report["w1"]["status"], "QA05 NOT_RUN")
    return rc


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except CheckError as exc:
        print("W3 FAIL", str(exc), file=sys.stderr)
        raise SystemExit(1)
