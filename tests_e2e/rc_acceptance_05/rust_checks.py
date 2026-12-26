"""Run only named integration tests and the offline, in-memory QA Store consumer."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

M1 = {
    "migration_v7_and_scope": (
        "peerpact-store",
        (
            "v6_to_v7_upgrade_idempotency_and_downgrade_fail_closed",
            "membership_tables_enforce_strict_types_and_check_constraints",
            "explain_query_plan_proves_idx_outbox_pending_used",
            "bounded_acked_pull_compaction_preserves_durability_and_unrelated_rows",
            "scoped_project_export_and_restore_isolates_projects_and_private_keys",
        ),
    ),
    "peerpact_config": (
        "peerpact-sync",
        (
            "valid_peerpact_config_loads_and_defaults_have_no_hardcoded_infra",
            "deterministic_env_and_runtime_override_precedence",
            "unknown_schema_unknown_fields_and_unsafe_urls_fail_closed",
            "over_permissive_permissions_and_acl_hook_fail_closed",
            "sample_configs_parse_cleanly_with_no_developer_hosts",
        ),
    ),
    "bound_auth_cli": ("peerpact-node", ("cli_one_writer_per_replica_even_on_different_ports",)),
}


def require(value, description):
    if not value:
        raise RuntimeError(description)


def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def artifacts(file):
    rows = [json.loads(line) for line in file.read_text().splitlines()]
    require(
        rows and rows[-1].get("reason") == "build-finished" and rows[-1]["success"],
        "incomplete build",
    )
    return [r for r in rows if r["reason"] == "compiler-artifact"]


def test_executable(rows, name, target):
    choices = {
        Path(r["executable"])
        for r in rows
        if r.get("executable") and r["profile"]["test"] and r["target"]["name"] == name
    }
    require(len(choices) == 1, "ambiguous executable")
    path = choices.pop()
    require(
        path.resolve(strict=True).is_relative_to(target.resolve(strict=True)),
        "unexpected test directory",
    )
    return path


def safe_env(root):
    return dict(
        PATH="/usr/bin:/bin",
        LANG="C.UTF-8",
        HOME=str(root),
        TMPDIR=str(root),
        PEERPACT_PEER_BIND="127.0.0.1",
        PEERPACT_PROBE_INTERVAL_S="0",
        PEERPACT_DIRECT_WAKE_ENABLED="0",
        PEERPACT_AUTO_MESH="0",
        PEERPACT_UPDATE_OFFLINE="1",
        PEERPACT_COLDSTART="off",
        PEERPACT_TUNNEL_AUTO_RESTORE="0",
        PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE="1",
        NO_PROXY="127.0.0.1,localhost,::1",
    )


def selected(exe, names, scratch, *, timeout=240):
    require(
        names
        and len(names) == len(set(names))
        and all(re.fullmatch(r"[A-Za-z0-9_:]+", name) for name in names),
        "expected nonempty, exact test names",
    )
    before = digest(exe)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="subset-") as temp:
        env = safe_env(temp)
        listed = subprocess.run(
            [exe, "--list"], env=env, cwd=temp, check=True, capture_output=True, timeout=30
        ).stdout.decode()
        available = set(re.findall(r"(?m)^(\w+(?:::\w+)*): test$", listed))
        require(set(names) <= available, "reviewed test name missing")
        proc = subprocess.run(
            [exe, "--exact", "--test-threads=1", "--color", "never", *names],
            env=env,
            cwd=temp,
            capture_output=True,
            timeout=timeout,
        )
        output = proc.stdout.decode(errors="replace")
        results = re.findall(r"(?m)^test ([a-zA-Z0-9_:]+) \.\.\. (ok|FAILED|ignored)$", output)
        failures = re.findall(r"panicked at (crates/[A-Za-z0-9_/-]+\.rs:\d+:\d+)", output)
    require(digest(exe) == before and not Path(temp).exists(), "cleanup or binary drift")
    require(
        len(names) == len(results) and set(names) == {n for n, _ in results},
        "incomplete Rust test evidence",
    )
    passed = proc.returncode == 0 and all(v == "ok" for _, v in results)
    return {
        "status": "PASS" if passed else "FAIL",
        "exit": proc.returncode,
        "sha256": before,
        "tests": dict(results),
        "failure_locations": failures,
        "filtered": len(available) - len(names),
        "cleanup": "PASS",
    }


def compile_consumer(source, target, rows, exe, filename, names):
    require(
        filename in ("store_probe.rs", "membership_fixture.rs", "authority_probe.rs")
        and not exe.exists(),
        "unexpected consumer",
    )
    # Resolve dependencies from the exact locked Cargo invocation even with
    # Cargo layouts using an isolated output directory for each crate.
    libs = {}
    deps = set()
    for r in rows:
        for name in r["filenames"]:
            path = Path(name)
            if path.suffix not in (".rlib", ".so", ".rmeta"):
                continue
            require(path.resolve().is_relative_to(target.resolve()), "foreign dependency")
            deps.add(path.parent)
            if path.suffix == ".rlib":
                libs.setdefault(r["target"]["name"], set()).add(path)
    cmd = [
        "rustc",
        "--edition=2021",
        "-C",
        "debuginfo=0",
        "-o",
        str(exe),
        str(HERE / filename),
    ]
    for dep in sorted(deps):
        cmd.extend(["-L", f"dependency={dep}"])
    for name in names:
        require(len(libs.get(name, ())) == 1, "ambiguous locked dependency")
        cmd.extend(["--extern", f"{name}={next(iter(libs[name]))}"])
    subprocess.run(
        cmd,
        cwd=source,
        env=dict(os.environ, QA05_SOURCE=str(source)),
        check=True,
        stdin=subprocess.DEVNULL,
        timeout=180,
    )


def build_membership_fixture(work):
    exe = work / "membership-fixture"
    rows = artifacts(work / "binaries.jsonl")
    compile_consumer(
        work / "source",
        work / "target",
        rows,
        exe,
        "membership_fixture.rs",
        ("peerpact_node", "peerpact_crypto", "peerpact_store", "tokio", "serde_json"),
    )
    return exe, digest(exe)


def store_probe(source, target, rows, scratch):
    with tempfile.TemporaryDirectory(dir=scratch, prefix="store-") as d:
        exe = Path(d) / "store-probe"
        compile_consumer(
            source,
            target,
            rows,
            exe,
            "store_probe.rs",
            ("peerpact_store", "tokio", "sqlx", "serde_json"),
        )
        pin = digest(exe)
        proc = subprocess.run([exe], env=safe_env(d), cwd=d, capture_output=True, timeout=90)
        require(proc.returncode in (0, 1), "Store consumer failed to run")
        checks = json.loads(proc.stdout)
    require(not Path(d).exists(), "Store test cleanup")
    return {
        "status": "PASS" if proc.returncode == 0 else "FAIL",
        "exit": proc.returncode,
        "sha256": pin,
        "cleanup": "PASS",
        "checks": checks,
    }
