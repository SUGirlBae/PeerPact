#!/usr/bin/env python3
"""Verify QA05 metadata offline. Evidence integrity and candidate acceptance are separate."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

from full import allowlists, rollup
from lab import no_duplicate_fields
from pairs import CASES, GRAPH, PROBE, distribution, first_probe
from rust_checks import M1, require
from source_gate import M1_PIN, SHA, WAIT, validate
from writer import COMMANDS

HERE = Path(__file__).resolve().parent
EVIDENCE = HERE / "evidence"
PENDING = (
    *CASES,
    GRAPH,
    PROBE,
    "timed-membership-guards",
    "qa04_rust",
    "v2_repair_local",
    "v2_receipt_local",
    "windows_acl",
    "windows_dpapi",
    "macos",
    "wan_cross_host",
    "two_machines",
    "real_model_wake",
    "wake_wait_live",
    "full_first",
    "full_repeat",
    "old_binary_downgrade",
    "relay_build",
    "rc_approval",
)


def load(file):
    require(
        file.is_file() and not file.is_symlink() and file.stat().st_size <= 1024 * 1024,
        "unexpected evidence file",
    )
    return json.loads(file.read_text(encoding="utf-8"), object_pairs_hook=no_duplicate_fields)


def checksum_files(root):
    actual = set()
    for path in root.rglob("*"):
        relative = path.relative_to(root)
        require(not path.is_symlink(), "unexpected symlink")
        if path.is_file() and "__pycache__" not in relative.parts and str(relative) != "SHA256SUMS":
            actual.add(relative.as_posix())
    seen = set()
    for line in (root / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._/-]+)", line)
        require(match, "bad checksum line")
        sha, name = match.groups()
        require(name in actual and name not in seen, "foreign or repeated file")
        data = (root / name).read_bytes()
        require(hashlib.sha256(data).hexdigest() == sha, "digest mismatch")
        seen.add(name)
    require(seen == actual and seen, "missing checksum")
    return len(seen)


def check_rust(report, names):
    require(
        report["status"] == "PASS"
        and report["cleanup"] == "PASS"
        and report["exit"] == 0
        and report["tests"] == dict.fromkeys(names, "ok")
        and not report["failure_locations"]
        and SHA.fullmatch(report["sha256"]),
        "Rust selection or result drift",
    )


def check_writer(report, pin):
    require(
        report["case"] == "writer-fence"
        and report["sha256"] == pin
        and report["status"] == report["cleanup"] == "PASS"
        and report["model_invoked"] is False,
        "writer provenance mismatch",
    )
    require(
        report["children_started"] == report["distinct_port_sets"] == 6
        and report["children_remaining"] == 0
        and set(report["collisions"]) == set(COMMANDS),
        "writer cleanup or port coverage incomplete",
    )
    for row in report["collisions"].values():
        require(
            0 < row["exit"] < 126
            and row["writer_diagnostic"] is True
            and row["owner_healthy"] is True,
            "ambiguous writer rejection",
        )
    require(
        all(
            report[k] is True
            for k in (
                "independent_healthy",
                "independent_survived",
                "identity_preserved",
                "reopened_after_sigkill",
            )
        ),
        "reopen or concurrent replica failed",
    )


def check_plans(plans):
    require(
        plans["status"] == "PASS"
        and plans["versions"] == [6, 7, 7]
        and plans["pending_partial_indexes"] == 1
        and plans["membership_tables"] == 2
        and plans["total_rows"] == 65536
        and plans["pending"] == [16, 16]
        and plans["flush_selected"] == 16,
        "migration or preservation mismatch",
    )
    for version, indexed in [("v6", False), ("v7", True)]:
        rows = plans[version]
        require(
            [r["query"] for r in rows] == ["pending_count", "pending_poll", "flush_outbox_once"],
            "query omitted",
        )
        for row in rows:
            steps = row["plan"]
            scan = any(re.fullmatch(r"SCAN (?:outbox|o)(?:$| (?!USING ).*)", s) for s in steps)
            uses = any(
                re.match(
                    r"(?:SCAN|SEARCH) (?:outbox|o) USING (?:COVERING )?INDEX "
                    r"idx_outbox_pending(?: |$)",
                    s,
                )
                for s in steps
            )
            require(
                uses is indexed
                and row["uses_pending_index"] is indexed
                and scan is not indexed
                and row["full_outbox_scan"] is scan,
                "EXPLAIN does not support conclusion",
            )


def check_store(report, extended):
    # This frozen M1 snapshot contains real FAILs. Removing one invalidates the report.
    require(
        report["status"] == "FAIL"
        and report["exit"] == 1
        and report["cleanup"] == "PASS"
        and SHA.fullmatch(report["sha256"]),
        "Store exit or cleanup mismatch",
    )
    checks = report["checks"]
    expected = {"schema_and_plan", "dotted_sibling", "separate_projects", "wildcard_sibling"}
    if extended:
        expected.update({"reverse_dotted", "stale_snapshot", "v7_into_v6"})
    require(set(checks) == expected, "wrong backup cases")
    check_plans(checks["schema_and_plan"])
    for name in ("separate_projects", "wildcard_sibling", "dotted_sibling"):
        row = checks[name]
        bad = name == "dotted_sibling"
        require(
            row["status"] == ("FAIL" if bad else "PASS")
            and all(
                row[k] is True
                for k in (
                    "backup_verified",
                    "restore_accepted",
                    "local_canaries_absent",
                    "private_destination_intact",
                )
            )
            and row["foreign_counters"] == int(bad)
            and row["exported_counters"] == 1 + int(bad)
            and row["scope_only"] is not bad
            and row["target_high_seq"] == 2
            and row["unrelated_high_seq_before"] == 7
            and row["unrelated_high_seq_after"] == (3 if bad else 7),
            "backup evidence changed",
        )
    if extended:
        require(
            checks["reverse_dotted"]
            == dict(
                status="PASS",
                restore_accepted=True,
                exported_counters=1,
                target_high_seq=2,
                unrelated_high_seq_after=7,
            ),
            "reverse scope",
        )
        require(
            checks["stale_snapshot"]
            == dict(
                status="FAIL",
                restore_accepted=True,
                snapshot_high_seq=2,
                high_seq_before=7,
                high_seq_after=2,
            ),
            "historical rollback lost",
        )
        require(
            checks["v7_into_v6"]
            == dict(
                status="PASS",
                source_version=7,
                target_version=6,
                unsupported_schema=True,
                target_rows=0,
                existing_state_intact=True,
            ),
            "restore version gate",
        )


def check_contracts(root, attempts):
    require(
        attempts and attempts[0] == "contracts-01" and len(attempts) >= 2,
        "contract run history missing",
    )
    previous = None
    for i, stem in enumerate(attempts, 1):
        require(stem == f"contracts-{i:02}", "contract run numbering")
        entry = load(root / (stem + ".json"))
        require(
            entry["cleanup"] == "PASS"
            and entry["model_invoked"] is False
            and entry["wake_wait_live"] == "NOT_RUN",
            "unsafe mock scope",
        )
        names = set(entry["tests"])
        groups = {
            g: sum(n.startswith(g + ".") for n in names)
            for g in ("test_contract", "test_wake_wait_mock")
        }
        require(
            entry["groups"] == groups == {"test_contract": 27, "test_wake_wait_mock": 4}
            and len(names) == 31
            and (previous is None or previous == names),
            "offline coverage drift",
        )
        previous = names
        failures = {k: v for k, v in entry["tests"].items() if v["status"] != "PASS"}
        require(entry["status"] == ("FAIL" if failures else "PASS"), "contract result changed")
        if i in (1, 3):
            require(
                list(failures)
                == ["test_wake_wait_mock.WaitMock.test_call_cannot_change_recipient_or_bounds"]
                and next(iter(failures.values()))["exception"] == "TimeoutError",
                "initialization timeout omitted",
            )
        else:
            require(not failures, "unexpected contract failure")
        timing = root / (stem + "-timing.json")
        if timing.exists():
            measurements = load(timing)
            require(
                len(measurements) == 4
                and {m["test"] for m in measurements}
                == {n for n in names if n.startswith("test_wake_wait_mock.")}
                and all(
                    isinstance(m["setup_ms"], int) and m["setup_ms"] >= 0 for m in measurements
                ),
                "mock timing incomplete",
            )


def snapshot():
    count = checksum_files(HERE)
    info = load(EVIDENCE / "target.json")
    validate(info["source"])
    require(
        info["source"] == M1_PIN and info["decision"] == WAIT and info["status"] == "FAIL",
        "source or verdict mismatch",
    )
    require(
        info["full_builds"] == 0
        and info["model_invoked"] is False
        and info["signed_recipient_receipt"] == "NOT_VERIFIED"
        and info["not_run"] == dict.fromkeys(PENDING, "NOT_RUN"),
        "scope or skipped coverage mismatch",
    )
    require(
        info["rust_selected_after_merge"] == {k: len(v) for k, v in allowlists().items()},
        "post-M2 selection drift",
    )
    build = load(EVIDENCE / "build.json")
    require(
        build["cargo_lock_before"] == build["cargo_lock_after"] == M1_PIN["cargo_lock"]
        and build["integration_tree"] == M1_PIN["tree"]
        and build["adapter"] == M1_PIN["adapter"]
        and build["archive"] == M1_PIN["archive"]
        and set(build["targets"]) == set(M1),
        "build provenance mismatch",
    )
    focus = load(EVIDENCE / "confirmation" / "preflight.json")
    node = focus["node"]
    require(
        focus["source"] == M1_PIN
        and node == build["node"] == info["node"]
        and SHA.fullmatch(node["sha256"])
        and node["bytes"] > 0
        and focus["status"] == "FAIL"
        and focus["groups"]
        == {**dict.fromkeys(M1, "PASS"), "writer-fence": "PASS", "store-probe": "FAIL"},
        "focused verdict drift",
    )
    for group, (package, names) in M1.items():
        detail = build["targets"][group]
        require(
            detail["exit"] == 0
            and detail["bytes"] > 0
            and detail["error_codes"] == []
            and detail["command"]
            == f"cargo test --offline --locked -j4 -p {package} --test {group} --no-run --message-format=json",
            "unlocked or incomplete focused compile",
        )
        for label in ["confirmation"] if group == "bound_auth_cli" else ["initial", "confirmation"]:
            result = load(EVIDENCE / label / (group + ".json"))
            check_rust(result, names)
            require(result["sha256"] == detail["sha256"], "wrong test binary")
    check_writer(load(EVIDENCE / "confirmation" / "writer-fence.json"), node["sha256"])
    store = []
    for label in ("initial", "confirmation", "extended"):
        report = load(EVIDENCE / label / "store-probe.json")
        check_store(report, label == "extended")
        store.append(report)
    require(
        store[0] == store[1]
        and all(store[2]["checks"][key] == data for key, data in store[0]["checks"].items()),
        "Store reproduction diverged",
    )
    check_contracts(EVIDENCE / "offline", info["contract_runs"])
    for name in info["startup_diagnostics"]:
        require(re.fullmatch(r"startup-\d{2}.json", name), "unexpected diagnostic")
        diag = load(EVIDENCE / "offline" / name)
        require(
            diag["cleanup"] == "PASS"
            and diag["adapter_sha256"] == M1_PIN["adapter"]
            and diag["model_invoked"] is False
            and diag["wake_wait_live"] == "NOT_RUN"
            and all(row["tools_called"] == 0 for row in diag["measurements"]),
            "startup diagnostic scope",
        )
    print(f"Integrity PASS ({count} SHA-256 entries) | M1 FAIL | {WAIT} | {M1_PIN['commit']}")
    return info["status"]


def full_results(root):
    """Optional review of a new run. A missing membership adapter cannot turn green."""
    verdicts = []
    inventories = []
    for label in ("first", "repeat"):
        folder = root / label
        summary = load(folder / "summary.json")
        inv = load(folder / "QA05-BUILD.json")
        inventories.append(inv)
        validate(inv["source"], full=True)
        require(
            summary["source"] == inv["source"]
            and summary["pass"] == label
            and set(summary["started_cases"]) == set(CASES)
            and summary["cleanup"] == "PASS"
            and not summary["model_invoked"],
            "incomplete pass or provenance",
        )
        expected = {k: inv[k]["sha256"] for k in ("node", "relay", "wake_wait")}
        require(
            all(SHA.fullmatch(v) for v in expected.values())
            and expected["wake_wait"] == inv["source"]["adapter"],
            "artifact checksum",
        )
        for case in CASES:
            row = load(folder / (case + ".json"))
            require(
                row["case"] == case
                and row["status"] == summary["started_cases"][case]
                and row["cleanup"] == "PASS"
                and row["children_remaining"] == 0
                and row["children_stopped"] is True
                and row["model_invoked"] is False
                and row["signed_recipient_receipt"] == "NOT_VERIFIED"
                and row["package"]["source"] == inv["source"]
                and row["package"]["artifact_sha256"] == expected,
                "cross-run evidence drift",
            )
            if row["status"] == "PASS":
                require(
                    first_probe(row) == row["first_probe_reliability"] == "PASS"
                    and row["direct_wake"] == {"enabled": False, "grants": 0, "projections": 0}
                    and all(c["status"] == "PASS" for c in row["checks"]),
                    "false case pass",
                )
            verdicts.append(row["status"])
        if label == "first":
            samples = [load(folder / f"probe-{i:02}.json") for i in range(1, 11)]
            require(distribution(samples) == load(folder / (PROBE + ".json")), "first probe drift")
            graph = load(folder / (GRAPH + ".json"))
            guards = load(folder / "timed-membership-guards.json")
            require(
                graph["cleanup"] == "PASS"
                and graph["children_remaining"] == 0
                and guards["status"] == "NOT_RUN",
                "review published M2 membership adapter",
            )
            verdicts.extend(
                [
                    distribution(samples)["status"],
                    graph["status"],
                    guards["status"],
                    summary["focus"],
                ]
            )
            for group, names in allowlists().items():
                if summary["rust"][group] == "PASS":
                    check_rust(load(folder / (group + ".tests.json")), names)
                verdicts.append(summary["rust"][group])
    require(inventories[0] == inventories[1], "archive or binary drift between passes")
    verdict = rollup(verdicts)
    require(load(root / "result.json")["status"] == verdict, "false full verdict")
    print("Independent build comparison PASS | acceptance", verdict)
    return verdict


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--full-output", type=Path)
    cli.add_argument(
        "--require-pass",
        action="store_true",
        help="also require candidate acceptance, including complete coverage",
    )
    opts = cli.parse_args()
    try:
        status = full_results(opts.full_output) if opts.full_output else snapshot()
        return int(opts.require_pass and status != "PASS")
    except Exception as exc:
        print("Integrity FAIL", type(exc).__name__, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
