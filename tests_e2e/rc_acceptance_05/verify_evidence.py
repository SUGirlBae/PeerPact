#!/usr/bin/env python3
"""Verify QA05 metadata offline. Evidence integrity and candidate acceptance are separate."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

from diagnostics import GRAPH_REPEATS, CLOCK_COHORT, clock_stats
from full import RESTORE_TARGETS, RUST_TARGETS, allowlists, reviewed_rust, rollup, NOT_RUN
from evidence_checks import (
    ARTIFACTS,
    check_recorded_integration,
    check_process,
    check_case,
    check_graph,
    check_guards,
    check_guard,
)
from membership import REQUIRED, summarize
from transitions import MODES, N, LABEL, summary as transition_summary
from lab import no_duplicate_fields
from pairs import CASES, GRAPH, MEMBER, PROBE, distribution
from rust_checks import M1, require
from source_gate import M1_PIN, SHA, WAIT, validate
from writer import COMMANDS
from observer_evidence import inspect_trace, compare, verify_comparison

HERE = Path(__file__).resolve().parent
EVIDENCE = HERE / "evidence" / "m1"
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
    # The historical M1 and M2 probes both have real failures. Preserve them.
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


def check_m1():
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


PUBLISHED = {
    "m53_b17bf97": (
        "b17bf97cafa2faa5a573685b666bba81cd366241",
        "6311f862f24d9b8b7683e83d3a68b6e7ce463c1b",
        "f919b9326c826b954db695367e6a2c5942953a1f3e84ecedae8adb80e9b94b7b",
    ),
    "m2": (
        "d944bf7a50322945142883cf966354399464c3d6",
        "272020b9f94633d10143ff7a9abb29579fde5b15",
        "a2263d95b294b2b827f3564da8585a317570ef7873d602cd2700d4c5f7df11df",
    ),
    "integration": (
        "1f04238f5ede9db1a80aef4c53521b18032222d7",
        "c0aadcd0dada1adc30a50d249796e44150fdf14b",
        "f2e895a944ec340dd2ae280598312f49574f4a2cc419863c52a76c57d87d6e76",
    ),
}


def recorded_store(report):
    """Recompute scope and monotonicity independently on the eight-case consumer."""
    checks = report["checks"]
    scoped = ("separate_projects", "wildcard_sibling", "dotted_sibling", "dotted_lower")
    require(
        set(checks)
        == {*scoped, "stale_snapshot", "reverse_dotted", "schema_and_plan", "v7_into_v6"}
        and report["cleanup"] == "PASS"
        and SHA.fullmatch(report["sha256"]),
        "incomplete Store report",
    )
    check_plans(checks["schema_and_plan"])
    for name in scoped:
        row = checks[name]
        before = 1 if name == "dotted_lower" else 7
        require(row["unrelated_high_seq_before"] == before, "wrong neighbor setup")
        isolated = (
            row["foreign_counters"] == 0
            and row["exported_counters"] == 1
            and row["scope_only"] is True
            and row["target_high_seq"] == 2
            and row["unrelated_high_seq_after"] == before
            and all(
                row[k] is True
                for k in (
                    "backup_verified",
                    "private_destination_intact",
                    "local_canaries_absent",
                    "restore_accepted",
                )
            )
        )
        require(row["status"] == ("PASS" if isolated else "FAIL"), "wrong project scope status")
    require(
        checks["reverse_dotted"]
        == dict(
            status="PASS",
            restore_accepted=True,
            exported_counters=1,
            target_high_seq=2,
            unrelated_high_seq_after=7,
        ),
        "reverse restore drift",
    )
    r = checks["stale_snapshot"]
    require(
        r["snapshot_high_seq"] == 2
        and r["high_seq_before"] == 7
        and r["status"] == ("PASS" if r["high_seq_after"] == 7 else "FAIL"),
        "stale restore status",
    )
    r = checks["v7_into_v6"]
    require(
        r["source_version"] == 7
        and r["target_version"] == 6
        and r["unsupported_schema"] is True
        and r["target_rows"] == 0
        and r["existing_state_intact"] is True
        and r["status"] == "PASS",
        "unsafe downgrade",
    )
    expected = rollup([c["status"] for c in checks.values()])
    require(
        expected == report["status"] and report["exit"] == int(expected == "FAIL"),
        "Store aggregate drift",
    )


def built(folder, name, command):
    entry = load(folder / (name + ".build.json"))
    require(
        entry["status"] == "PASS"
        and entry["exit"] == 0
        and entry["rust_error_codes"] == []
        and entry["command"] == "cargo " + command + " --message-format=json",
        "unexpected Rust build",
    )


def check_focused_failure(report, names):
    """Distinguish a recorded libtest panic from incomplete evidence. Never grant PASS."""
    tests = report["tests"]
    locations = report["failure_locations"]
    require(
        set(report)
        == {"status", "cleanup", "exit", "sha256", "tests", "failure_locations", "filtered"}
        and report["status"] == "FAIL"
        and report["cleanup"] == "PASS"
        and type(report["filtered"]) is int
        and report["filtered"] >= 0
        and type(report["exit"]) is int
        and report["exit"] == 101
        and SHA.fullmatch(report["sha256"])
        and int(report["sha256"], 16)
        and set(tests) == set(names)
        and set(tests.values()) <= {"ok", "FAILED"}
        and "FAILED" in tests.values()
        and isinstance(locations, list)
        and locations
        and all(re.fullmatch(r"crates/[A-Za-z0-9_/-]+\.rs:\d+:\d+", loc) for loc in locations),
        "ambiguous focused Rust failure",
    )


def check_focus(folder, inv, history, *, published=False):
    result = load(folder / "preflight.json")
    require(
        result["node"] == {"sha256": inv["node"]["sha256"], "bytes": inv["node"]["size"]}
        and result["source"] == inv["source"]
        and result["model_invoked"] is False
        and result["signed_recipient_receipt"] == "NOT_VERIFIED",
        "focused build mismatch",
    )
    groups = {}
    for name, (package, names) in M1.items():
        built(folder, name, f"test --offline --locked -j4 -p {package} --test {name} --no-run")
        run = load(folder / (name + ".json"))
        if not (published or history) and run["status"] == "FAIL":
            check_focused_failure(run, names)
        else:
            check_rust(run, names)
        groups[name] = run["status"]
    check_writer(load(folder / "writer-fence.json"), inv["node"]["sha256"])
    report = load(folder / "store-probe.json")
    if history:
        check_store(report, True)
    else:
        recorded_store(report)
    groups.update({"writer-fence": "PASS", "store-probe": report["status"]})
    require(
        result["groups"] == groups and result["status"] == rollup(list(groups.values())),
        "wrong focused verdict",
    )
    return result["status"]


def check_selected(folder, updates):
    names = reviewed_rust(updates)
    targets = {**RUST_TARGETS, **(RESTORE_TARGETS if updates else {})}
    for name, (package, _, args) in targets.items():
        built(folder, name, f"test --offline --locked -j4 -p {package} {' '.join(args)} --no-run")
    observed = {}
    writer = load(folder / "bound_auth_cli.json")
    binaries = {"bound_auth_cli": writer["sha256"]}
    for g, tests in names.items():
        report = load(folder / (g + ".tests.json"))
        if report["status"] == "PASS":
            check_rust(report, tests)
        else:
            require(
                report["status"] == "FAIL"
                and report["cleanup"] == "PASS"
                and report["exit"] != 0
                and set(report["tests"]) == set(tests)
                and "FAILED" in report["tests"].values(),
                "ambiguous Rust failure",
            )
        parent = {
            "v2_receipt": "node",
            "v2_journal": "node",
            "m2_delivery": "node",
            "m2_roster": "node",
            "m2_crypto": "crypto",
            "v2_cli": "bound_auth_cli",
            "roster_live": "node",
            "graph_recovery": "node",
            "concurrent_watermark": "timed_membership",
        }.get(g, g)
        require(
            binaries.setdefault(parent, report["sha256"]) == report["sha256"],
            "Rust group binary mismatch",
        )
        if g == "v2_cli":
            # Two disjoint selections from the same libtest --list inventory.
            require(
                type(writer["filtered"]) is type(report["filtered"]) is int
                and writer["filtered"] + len(writer["tests"])
                == report["filtered"] + len(report["tests"])
                >= len(writer["tests"]) + len(report["tests"]),
                "inconsistent CLI test inventory",
            )
        observed[g] = report["status"]
    return observed


def history_checks(folder, get):
    first = folder / "confirmation"
    info = load(first / "summary.json")
    require(
        info["status"] == "FAIL"
        and info["coverage"] == "INCOMPLETE"
        and info["completed_guards"] == 3
        and info["relay"] == "NOT_RUN"
        and info["missing_reports"] == 4
        and info["setup_failure"] == "p2p-signed_revocation"
        and info["control_status"] == "NOT_RECORDED",
        "partial confirmation silently upgraded",
    )
    for route, guard in sorted(REQUIRED):
        if route != "p2p":
            continue
        tag = route + "-" + guard
        row = get(MEMBER, first / "membership" / (tag + ".json"))
        require(
            row["status"] == info["per_case"][tag]
            and (row["route"], row["guard"]) == (route, guard),
            "confirmation case changed",
        )
        if tag == info["setup_failure"]:
            require(
                row["status"] == "FAIL"
                and row["steps"] == []
                and "lab.py#440" in row["locations"]
                and row["active_control"] is False,
                "failed setup removed",
            )
        else:
            check_guard(row, frozen=True)
    check_matrix_guards(folder / "recheck", get, legacy=False, historical=True)
    attempts = {
        (r["phase"], r["status"], r["side"])
        for f in (folder / "membership").glob("*.json")
        for r in load(f)["probe_anomalies"]
    }
    require(
        attempts == {("p2p-only", 429, "B"), ("server-only", 408, "B")}, "probe failures removed"
    )


def check_matrix_guards(folder, get, *, legacy, historical):
    reports = []
    for route, guard in sorted(REQUIRED):
        row = get(MEMBER, folder / "membership" / f"{route}-{guard}.json")
        require((row["route"], row["guard"]) == (route, guard), "renamed membership evidence")
        reports.append(row)
    result = load(folder / (MEMBER + ".json"))
    if not historical and any(not r["active_control"] or len(r["steps"]) != 12 for r in reports):
        require(
            result == summarize(reports) and result["status"] == "FAIL", "incomplete guard upgraded"
        )
        total = 0
        for row in reports:
            if row["active_control"] and len(row["steps"]) == 12:
                total += check_guard(row)
            else:
                require(
                    row["status"] == "FAIL" and row.get("exception") and not row.get("observation"),
                    "partial guard upgraded",
                )
    else:
        total = check_guards(reports, result, legacy=legacy, frozen=historical)
    return result["status"], total


def check_extensions(folder, get, history, *, trace_probes=False):
    samples = [get(PROBE, folder / f"probe-{i:02}.json") for i in range(1, 11)]
    require(all(not s.get("change_to") for s in samples), "wrong probe cohort")
    from probe_trace import check_cohort

    check_cohort(samples, trace_probes)
    probe = distribution(samples)
    require(probe == load(folder / (PROBE + ".json")), "probe totals drift")
    graph = get(GRAPH)
    if graph["status"] == "PASS":
        check_graph(graph)
    guards, total = check_matrix_guards(folder, get, legacy=history, historical=history)
    if history:
        history_checks(folder, get)
    results = {GRAPH: graph["status"], PROBE: probe["status"], MEMBER: guards}
    if not history and (folder / "recheck").exists():
        dest = folder / "recheck"
        graphs = []
        for i in range(1, GRAPH_REPEATS + 1):
            row = get(GRAPH, dest / f"graph-{i:02}.json")
            if row["status"] == "PASS":
                check_graph(row)
            graphs.append(row["status"])
        guards, total = check_matrix_guards(dest, get, legacy=False, historical=False)
        overall = rollup([*graphs, guards])
        require(
            load(dest / "summary.json")
            == {"graph": graphs, "membership": guards, "status": overall},
            "follow-up results drift",
        )
        results["recheck"] = overall
    if not history and (folder / "clock-probes").exists():
        tests = []
        for index in range(1, CLOCK_COHORT + 1):
            sample = get(MEMBER, folder / "clock-probes" / f"sample-{index:02}.json")
            require(
                (sample["route"], sample["guard"]) == ("p2p", "clock_rollback"),
                "wrong clock condition",
            )
            if len(sample["steps"]) == 12:
                check_guard(sample)
            else:
                require(
                    sample["status"] == "FAIL" and sample.get("exception"),
                    "partial clock probe upgraded",
                )
            tests.append(sample)
        counters = clock_stats(tests)
        require(
            counters == load(folder / "clock-probes" / "summary.json"), "wrong P2P clock totals"
        )
        results["clock-probes"] = counters["status"]
    if not history and (folder / "graph-transport.json").exists():
        g = get(GRAPH, folder / "graph-transport.json")
        require(g["trace_graph"] is True, "missing forwarding diagnostics")
        inspect_trace(g)
        results["graph-transport"] = g["status"]
    if (folder / "observer-comparison").is_dir():
        results["observer-comparison"] = compare(folder / "observer-comparison", get)
    if history or (folder / (LABEL + ".json")).exists():
        groups = {}
        for mode in MODES:
            data = [get(PROBE, folder / LABEL / f"{mode}-{i:02}.json") for i in range(1, N + 1)]
            require(all(r["change_to"] == mode for r in data), "transition cohort mismatch")
            groups[mode] = data
        stats = transition_summary(groups)
        require(stats == load(folder / (LABEL + ".json")), "transition stats mismatch")
        results[LABEL] = stats["status"]
    return results, total


def check_authority(report):
    require(SHA.fullmatch(report["sha256"]) and report["cleanup"] == "PASS", "invalid probe")
    require(len(report["samples"]) == 2, "expected two independent cohorts")
    states = []
    for sample in report["samples"]:
        require(set(sample) == {"sequential", "concurrent", "sequential_after"}, "control missing")
        for row in sample.values():
            counts = [row[k] for k in ("accepted", "hash_mismatch", "other_errors")]
            mismatch = row["inconsistent_after_reopen"]
            require(
                row["pairs"] == 16
                and row["attempts"] == 32
                and all(type(v) is int and 0 <= v <= 32 for v in (*counts, mismatch))
                and sum(counts) == 32,
                "pinning counts",
            )
            expected = "PASS" if row["accepted"] == 32 and mismatch == 0 else "FAIL"
            require(row["status"] == expected, "incorrect authority status")
            states.append(expected)
    require(report["status"] == rollup(states), "authority aggregate")
    return report["status"]


def check_m53(folder):
    from m53_local import GROUPS

    states = []
    for key, (_, names) in GROUPS.items():
        result = load(folder / f"m53-{key}.json")
        base = load(folder / f"{key}.tests.json")
        require(
            result["sha256"] == base["sha256"]
            and result["cleanup"] == "PASS"
            and set(result["tests"]) == set(names)
            and not set(names).intersection(base["tests"]),
            "M5.3 selector or binary mismatch",
        )
        if result["status"] == "PASS":
            check_rust(result, names)
        else:
            require(
                result["status"] == "FAIL"
                and result["exit"] != 0
                and "FAILED" in result["tests"].values(),
                "invalid M5.3 failure",
            )
        states.append(result["status"])
    return {
        "authority": check_authority(load(folder / "authority-probe.json")),
        "regressions": rollup(states),
    }


def check_mock(folder):
    result = load(folder / "contracts-01.json")
    previous = load(EVIDENCE / "offline" / "contracts-04.json")
    require(
        result["groups"] == previous["groups"]
        and set(result["tests"]) == set(previous["tests"])
        and result["cleanup"] == "PASS"
        and result["model_invoked"] is False
        and result["wake_wait_live"] == "NOT_RUN"
        and result["status"] == "PASS"
        and all(t["status"] == "PASS" for t in result["tests"].values()),
        "mock coverage changed",
    )


def check_replay_scope(info, expected):
    """Pin the extended replay contract independently of which files survived."""
    pin = info["source"]
    require((pin["commit"], pin["tree"]) == tuple(expected), "unexpected replay source")
    required = {
        GRAPH,
        PROBE,
        MEMBER,
        "recheck",
        "clock-probes",
        "graph-transport",
        "observer-comparison",
    }
    require(required <= info["extensions"].keys(), "missing replay extension")
    require(set(info["rust"]) == set(reviewed_rust(True)), "missing expanded Rust selection")
    require(set(info.get("m53_local", {})) == {"authority", "regressions"}, "missing M5.3 groups")


def full_results(root, published=None, *, require_trace=False, replay=None):
    """Recompute every verdict, including failures retained in the historical recording."""
    history = published == "m2"
    selection = load(root / "selection.json")
    inventories = []
    verdicts = []
    seen_ids = set()
    count = passed = 0
    for label in ("first", "repeat"):
        folder = root / label
        info = load(folder / "summary.json")
        path = folder / "QA05-BUILD.json"
        inv = load(path)
        key = hashlib.sha256(path.read_bytes()).hexdigest()
        pin = inv["source"]
        validate(pin, full=True)
        if published:
            require(
                (pin["commit"], pin["tree"], key) == PUBLISHED[published], "published build drift"
            )
        require(
            selection == {k: pin[k] for k in ("commit", "tree", "m2_merge")}
            and pin == load(folder / "selection.json") == info["source"]
            and info["pass"] == label
            and info["inventory_sha256"] == key
            and info["model_invoked"] is False
            and info["signed_recipient_receipt"] == "NOT_VERIFIED"
            and info["cleanup"] == "PASS"
            and info["started_utc"] <= info["ended_utc"],
            "summary source, time or boundary drift",
        )
        require(
            inv["os"] == "linux"
            and inv["kind"] == "source-candidate"
            and inv["schema"] == 1
            and all(SHA.fullmatch(inv[k]["sha256"]) and inv[k]["size"] > 0 for k in ARTIFACTS)
            and inv["wake_wait"]["sha256"] == pin["adapter"],
            "invalid artifacts",
        )
        built(
            folder,
            "binaries",
            "build --offline --locked -j4 -p peerpact-node --bin peerpact-node -p peerpact-relay --bin peerpact-relay",
        )
        inventories.append((inv, key))

        def get(case, file=None, folder=folder, inv=inv, key=key):
            row = load(file or folder / (case + ".json"))
            check_process(row, case, inv, key)
            return row

        outcomes = {}
        for case in CASES:
            row = get(case)
            outcomes[case] = row["status"]
            if row["status"] == "PASS":
                passed += 1
                check_case(row, history)
                ids = [s["message_id_sha256"] for s in row["checks"] if "message_id_sha256" in s]
                require(
                    len(set(ids)) == (12 if case == "matrix" else 1)
                    and not seen_ids.intersection(ids),
                    "reused case or cross-build message",
                )
                seen_ids.update(ids)
        require(info["started_cases"] == outcomes, "false case rollup")
        statuses = list(outcomes.values())
        if label == "first":
            if replay is not None:
                check_replay_scope(info, replay)
                require_trace = True
            traced = info.get("trace_probes", False)
            require(not require_trace or traced is True, "requested probe diagnostics missing")
            if traced:
                require(
                    all(pin["commit"] != old[0] for old in PUBLISHED.values()),
                    "cannot add probe diagnostics to an uninstrumented recording",
                )
            extensions, total = check_extensions(folder, get, history, trace_probes=traced)
            updated = (
                replay is not None
                or published in ("integration", "m53_b17bf97")
                or (not published and (folder / "restore_store.build.json").is_file())
            )
            rust = check_selected(folder, updated)
            count = sum(map(len, reviewed_rust(updated).values())) + sum(
                len(v) for _, v in M1.values()
            )
            focus = check_focus(folder, inv, history, published=published is not None)
            require(
                info["extensions"] == extensions
                and info["rust"] == rust
                and info["focus"] == focus,
                "false extension verdict",
            )
            if published:
                check_mock(folder)
            if published == "integration":
                check_recorded_integration(folder, load)
            if published == "m53_b17bf97":
                check_m53_recording(folder)
            statuses.extend([*extensions.values(), focus, *rust.values()])
            if (
                "m53_local" in info
                or published == "m53_b17bf97"
                or (folder / "authority-probe.json").exists()
                or any(folder.glob("m53-*.json"))
            ):
                from m53_local import GROUPS

                local = check_m53(folder)
                count += sum(len(names) for _, names in GROUPS.values())
                require(info["m53_local"] == local, "M5.3 result mismatch")
                statuses.extend(local.values())
        require(rollup(statuses) == info["status"], "false pass verdict")
        verdicts.append(info["status"])
    require(inventories[0] == inventories[1], "independent builds diverged")
    status = rollup(verdicts)
    require(
        load(root / "result.json")
        == {
            "status": status,
            "release_approved": False,
            "not_run": NOT_RUN,
            "signed_recipient_receipt": "NOT_VERIFIED",
            "model_invoked": False,
        },
        "wrong final disposition",
    )
    if published:
        require(
            passed == 18 and all(v == "PASS" for v in rust.values()),
            "unexpected published test result",
        )
    print(
        f"{selection['commit'][:8]} | builds match | QA04 {passed}/18 | Rust selected {count} | "
        f"membership local rows {total} | acceptance {status}"
    )
    return status


def check_pre_fix(root):
    """The pre-M5.3 run stopped after the first nine, graph and membership."""
    folder = root / "first"
    manifest = folder / "QA05-BUILD.json"
    inv = load(manifest)
    checksum = hashlib.sha256(manifest.read_bytes()).hexdigest()
    require(
        checksum == "429352defc54c049168619a279dc0b9a2e97c3e93fd578dd46b87852cdf45f23"
        and inv["source"] == load(folder / "selection.json")
        and load(root / "selection.json")
        == {k: inv["source"][k] for k in ("commit", "tree", "m2_merge")}
        and not (root / "repeat").exists(),
        "pre-fix provenance",
    )

    def get(case, path):
        r = load(path)
        check_process(r, case, inv, checksum)
        return r

    for case in CASES:
        row = get(case, folder / (case + ".json"))
        require(row["status"] == "PASS", "pre-fix QA04 changed")
        check_case(row, False)
    graph = get(GRAPH, folder / (GRAPH + ".json"))
    final = graph["graph_progress"][0][-1]
    require(
        graph["status"] == "FAIL"
        and not final["api_complete"]
        and final["sender_phases"] == final["recipient_phases"] == 0,
        "pre-fix graph failure lost",
    )
    require(
        check_matrix_guards(folder, get, legacy=False, historical=False) == ("FAIL", 14),
        "pre-fix denied writes changed",
    )
    for index in (1, 2, 3):
        report = load(root / "offline" / f"contracts-{index:02}.json")
        bad = [k for k, v in report["tests"].items() if v["status"] != "PASS"]
        expected = (
            ["test_wake_wait_mock.WaitMock.test_call_cannot_change_recipient_or_bounds"]
            if index == 1
            else []
        )
        require(
            bad == expected
            and len(report["tests"]) == 31
            and report["cleanup"] == "PASS"
            and report["status"] == ("FAIL" if index == 1 else "PASS")
            and report["model_invoked"] is False
            and report["wake_wait_live"] == "NOT_RUN",
            "pre-fix mock history changed",
        )


def check_shutdown(folder):
    """Keep the aborted run outside the ten fresh pairs."""
    root = folder / "interrupted-probes"
    aborted = root / "attempt-01.json"
    require(
        hashlib.sha256(aborted.read_bytes()).hexdigest()
        == "0e8afb23fc919e2bd57d9656ee3bdecebb70cb4a3abdff37acd5c996abae15fb",
        "aborted sample lost",
    )
    case = load(aborted)
    require(
        case["case"] == PROBE
        and case["first_probe_reliability"] == "PASS"
        and case["cleanup"] == case["status"] == "FAIL"
        and case["children_remaining"] is None
        and case["package"]["source"] == load(folder / "selection.json"),
        "aborted sample credited",
    )
    before = load(root / "shutdown-before.json")
    after = load(root / "shutdown-after.json")
    require(
        before["ran"] == after["ran"] == 3
        and len(before["failures"]) == 2
        and before["passed"] is False
        and after["passed"] is True
        and after["failures"] == after["errors"] == before["errors"] == []
        and before["test_sha256"]
        == after["test_sha256"]
        == hashlib.sha256((HERE / "test_gate_shutdown.py").read_bytes()).hexdigest()
        and before["source_sha256"]
        != after["source_sha256"]
        == hashlib.sha256((HERE / "gates.py").read_bytes()).hexdigest(),
        "shutdown regression evidence mismatch",
    )


def check_m53_recording(folder):
    check_shutdown(folder)
    measured = load(folder / (PROBE + ".json"))
    ninth = load(folder / "probe-09.json")
    require(
        measured["total"] == {"200": 19, "429": 1, "other": 0, "missing": 0}
        and [c["attempts"] for c in ninth["checks"] if "attempts" in c]
        == [{"A": [200], "B": [429, 200]}]
        and ninth["status"] == "FAIL"
        and ninth["cleanup"] == "PASS",
        "initial probe status replaced by later success",
    )
    # These expectations describe the archived results only. Never require a
    # failure in a fresh reproduction, or replace an aborted run by a retry.
    for sub, errors in (
        ("", {"clock_rollback"}),
        ("recheck", {"expired", "left", "signed_revocation"}),
    ):
        for route, guard in REQUIRED:
            r = load(folder / sub / "membership" / f"{route}-{guard}.json")
            if route == "p2p" and guard in errors:
                require(
                    r["status"] == "FAIL"
                    and r["steps"] == []
                    and r["authority_step"] == "A"
                    and r["control_http_status"] == 500
                    and r["authority_result"] == "hash_mismatch",
                    "authority setup failure lost",
                )
            else:
                require(r["status"] == "PASS" and check_guard(r) == 0, "denied mutation")
    require(
        load(folder / "clock-probes/summary.json")["verdicts"] == ["FAIL", "PASS", "PASS"],
        "clock history changed",
    )
    graphs = [
        folder / (GRAPH + ".json"),
        folder / "graph-transport.json",
        *(folder / "recheck").glob("graph-*.json"),
        *(folder / "observer-comparison").glob("*.json"),
    ]
    require(len(graphs) == 7, "expected seven observer trials")
    for path in graphs:
        r = load(path)
        require(r["status"] == "PASS", "graph history drift")
        check_graph(r)
        if r.get("trace_graph"):
            require(
                all(
                    "hash_mismatch" not in peer["to_c_direct"]
                    for stage in r["graph_progress"]
                    for sample in stage
                    for peer in sample["reporters"].values()
                ),
                "trace changed",
            )
    samples = load(folder / "authority-probe.json")["samples"]
    require(
        [s["concurrent"]["hash_mismatch"] for s in samples] == [9, 15]
        and all(
            s["sequential"]["accepted"] == s["sequential_after"]["accepted"] == 32
            and all(x["inconsistent_after_reopen"] == x["other_errors"] == 0 for x in s.values())
            for s in samples
        ),
        "isolated pinning history drift",
    )


def snapshot():
    count = checksum_files(HERE)
    check_m1()
    require(full_results(EVIDENCE.parent / "m2", "m2") == "FAIL", "M2 failure suppressed")
    require(
        full_results(EVIDENCE.parent / "integration", "integration") == "FAIL",
        "earlier result drift",
    )
    verify_comparison(EVIDENCE.parent, load)
    check_pre_fix(EVIDENCE.parent / "retest_3640c01")
    verdict = full_results(EVIDENCE.parent / "m53_b17bf97", "m53_b17bf97")
    print(f"Integrity PASS ({count} SHA-256 entries) | M5.3 acceptance {verdict}")
    return verdict


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--full-output", type=Path)
    cli.add_argument(
        "--require-pass",
        action="store_true",
        help="also require candidate acceptance, including complete coverage",
    )
    cli.add_argument(
        "--require-probe-trace",
        action="store_true",
        help="require a new --full-output recording with all ten traced pairs",
    )
    cli.add_argument(
        "--require-replay",
        nargs=2,
        metavar=("COMMIT", "TREE"),
        help="pin a traced replay with confirmation, observer, expanded Rust and M5.3 checks",
    )
    opts = cli.parse_args()
    if opts.require_replay and not opts.full_output:
        cli.error("--require-replay requires --full-output")
    if opts.require_probe_trace and not opts.full_output:
        cli.error("--require-probe-trace requires --full-output")
    try:
        if opts.full_output:
            folder = opts.full_output.resolve()
            known = {EVIDENCE.parent / tag: tag for tag in PUBLISHED}
            status = full_results(
                folder,
                known.get(folder),
                require_trace=opts.require_probe_trace,
                replay=opts.require_replay,
            )
        else:
            status = snapshot()
        return int(opts.require_pass and status != "PASS")
    except Exception as exc:
        print("Integrity FAIL", type(exc).__name__, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
