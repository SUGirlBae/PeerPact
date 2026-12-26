"""Two fresh source builds for post-M2 acceptance. Refuses M1 before any Cargo or lab action."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

from lab import runtime_target
from membership import run_guards
from pairs import CASES, GRAPH, PROBE, distribution, execute, record_exception
from preflight import HERE, checks, compile_focus, compile_target, now, save
from rust_checks import (
    artifacts,
    digest,
    require,
    selected,
    test_executable,
    build_membership_fixture,
)
from source_gate import ADAPTER, WAIT, create_archive, select, unchanged, unpack, validate

NOT_RUN = dict.fromkeys(
    (
        "windows_acl",
        "windows_dpapi",
        "macos",
        "wan_cross_host",
        "two_machines",
        "real_model_wake",
        "wake_wait_live",
        "old_binary_downgrade",
        "rc_approval",
    ),
    "NOT_RUN",
)

RUST_TARGETS = {
    "tos_guard": ("peerpact-node", "tos_guard", ["--test", "tos_guard"]),
    "timed_membership": ("peerpact-node", "timed_membership", ["--test", "timed_membership"]),
    "node": ("peerpact-node", "peerpact_node", ["--lib"]),
    "crypto": ("peerpact-crypto", "peerpact_crypto", ["--lib"]),
    "store": ("peerpact-store", "peerpact_store", ["--lib"]),
    "graph": ("peerpact-node", "member_tags_and_graph", ["--test", "member_tags_and_graph"]),
}


RESTORE_TARGETS = {
    "restore_store": (
        "peerpact-store",
        "m10_restore_isolation_and_rollback",
        ["--test", "m10_restore_isolation_and_rollback"],
    ),
    "restore_cli": (
        "peerpact-node",
        "project_backup_restore_security",
        ["--test", "project_backup_restore_security"],
    ),
}


def allowlists():
    groups = json.loads((HERE / "rust_tests.json").read_text())
    require(
        {k: len(set(v)) for k, v in groups.items()}
        == {"node": 44, "crypto": 18, "store": 6, "graph": 8, "v2_journal": 10, "v2_receipt": 8},
        "Rust test group drift",
    )
    all_names = [name for tests in groups.values() for name in tests]
    require(len(set(all_names)) == len(all_names), "overlapping Rust selectors")
    return groups


def reviewed_rust(with_updates=False):
    groups = json.loads((HERE / "m2_rust_tests.json").read_text())
    require(
        {k: len(v) for k, v in groups.items()}
        == {
            "m2_roster": 4,
            "m2_delivery": 5,
            "m2_crypto": 3,
            "timed_membership": 2,
            "tos_guard": 11,
            "v2_cli": 1,
        },
        "M2 Rust selection changed",
    )
    names = {**allowlists(), **groups}
    if with_updates:
        additions = json.loads((HERE / "integration_rust_tests.json").read_text())
        require(
            {k: len(v) for k, v in additions.items()}
            == {
                "restore_store": 4,
                "restore_cli": 5,
                "roster_live": 3,
                "concurrent_watermark": 1,
                "graph_recovery": 1,
            },
            "integration test selection drift",
        )
        names.update(additions)
    tests = [n for group in names.values() for n in group]
    require(len(set(tests)) == len(tests), "overlapping Rust tests")
    return names


def additional_rust(work, output):
    with_updates = (
        work / "source" / "crates/peerpact-store/tests/m10_restore_isolation_and_rollback.rs"
    ).is_file()
    names = reviewed_rust(with_updates)
    targets = {**RUST_TARGETS, **(RESTORE_TARGETS if with_updates else {})}
    results = {}
    for suite, (package, target, flags) in targets.items():
        groups = {
            "node": [suite, "v2_journal", "v2_receipt", "m2_roster", "m2_delivery"],
            "crypto": [suite, "m2_crypto"],
        }.get(suite, [suite])
        if with_updates and suite in ("node", "timed_membership"):
            groups.append("roster_live" if suite == "node" else "concurrent_watermark")
        if with_updates and suite == "node":
            groups.append("graph_recovery")
        build_path = output / (suite + ".build.json")
        if build_path.exists():
            summary = json.loads(build_path.read_text())
        else:
            summary = compile_target(
                work, suite, ["test", "-p", package, *flags, "--no-run"], remap=True
            )
            save(build_path, summary)
        if summary["status"] != "PASS":
            results.update(dict.fromkeys(groups, "NOT_RUN"))
            continue
        rows = artifacts(work / (suite + ".jsonl"))
        exe = test_executable(rows, target, work / "target")
        for group in groups:
            results[group] = rust_group(exe, group, names, work, output)
    cli = test_executable(
        artifacts(work / "bound_auth_cli.jsonl"), "bound_auth_cli", work / "target"
    )
    results["v2_cli"] = rust_group(cli, "v2_cli", names, work, output)
    return results


def rust_group(exe, group, names, work, output):
    report = output / (group + ".tests.json")
    if report.exists():
        previous = json.loads(report.read_text())
        require(
            previous["sha256"] == digest(exe) and set(previous["tests"]) == set(names[group]),
            "selector mismatch",
        )
        return previous["status"]
    try:
        result = selected(exe, names[group], work, timeout=600)
    except Exception as error:
        result = {
            "status": "FAIL",
            "sha256": digest(exe),
            "exception": type(error).__name__,
            "tests": {},
        }
    save(report, result)
    return result["status"]


def inventory(work, pin, output):
    validate(pin, full=True)
    build = compile_target(
        work,
        "binaries",
        [
            "build",
            "-p",
            "peerpact-node",
            "--bin",
            "peerpact-node",
            "-p",
            "peerpact-relay",
            "--bin",
            "peerpact-relay",
        ],
        remap=True,
    )
    save(output / "binaries.build.json", build)
    require(build["status"] == "PASS", "locked compile error")
    unchanged(work / "source", pin)
    rows = artifacts(work / "binaries.jsonl")
    platform, arch = runtime_target()
    inv = {"schema": 1, "kind": "source-candidate", "source": pin, "os": platform, "arch": arch}
    dest = work / "package"
    dest.mkdir()
    for key in ("node", "relay", "wake_wait"):
        if key == "wake_wait":
            binary = work / "source" / ADAPTER
        else:
            name = "peerpact-" + key
            choices = {
                Path(r["executable"])
                for r in rows
                if r.get("executable") and r["target"]["name"] == name and not r["profile"]["test"]
            }
            require(len(choices) == 1, "ambiguous binary")
            binary = choices.pop()
            require(
                binary.name == name
                and binary.resolve() == (work / "target" / "debug" / name).resolve(),
                "unexpected binary output",
            )
        require(
            not binary.is_symlink() and binary.resolve().is_relative_to(work),
            "artifact outside lab",
        )
        dst = dest / binary.name
        shutil.copyfile(binary, dst)
        require(digest(binary) == digest(dst), "package changed")
        inv[key] = {"path": dst.name, "size": dst.stat().st_size, "sha256": digest(dst)}
    path = dest / "QA05-BUILD.json"
    save(path, inv)
    save(output / path.name, inv)
    return path, digest(path), inv


async def suite(pass_name, output, package, pin, *, trace_probes=False):
    path, checksum, inv = package
    runs = {}
    for case in CASES:
        report = await execute(case, path, checksum, pin)
        save(output / (case + ".json"), report)
        runs[case] = report["status"]
        require(report["cleanup"] == "PASS", "lab cleanup incomplete")
    summary = {
        "source": pin,
        "pass": pass_name,
        "started_cases": runs,
        "inventory_sha256": checksum,
        "signed_recipient_receipt": "NOT_VERIFIED",
        "model_invoked": False,
    }
    if pass_name == "first":
        if trace_probes:
            summary["trace_probes"] = True
        samples = []
        for i in range(1, 11):
            response = await execute(PROBE, path, checksum, pin, trace_probes=trace_probes)
            save(output / f"probe-{i:02}.json", response)
            samples.append(response)
            require(response["cleanup"] == "PASS", "probe cleanup incomplete")
        probe = distribution(samples)
        save(output / (PROBE + ".json"), probe)
        graph = await execute(GRAPH, path, checksum, pin)
        save(output / (GRAPH + ".json"), graph)
        require(graph["cleanup"] == "PASS", "graph cleanup incomplete")
        helper = build_membership_fixture(path.parent.parent)
        membership = await run_guards(output, path, checksum, pin, helper)
        save(output / "timed-membership-guards.json", membership)
        summary["extensions"] = {
            PROBE: probe["status"],
            GRAPH: graph["status"],
            "timed-membership-guards": membership["status"],
        }
    require(checksum == digest(path) and inv == json.loads(path.read_text()), "inventory drift")
    return summary


def run_full(
    repository,
    commit,
    tree,
    output,
    *,
    measure_transitions=False,
    confirm_extensions=False,
    reproduce_locked=False,
    compare_observer=False,
    m53_local=False,
    trace_probes=False,
):
    from source_gate import RECORDINGS, recorded_selection

    choice = (
        recorded_selection(repository, commit, tree)
        if reproduce_locked
        else select(repository, commit, tree, full=True)
    )
    require(sys.platform == "linux", "Linux/WSL only")
    output.mkdir(mode=0o700)
    save(output / "selection.json", choice)
    baseline = None
    verdict = "PASS"
    for label in ("first", "repeat"):
        passdir = output / label
        passdir.mkdir()
        summary = {"pass": label, "started_utc": now(), "status": "FAIL", "cleanup": "FAIL"}
        tmp = None
        try:
            with tempfile.TemporaryDirectory(prefix="qa05-" + label + "-") as tmp:
                work = Path(tmp).resolve()
                create_archive(repository, commit, work / "source.tar")
                pin = unpack(work / "source.tar", work / "source", choice)
                validate(pin, full=True)
                if reproduce_locked:
                    require(pin["archive"] == RECORDINGS[commit][1], "historical archive mismatch")
                    summary["source_mode"] = "historical-reproduction"
                save(passdir / "selection.json", pin)
                if trace_probes:
                    from probe_trace import supports_trace

                    if not supports_trace(work / "source"):
                        summary["probe_diagnostics"] = "NOT_RUN"
                        raise RuntimeError("missing probe diagnostics")
                pkg = inventory(work, pin, passdir)
                if baseline is None:
                    baseline = pkg[2]
                require(baseline == pkg[2], "independent build mismatch")
                summary.update(
                    asyncio.run(suite(label, passdir, pkg, pin, trace_probes=trace_probes))
                )
                results = list(summary["started_cases"].values())
                if label == "first":
                    results.extend(summary["extensions"].values())
                    if confirm_extensions:
                        from diagnostics import confirm, extra_clock_probes, trace_graph

                        extra = asyncio.run(confirm(passdir, pkg, pin))
                        summary["extensions"]["recheck"] = extra["status"]
                        results.append(extra["status"])
                        for name, diagnostic in (
                            ("clock-probes", extra_clock_probes),
                            ("graph-transport", trace_graph),
                        ):
                            observed = asyncio.run(diagnostic(passdir, pkg, pin))
                            summary["extensions"][name] = observed["status"]
                            results.append(observed["status"])
                    if compare_observer:
                        from diagnostics import compare_graph

                        modes = asyncio.run(
                            compare_graph(passdir / "observer-comparison", pkg, pin)
                        )
                        summary["extensions"]["observer-comparison"] = rollup(list(modes.values()))
                        results.extend(modes.values())
                    if measure_transitions:
                        from transitions import LABEL, run_transitions

                        extra = asyncio.run(run_transitions(passdir, pkg, pin))
                        summary["extensions"][LABEL] = extra["status"]
                        results.append(extra["status"])
                    compile_focus(work, passdir, remap=True)
                    summary["focus"] = checks(work, pin, passdir)["status"]
                    results.append(summary["focus"])
                    summary["rust"] = additional_rust(work, passdir)
                    results.extend(summary["rust"].values())
                    if m53_local:
                        from m53_local import authority, regressions

                        summary["m53_local"] = {
                            "authority": authority(work, passdir, pin)["status"],
                            "regressions": regressions(work, passdir, pin),
                        }
                        results.extend(summary["m53_local"].values())
                unchanged(work / "source", pin)
                summary["status"] = rollup(results)
        except Exception as exc:
            record_exception(summary, exc)
        if tmp and not Path(tmp).exists():
            summary["cleanup"] = "PASS"
        if summary["cleanup"] != "PASS":
            summary["status"] = "FAIL"
        summary["ended_utc"] = now()
        save(passdir / "summary.json", summary)
        verdict = rollup([verdict, summary["status"]])
        if "exception" in summary or summary["cleanup"] != "PASS":
            break
    save(
        output / "result.json",
        {
            "status": verdict,
            "release_approved": False,
            "not_run": NOT_RUN,
            "signed_recipient_receipt": "NOT_VERIFIED",
            "model_invoked": False,
        },
    )
    return 0 if verdict == "PASS" else 1


def rollup(results):
    require(results and all(v in ("PASS", "NOT_RUN", "FAIL") for v in results), "invalid verdict")
    return "FAIL" if "FAIL" in results else "NOT_RUN" if "NOT_RUN" in results else "PASS"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--tree", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument(
        "--measure-transitions", action="store_true", help="also sample 10 fresh pairs per switch"
    )
    parser.add_argument(
        "--confirm-extensions",
        action="store_true",
        help="repeat graph three times and membership once without replacing failures",
    )
    parser.add_argument(
        "--reproduce-locked",
        action="store_true",
        help="historical reproduction at a recorded ancestor with exact tree and tar checksum",
    )
    parser.add_argument(
        "--compare-observer",
        action="store_true",
        help="compare immediate graph polling with reading the API after storage",
    )
    parser.add_argument(
        "--m53-local",
        action="store_true",
        help="include five M5.3 Rust regressions and isolated file-backed authority checks",
    )
    parser.add_argument(
        "--trace-probes",
        action="store_true",
        help="collect reviewed stage labels on the ten fresh pairs, requires instrumented source",
    )
    args = parser.parse_args()
    os.umask(0o077)
    try:
        return run_full(
            HERE.parents[1],
            args.commit,
            args.tree,
            args.output.resolve(),
            measure_transitions=args.measure_transitions,
            confirm_extensions=args.confirm_extensions,
            reproduce_locked=args.reproduce_locked,
            compare_observer=args.compare_observer,
            m53_local=args.m53_local,
            trace_probes=args.trace_probes,
        )
    except RuntimeError as error:
        print(
            WAIT if str(error) == WAIT else "Selection failed or output unavailable",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
