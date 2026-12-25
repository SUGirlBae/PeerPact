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
from membership import pending
from pairs import CASES, GRAPH, PROBE, distribution, execute, record_exception
from preflight import HERE, checks, compile_focus, compile_target, now, save
from rust_checks import artifacts, digest, require, selected, test_executable
from source_gate import ADAPTER, WAIT, create_archive, select, unchanged, unpack, validate

RUST_TARGETS = {
    "node": ("peerpact-node", "peerpact_node", ["--lib"]),
    "crypto": ("peerpact-crypto", "peerpact_crypto", ["--lib"]),
    "store": ("peerpact-store", "peerpact_store", ["--lib"]),
    "graph": ("peerpact-node", "member_tags_and_graph", ["--test", "member_tags_and_graph"]),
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


def additional_rust(work, output):
    names = allowlists()
    results = {}
    for suite, (package, target, flags) in RUST_TARGETS.items():
        groups = [suite, "v2_journal", "v2_receipt"] if suite == "node" else [suite]
        summary = compile_target(
            work, suite, ["test", "-p", package, *flags, "--no-run"], remap=True
        )
        save(output / (suite + ".build.json"), summary)
        if summary["status"] != "PASS":
            results.update(dict.fromkeys(groups, "NOT_RUN"))
            continue
        rows = artifacts(work / (suite + ".jsonl"))
        exe = test_executable(rows, target, work / "target")
        for group in groups:
            result = selected(exe, names[group], work, timeout=600)
            results[group] = result["status"]
            save(output / (group + ".tests.json"), result)
    return results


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


async def suite(pass_name, output, package, pin):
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
        samples = []
        for i in range(1, 11):
            response = await execute(PROBE, path, checksum, pin)
            save(output / f"probe-{i:02}.json", response)
            samples.append(response)
            require(response["cleanup"] == "PASS", "probe cleanup incomplete")
        probe = distribution(samples)
        save(output / (PROBE + ".json"), probe)
        graph = await execute(GRAPH, path, checksum, pin)
        save(output / (GRAPH + ".json"), graph)
        require(graph["cleanup"] == "PASS", "graph cleanup incomplete")
        membership = pending()
        save(output / "timed-membership-guards.json", membership)
        summary["extensions"] = {
            PROBE: probe["status"],
            GRAPH: graph["status"],
            "timed-membership-guards": membership["status"],
        }
    require(checksum == digest(path) and inv == json.loads(path.read_text()), "inventory drift")
    return summary


def run_full(repository, commit, tree, output):
    choice = select(repository, commit, tree, full=True)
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
                pkg = inventory(work, pin, passdir)
                if baseline is None:
                    baseline = pkg[2]
                require(baseline == pkg[2], "independent build mismatch")
                summary.update(asyncio.run(suite(label, passdir, pkg, pin)))
                results = list(summary["started_cases"].values())
                if label == "first":
                    results.extend(summary["extensions"].values())
                    compile_focus(work, passdir, remap=True)
                    summary["focus"] = checks(work, pin, passdir)["status"]
                    results.append(summary["focus"])
                    summary["rust"] = additional_rust(work, passdir)
                    results.extend(summary["rust"].values())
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
    args = parser.parse_args()
    os.umask(0o077)
    try:
        return run_full(HERE.parents[1], args.commit, args.tree, args.output.resolve())
    except RuntimeError as error:
        print(
            WAIT if str(error) == WAIT else "Selection failed or output unavailable",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
