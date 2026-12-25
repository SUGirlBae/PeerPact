"""Follow-up lab cohorts. Keep the first results even if every later case passes."""

from __future__ import annotations

import json

from membership import run_guards
from pairs import GRAPH, MEMBER, execute
from preflight import save
from rust_checks import digest, require

GRAPH_REPEATS = 3


async def graph_rechecks(folder, package, pin):
    path, checksum, _ = package
    states = []
    for index in range(1, GRAPH_REPEATS + 1):
        result = await execute(GRAPH, path, checksum, pin)
        save(folder / f"graph-{index:02}.json", result)
        require(result["cleanup"] == "PASS", "graph recheck cleanup")
        states.append(result["status"])
    return states


async def membership_recheck(folder, package, pin):
    path, checksum, _ = package
    helper = path.parent.parent / "membership-fixture"
    expected = json.loads((folder.parent / "membership" / "p2p-clock_rollback.json").read_text())[
        "helper_sha256"
    ]
    require(
        helper.is_file() and not helper.is_symlink() and digest(helper) == expected,
        "membership helper differs from first run",
    )
    guards = await run_guards(folder, path, checksum, pin, (helper, expected))
    save(folder / (MEMBER + ".json"), guards)
    return guards["status"]


async def confirm(first, package, pin):
    folder = first / "recheck"
    folder.mkdir(mode=0o700)
    graph = await graph_rechecks(folder, package, pin)
    guards = await membership_recheck(folder, package, pin)
    result = {
        "graph": graph,
        "membership": guards,
        "status": "PASS" if set([*graph, guards]) == {"PASS"} else "FAIL",
    }
    save(folder / "summary.json", result)
    return result


CLOCK_COHORT = 3


async def extra_clock_probes(first, package, pin):
    """Three fixed-size observations of the same P2P setup with brand new pairs."""
    path, checksum, _ = package
    helper = path.parent.parent / "membership-fixture"
    expected = json.loads((first / "membership" / "p2p-clock_rollback.json").read_text())[
        "helper_sha256"
    ]
    require(
        helper.is_file() and not helper.is_symlink() and digest(helper) == expected,
        "unexpected membership helper",
    )
    folder = first / "clock-probes"
    folder.mkdir(mode=0o700)
    reports = []
    for i in range(1, CLOCK_COHORT + 1):
        d = await execute(
            MEMBER, path, checksum, pin, fixture=("p2p", "clock_rollback", helper, expected)
        )
        save(folder / f"sample-{i:02}.json", d)
        require(d["cleanup"] == "PASS", "clock cleanup")
        reports.append(d)
    stats = clock_stats(reports)
    save(folder / "summary.json", stats)
    return stats


def clock_stats(reports):
    require(len(reports) == CLOCK_COHORT, "invalid P2P clock cohort")
    return {
        "case": "clock-probes",
        "samples": len(reports),
        "observed_clock_guards": sum(len(r["steps"]) == 12 for r in reports),
        "control_errors": [r["control_http_status"] for r in reports if "control_http_status" in r],
        "verdicts": [r["status"] for r in reports],
        "status": "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL",
    }


async def trace_graph(first, package, pin):
    """Use ordinary loopback forwarding only, without dropping ACKs or repeating data."""
    result = await execute(GRAPH, package[0], package[1], pin, trace_graph=True)
    save(first / "graph-transport.json", result)
    require(result["cleanup"] == "PASS", "trace cleanup")
    return result


async def compare_graph(folder, package, pin):
    """Compare active graph reads to reading the API after both durable phases."""
    folder.mkdir(mode=0o700)
    result = {}
    for mode in ("poll", "storage-first"):
        graph = await execute(
            GRAPH,
            package[0],
            package[1],
            pin,
            trace_graph=True,
            storage_first=mode == "storage-first",
        )
        save(folder / (mode + ".json"), graph)
        require(graph["cleanup"] == "PASS", "graph comparison cleanup")
        result[mode] = graph["status"]
    return result
