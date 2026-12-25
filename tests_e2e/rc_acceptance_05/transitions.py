"""Separate fresh-pair startup probes from a second probe after a mode change."""

from __future__ import annotations

from collections import Counter

from pairs import PROBE, execute, first_probe, phase_results
from preflight import save
from rust_checks import require

MODES = ("p2p-only", "server-only")
N = 10
LABEL = "probe-transitions"


def tally(reports):
    require(len(reports) == N and len({r["change_to"] for r in reports}) == 1, "wrong cohort")
    counts = {}
    for i, label in enumerate(("initial", "after_switch")):
        initial = Counter()
        retries = Counter()
        for report in reports:
            phases = phase_results(report)
            for side in "AB":
                seq = phases[i].get(side, []) if i < len(phases) else []
                initial[str(seq[0]) if seq else "missing"] += 1
                retries.update(map(str, seq[1:]))
        counts[label] = {
            "first": dict(sorted(initial.items())),
            "subsequent": dict(sorted(retries.items())),
        }
    return {
        "pairs": len(reports),
        **counts,
        "status": "PASS"
        if all(
            r["status"] == first_probe(r) == r["cleanup"] == "PASS" and r["children_remaining"] == 0
            for r in reports
        )
        else "FAIL",
    }


async def run_transitions(output, package, pin):
    path, checksum, _ = package
    dest = output / LABEL
    dest.mkdir()
    groups = {mode: [] for mode in MODES}
    # Alternating order, no two pairs alive together. One fresh pair per switch.
    for i in range(1, N + 1):
        for mode in MODES:
            row = await execute(PROBE, path, checksum, pin, change_to=mode)
            save(dest / f"{mode}-{i:02}.json", row)
            require(row["cleanup"] == "PASS", "transition child cleanup")
            groups[mode].append(row)
    result = summary(groups)
    save(output / (LABEL + ".json"), result)
    return result


def summary(groups):
    rows = {mode: tally(groups[mode]) for mode in MODES}
    return {
        "case": LABEL,
        "measurement": "initial and post-switch first status per direction, retries kept separately",
        "groups": rows,
        "status": "PASS" if all(r["status"] == "PASS" for r in rows.values()) else "FAIL",
    }
