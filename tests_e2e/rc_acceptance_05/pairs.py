"""M2-only QA04 matrix and first-probe measurements. No standalone binary switch."""

from __future__ import annotations

import asyncio
import re
import tempfile
import traceback
from pathlib import Path

from lab import require, reserve_ports, stage
from preflight import now
from run import CONTROLS, Scenario
from source_gate import validate

CASES = ("lost-peer-ack-warm", "lost-peer-ack", "lost-server-ack", "matrix", *CONTROLS)
PROBE = "first-probe-stability"
GRAPH = "three-node-graph-isolation"
MEMBER = "timed-membership-guards"


def record_exception(report, error):
    # Preserve only a validated control HTTP status. Never store exception text.
    if match := re.fullmatch(r"[A-D] control status ([1-5][0-9]{2})", str(error)):
        report["control_http_status"] = int(match[1])
    report.update(
        status="FAIL",
        exception=type(error).__name__,
        locations=[
            Path(t.filename).name + "#" + str(t.lineno)
            for t in traceback.extract_tb(error.__traceback__)
            if Path(t.filename).parent == Path(__file__).resolve().parent
        ],
    )


def phase_results(report):
    return [
        check["attempts"] for check in report["checks"] if isinstance(check.get("attempts"), dict)
    ]


def first_probe(report):
    attempts = phase_results(report)
    want = {"matrix": 4, "default-guards": 1, PROBE: 2 if report.get("change_to") else 1}.get(
        report["case"], 2
    )
    if report["probe_anomalies"] or any(
        rows.get(k) and rows[k] != [200] for rows in attempts for k in "AB"
    ):
        return "FAIL"
    if len(attempts) != want or any(set(x) != {"A", "B"} or not all(x.values()) for x in attempts):
        return "INCOMPLETE"
    return "PASS"


def distribution(reports):
    counts = {side: {"200": 0, "429": 0, "other": 0, "missing": 0} for side in "AB"}
    samples = []
    for r in reports:
        require(r["case"] == PROBE, "wrong probe sample")
        phases = phase_results(r)
        if phases:
            initial = phases[0]
        else:
            initial = {p["side"]: p["probe_statuses"] for p in r.get("probe_failure", [])}
        sample = {}
        for side in "AB":
            seq = initial.get(side, [])
            code = seq[0] if seq else None
            label = str(code) if code in (200, 429) else "other" if seq else "missing"
            counts[side][label] += 1
            sample[side] = code
        samples.append(sample)
    total = {k: sum(counts[side][k] for side in "AB") for k in counts["A"]}
    passed = (
        len(reports) == 10
        and total["200"] == 20
        and all(
            r["status"] == "PASS"
            and first_probe(r) == "PASS"
            and r["cleanup"] == "PASS"
            and r["children_remaining"] == 0
            for r in reports
        )
    )
    return {
        "case": PROBE,
        "status": "PASS" if passed else "FAIL",
        "pairs": len(reports),
        "first_reported_status": samples,
        "per_direction": counts,
        "total": total,
        "measurement": "peerpact_probe.probes[].status on first attempt, not MCP HTTP envelope",
    }


async def execute(
    case,
    inventory,
    inventory_sha,
    pin,
    *,
    fixture=None,
    change_to=None,
    trace_graph=False,
    storage_first=False,
    trace_probes=False,
):
    validate(pin, full=True)
    require(case in (*CASES, PROBE, GRAPH, MEMBER), "unknown QA05 case")
    require(not trace_probes or (case == PROBE and not change_to), "only fresh probe pairs")
    report = {
        "schema": 1,
        "case": case,
        "scope": "linux-loopback-disposable-processes",
        "relay_storage": "durable",
        "started_utc": now(),
        "checks": [],
        "probe_anomalies": [],
        "model_invoked": False,
        "two_machine": "NOT_RUN",
        "wake_wait_live": "NOT_RUN",
        "signed_recipient_receipt": "NOT_VERIFIED",
        "cleanup": "FAIL",
        "status": "FAIL",
        "children_remaining": None,
    }
    if trace_graph:
        require(case == GRAPH, "only graph diagnostics can use observer gates")
        report["trace_graph"] = True
        if storage_first:
            report["graph_read"] = "after_both_phases"
    if change_to:
        require(case == PROBE and change_to in ("p2p-only", "server-only"), "invalid transition")
        report["change_to"] = change_to
    scenario = root = None
    try:
        with tempfile.TemporaryDirectory(prefix="pp-qa05-pair-") as path:
            root = Path(path).resolve()
            files, report["package"] = stage(inventory, inventory_sha, root, pin)
            with reserve_ports(17 if case == GRAPH else 9) as leases:
                if case == GRAPH:
                    from graph_lab import GraphScenario

                    scenario = GraphScenario(files, root, report, leases)
                elif case == MEMBER:
                    from membership_lab import MembershipScenario

                    require(
                        fixture is not None and fixture[2].parent == inventory.parent.parent,
                        "unbound membership helper",
                    )
                    scenario = MembershipScenario(files, root, report, leases, fixture)
                elif trace_probes:
                    from probe_trace import TracedScenario

                    scenario = TracedScenario(files, root, report, leases)
                else:
                    scenario = Scenario(files, root, report, leases)
                try:
                    async with asyncio.timeout(600):
                        if case == PROBE:
                            await scenario.setup()
                            if change_to:
                                await scenario.change_mode(change_to)
                        else:
                            await scenario.run()
                        for node in scenario.nodes:
                            node.alive()
                            require(
                                node.rows(
                                    "SELECT (SELECT count(*) FROM direct_wake_grants), "
                                    "(SELECT count(*) FROM direct_wake_projections)"
                                )
                                == [(0, 0)],
                                "unexpected wake rows",
                            )
                        report["direct_wake"] = {"enabled": False, "grants": 0, "projections": 0}
                finally:
                    await scenario.close()
                    report["children_remaining"] = sum(
                        n.process is not None for n in [*scenario.nodes, scenario.relay]
                    )
        require(report["children_stopped"] and not report["children_remaining"], "child residue")
        if trace_probes:
            require(report["probe_trace"]["collection"] == "COMPLETE", "incomplete probe trace")
        if case != GRAPH:
            report["first_probe_reliability"] = first_probe(report)
            require(report["first_probe_reliability"] == "PASS", "first probe not clean")
        require(
            report["checks"] and all(c["status"] == "PASS" for c in report["checks"]),
            "failed assertion",
        )
        report["status"] = "PASS"
    except Exception as exc:
        record_exception(report, exc)
    finally:
        if (
            root
            and not root.exists()
            and scenario
            and report.get("children_stopped")
            and report["children_remaining"] == 0
        ):
            report["cleanup"] = "PASS"
        else:
            report["status"] = "FAIL"
        if case != GRAPH:
            report["first_probe_reliability"] = first_probe(report)
        report["ended_utc"] = now()
    return report
