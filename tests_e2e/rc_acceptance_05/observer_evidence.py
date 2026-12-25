"""Reconcile observer observations with per-source transport evidence."""

from __future__ import annotations

from evidence_checks import check_graph, check_process
from full import rollup
from pairs import GRAPH
from rust_checks import digest, require


def inspect_trace(row):
    require(row["trace_graph"] is True, "missing observer link evidence")
    if row["status"] == "PASS":
        check_graph(row)
        require(len(row["graph_progress"]) == 4, "missing successful observer stage")
    for stage in row.get("graph_progress", []):
        require(
            len(stage) <= 20
            and [x["elapsed_ms"] for x in stage] == sorted(x["elapsed_ms"] for x in stage),
            "unexpected sampling order",
        )
        for sample in stage:
            n = sample["expected_edges"]
            require(
                1 <= n <= 2
                and sample["observer_board_rows"] == sample["observer_wakes"] == 0
                and 0 <= sample["sender_phases"] <= n
                and 0 <= sample["recipient_phases"] <= n
                and sample["distinct_edge_ids"] <= n
                and set(sample["reporters"]) == {"A", "B"},
                "invalid observer metadata",
            )
            for reporter in sample["reporters"].values():
                require(
                    0 <= reporter["waiting_to_c"] <= reporter["all_outbox_to_c"]
                    and reporter["direct_gate_errors"] == reporter["relay_gate_errors"] == 0
                    and all(
                        type(v) is int and v > 0
                        for field in ("to_c_direct", "to_c_submit")
                        for v in reporter[field].values()
                    ),
                    "invalid transport sample",
                )
        if row["status"] == "PASS":
            last = stage[-1]
            require(
                last["api_complete"] is True
                and last["sender_phases"]
                == last["recipient_phases"]
                == last["distinct_edge_ids"]
                == last["expected_edges"],
                "observation incomplete on graph pass",
            )


def compare(folder, get):
    verdicts = {}
    for label in ("poll", "storage-first"):
        row = get(GRAPH, folder / (label + ".json"))
        require(
            row.get("graph_read") == ("after_both_phases" if label == "storage-first" else None),
            "observer read method drift",
        )
        inspect_trace(row)
        verdicts[label] = row["status"]
    return rollup(list(verdicts.values()))


def verify_comparison(root, load):
    for label in ("m2", "integration"):
        host = root / label / "first" / "QA05-BUILD.json"
        inventory = load(host)
        checksum = digest(host)

        def get(case, path, inv=inventory, sha=checksum):
            row = load(path)
            check_process(row, case, inv, sha)
            return row

        case_dir = root / "observer_comparison" / label
        verdict = compare(case_dir, get)
        require(verdict == ("PASS" if label == "m2" else "FAIL"), "matched comparison lost")
        for mode, missing, attempts in (("poll", "B", 37), ("storage-first", "A", 36)):
            row = load(case_dir / (mode + ".json"))
            final = row["graph_progress"][0][-1]
            if label == "m2":
                require(
                    row["status"] == "PASS"
                    and final["sender_phases"] == final["recipient_phases"] == 1,
                    "historical matched control missing",
                )
            else:
                peer = final["reporters"][missing]
                require(
                    row["status"] == "FAIL"
                    and peer["to_c_direct"] == {"hash_mismatch": attempts}
                    and peer["attempts_to_c"] == attempts
                    and peer["waiting_to_c"] == 1
                    and final["sender_phases"] == int(missing == "B")
                    and final["recipient_phases"] == int(missing == "A"),
                    "matched observer failure evidence drift",
                )
