"""Optional M5.3 regressions in the isolated source build. No service variables or user state."""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path

from preflight import save
from rust_checks import (
    artifacts,
    compile_consumer,
    digest,
    require,
    safe_env,
    selected,
    test_executable,
)
from source_gate import unchanged, validate

GROUPS = {
    "restore_store": (
        "m10_restore_isolation_and_rollback",
        [
            "issue11_dotted_and_wildcard_project_ids_isolate_channel_seq_scope",
            "issue11_forged_dotted_channel_and_seq_aliases_fail_closed",
        ],
    ),
    "timed_membership": (
        "timed_membership",
        [
            "board_post_refuses_before_local_write_for_all_non_active_states",
            "inbound_post_open_hash_mismatch_rolls_back_recv_counter_for_retry",
        ],
    ),
    "graph": (
        "member_tags_and_graph",
        [
            "direct_tcp_four_node_graph_observer_concurrent_catchup_and_revoke",
        ],
    ),
}


def authority(work, output, pin):
    """Exercise two normal calls with different projects and independent fresh stores."""
    validate(pin, full=True)
    unchanged(work / "source", pin)
    with tempfile.TemporaryDirectory(dir=work, prefix="authority-bin-") as binary_dir:
        exe = Path(binary_dir) / "check-authority"
        compile_consumer(
            work / "source",
            work / "target",
            artifacts(work / "binaries.jsonl"),
            exe,
            "authority_probe.rs",
            (
                "peerpact_node",
                "peerpact_crypto",
                "peerpact_proto",
                "peerpact_store",
                "tokio",
                "serde_json",
            ),
        )
        checksum = digest(exe)
        samples = []
        for _ in range(2):
            with tempfile.TemporaryDirectory(dir=work, prefix="qa05-authority-") as folder:
                result = subprocess.run(
                    [exe],
                    cwd=folder,
                    env=dict(safe_env(folder), QA05_FIXTURE="authority-only"),
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=120,
                )
                require(result.returncode == 0, "authority probe did not finish")
                samples.append(json.loads(result.stdout))
            require(
                not Path(folder).exists() and checksum == digest(exe), "authority cleanup or hash"
            )
    require(not Path(binary_dir).exists(), "binary cleanup")
    verdict = "PASS" if all(r["status"] == "PASS" for s in samples for r in s.values()) else "FAIL"
    report = {"samples": samples, "sha256": checksum, "cleanup": "PASS", "status": verdict}
    save(output / "authority-probe.json", report)
    return report


def regressions(work, output, pin):
    """Run only the five reviewed local tests added for the three fixes."""
    validate(pin, full=True)
    unchanged(work / "source", pin)
    statuses = []
    for group, (target, names) in GROUPS.items():
        exe = test_executable(artifacts(work / (group + ".jsonl")), target, work / "target")
        base = json.loads((output / (group + ".tests.json")).read_bytes())
        require(
            not set(names).intersection(base["tests"]) and base["sha256"] == digest(exe),
            "duplicate or foreign tests",
        )
        result = selected(exe, names, work, timeout=600)
        save(output / ("m53-" + group + ".json"), result)
        statuses.append(result["status"])
    return "PASS" if all(s == "PASS" for s in statuses) else "FAIL"
