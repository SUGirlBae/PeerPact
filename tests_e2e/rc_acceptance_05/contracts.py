"""Run only QA05 harness contracts. Summarize by test ID, without raw replies or logs."""

from __future__ import annotations

import argparse
import gc
import os
import sys
import tempfile
import traceback
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from preflight import now, save
from rust_checks import require

GROUPS = ("test_contract", "test_wake_wait_mock")


class Results(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.outcomes = {}

    def addSuccess(self, test):
        super().addSuccess(test)
        self.outcomes[test.id()] = {"status": "PASS"}

    def problem(self, test, err):
        self.outcomes[test.id()] = {
            "status": "FAIL",
            "exception": err[0].__name__,
            "locations": [
                Path(t.filename).name + "#" + str(t.lineno)
                for t in traceback.extract_tb(err[2])
                if Path(t.filename).parent == Path(__file__).resolve().parent
            ],
        }

    def addFailure(self, test, err):
        self.problem(test, err)
        super().addFailure(test, err)

    def addError(self, test, err):
        self.problem(test, err)
        super().addError(test, err)

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.outcomes[test.id()] = {"status": "NOT_RUN"}


def run(output):
    started = now()
    suite = unittest.defaultTestLoader.loadTestsFromNames(GROUPS)
    count = suite.countTestCases()
    results = Results()
    with (
        tempfile.TemporaryDirectory(prefix="qa05-contract-") as directory,
        open(os.devnull, "w") as sink,
        redirect_stderr(sink),
        redirect_stdout(sink),
    ):
        previous = tempfile.tempdir
        try:
            tempfile.tempdir = directory
            suite.run(results)
            gc.collect()
            empty = not list(Path(directory).iterdir())
        finally:
            tempfile.tempdir = previous
    groups = {name: sum(x.startswith(name + ".") for x in results.outcomes) for name in GROUPS}
    clean = empty and not Path(directory).exists()
    success = (
        clean
        and results.wasSuccessful()
        and not results.skipped
        and count == results.testsRun == len(results.outcomes)
        and groups["test_contract"] > 0
        and groups["test_wake_wait_mock"] == 4
        and all(item["status"] == "PASS" for item in results.outcomes.values())
    )
    report = {
        "status": "PASS" if success else "FAIL",
        "groups": groups,
        "started_utc": started,
        "ended_utc": now(),
        "tests": dict(sorted(results.outcomes.items())),
        "scope": "offline harness contracts and adapter with private HTTP mock",
        "model_invoked": False,
        "wake_wait_live": "NOT_RUN",
        "cleanup": "PASS" if clean else "FAIL",
    }
    save(output, report)
    print(report["status"], groups, "cleanup", report["cleanup"])
    for name, item in results.outcomes.items():
        if item["status"] != "PASS":
            print(name, item)
    return 0 if success else 1


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    os.umask(0o077)
    require(not args.output.exists(), "new log path required")
    sys.exit(run(args.output))
