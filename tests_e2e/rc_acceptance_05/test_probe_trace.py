"""Offline fixtures only. No agents, daemon, relay, model, credentials or peer data."""

import asyncio
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from lab import Agent, Program
from pairs import PROBE, distribution, first_probe
from probe_trace import (
    DEFERRED,
    LEVEL,
    MAX_LINE,
    MAX_SIGNALS,
    SIMPLE_STAGES,
    ProbeTrace,
    TracedAgent,
    check_cohort,
    check_trace,
    parse_line,
    supports_trace,
)
from run import Scenario


def line(stage, *, durable=False):
    start = b"2000-01-01T01:02:03.000001Z DEBUG probe rate limited"
    if durable:
        start += b" after durable send attempt"
    return (
        start
        + b' probe_stage="'
        + stage.encode()
        + b'"'
        + (b" attempt_before=0 attempt_after=1" if durable else b"")
    )


async def feed(trace, side, chunks):
    reader = asyncio.StreamReader()
    task = asyncio.create_task(trace.drain(side, reader))
    for chunk in chunks:
        reader.feed_data(chunk)
        await asyncio.sleep(0)
    reader.feed_eof()
    await asyncio.wait_for(task, 2)


def clean_sample():
    return {
        "case": PROBE,
        "status": "PASS",
        "checks": [{"attempts": {"A": [200], "B": [200]}}],
        "cleanup": "PASS",
        "children_remaining": 0,
        "probe_anomalies": [],
        "probe_trace": {
            "collection": "COMPLETE",
            "observation": "NOT_OBSERVED",
            "attempts": [
                {"side": s, "status": 200, "ordinal": 1, "start_us": 2 * i, "end_us": 2 * i + 1}
                for i, s in enumerate("AB")
            ],
            "signals": [],
        },
    }


class CaptureTests(unittest.IsolatedAsyncioTestCase):
    async def test_split_lines_colour_and_independent_emitters(self):
        trace = ProbeTrace()
        raw = line(SIMPLE_STAGES[0]).replace(b"DEBUG", b"\x1b[34mDEBUG\x1b[0m") + b"\r\n"
        await feed(trace, "A", [raw[:11], raw[11:32], raw[32:]])
        await feed(
            trace,
            "B",
            [
                b"\n".join(
                    [line(stage) for stage in SIMPLE_STAGES[1:]] + [line(DEFERRED, durable=True)]
                )
                + b"\n"
            ],
        )
        data = trace.snapshot()
        self.assertEqual(data["collection"], "COMPLETE")
        self.assertEqual(data["observation"], "OBSERVED")
        self.assertEqual([s["side"] for s in data["signals"]], list("ABBB"))
        self.assertEqual([s["stage"] for s in data["signals"]], [*SIMPLE_STAGES, DEFERRED])
        self.assertEqual(data["signals"][-1]["attempt_after"], 1)
        self.assertNotIn("2000-01-01", json.dumps(data))

    async def test_unknown_fields_and_oversize_lines_do_not_escape(self):
        trace = ProbeTrace()
        known = line("receiver_quota")
        await feed(
            trace,
            "A",
            [
                b"placeholder\n" + line("unknown_stage") + b"\n",
                b"x" * (3 * MAX_LINE),
                known + b"\n",
                known + b" extra=placeholder\n",
                b"prefix " + known + b"\n",
                known + b"\n",
                known,
            ],
        )
        await feed(trace, "B", [])
        data = trace.snapshot()
        self.assertEqual(len(data["signals"]), 1)
        self.assertEqual(data["collection"], "INCOMPLETE")
        for forbidden in ("placeholder", "unknown_stage", "extra", "prefix"):
            self.assertNotIn(forbidden, json.dumps(data))

    async def test_signal_limit_still_consumes_eof(self):
        trace = ProbeTrace()
        await feed(trace, "B", [(line("receiver_quota") + b"\n") * (MAX_SIGNALS + 7)])
        self.assertIn("B", trace.ended)
        self.assertEqual(len(trace.signals), MAX_SIGNALS)
        self.assertTrue(trace.dropped)

    async def test_429_is_first_even_with_later_success(self):
        trace = ProbeTrace()
        agents = []
        for side in "AB":
            agent = object.__new__(TracedAgent)
            agent.name, agent.probe_statuses, agent.trace = side, [], trace
            agents.append(agent)
            await feed(trace, side, [])
        replies = iter((200, 429, 200))

        async def probe(agent):
            agent.probe_statuses.append(next(replies))
            return agent.probe_statuses[-1] == 200

        with patch.object(Agent, "probe", probe):
            self.assertTrue(await agents[0].probe())
            self.assertFalse(await agents[1].probe())
            self.assertTrue(await agents[1].probe())
        row = clean_sample()
        row.update(
            status="FAIL",
            probe_anomalies=[{"side": "B", "status": 429}],
            probe_trace=trace.snapshot(),
        )
        row["checks"][0]["attempts"]["B"] = [429, 200]
        check_trace(row)
        self.assertEqual(row["probe_trace"]["observation"], "NOT_OBSERVED")
        self.assertEqual(first_probe(row), "FAIL")
        cohort = [clean_sample() for _ in range(9)] + [row]
        check_cohort(cohort, True)
        result = distribution(cohort)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["total"]["429"], 1)
        self.assertEqual(result["total"]["200"], 19)
        row["probe_trace"]["attempts"][1]["status"] = 200
        with self.assertRaises(RuntimeError):
            check_trace(row)

    async def test_only_serve_has_capture_and_stop_drains_the_pipe(self):
        self.assertIs(Scenario.agent_factory, Agent)
        trace = ProbeTrace()
        agent = object.__new__(TracedAgent)
        agent.name, agent.trace, agent.env = "A", trace, {}
        reader = asyncio.StreamReader()
        reader.feed_data(line("receiver_quota") + b"\n")
        reader.feed_eof()
        agent.process = type("Fake", (), {"stderr": reader})()
        with (
            patch.object(Agent, "spawn", new_callable=AsyncMock) as spawn,
            patch.object(Agent, "stop", new_callable=AsyncMock),
        ):
            await agent.spawn("serve")
            spawn.assert_awaited_once_with("serve", stderr=asyncio.subprocess.PIPE)
            self.assertEqual(agent.env["PEERPACT_LOG_LEVEL"], LEVEL)
            await agent.stop()
            self.assertTrue(agent.reader.done())
            self.assertEqual(trace.ended, {"A"})
            self.assertEqual(trace.snapshot()["collection"], "INCOMPLETE")

    async def test_disposable_process_drains_past_pipe_capacity(self):
        # Exercise actual stderr and child cleanup without a node or any network.
        with tempfile.TemporaryDirectory() as folder:
            agent = object.__new__(TracedAgent)
            Program.__init__(agent, Path(sys.executable), Path(folder), "B", "")
            agent.trace = ProbeTrace()
            agent.reader = None
            good = line("receiver_quota") + b"\n"
            script = (
                "import sys; output = sys.stderr.buffer; "
                "output.write(b'x' * 262144 + b'\\n'); "
                f"output.write({good!r})"
            )
            try:
                await agent.spawn("-I", "-B", "-c", script)
                self.assertEqual(await asyncio.wait_for(agent.process.wait(), 10), 0)
            finally:
                await agent.stop()
            self.assertIsNone(agent.process)
            self.assertTrue(agent.reader.done())
            self.assertEqual(agent.trace.ended, {"B"})
            self.assertTrue(agent.trace.dropped)
            self.assertEqual([s["stage"] for s in agent.trace.signals], ["receiver_quota"])


class EvidenceTests(unittest.TestCase):
    def test_reject_unsupported_fields_and_invalid_counters(self):
        good = line(DEFERRED, durable=True)
        for raw in (
            line(DEFERRED),
            good + b" extra=1",
            good.replace(b"=1", b"=-1"),
            good.replace(b"=1", b"=4294967296"),
            line("receiver_quota", durable=True),
        ):
            self.assertIsNone(parse_line(raw))

    def test_late_signal_is_not_assigned_to_a_probe(self):
        row = clean_sample()
        record = row["probe_trace"]
        item = {"seen_us": 1000, "side": "A", "stage": "receiver_quota"}
        record.update(signals=[item], observation="OBSERVED")
        check_trace(row)
        self.assertEqual(first_probe(row), "PASS")
        for change in (
            {"side": "C"},
            {"seen_us": -1},
            {"stage": "unreviewed"},
            {"raw": "placeholder"},
            {"ordinal": 1},
            {"stage": DEFERRED, "attempt_before": 0, "attempt_after": True},
        ):
            edited = copy.deepcopy(row)
            edited["probe_trace"]["signals"][0].update(change)
            with self.assertRaises(RuntimeError):
                check_trace(edited)

    def test_reject_reordered_or_missing_attempts_and_incomplete_pass(self):
        for change in (
            {"ordinal": 2},
            {"side": "B"},
            {"start_us": 3},
            {"end_us": -1},
            {"ordinal": True},
            {"message": "placeholder"},
        ):
            row = clean_sample()
            row["probe_trace"]["attempts"][0].update(change)
            with self.assertRaises(RuntimeError):
                check_trace(row)
        for change in ({"collection": "INCOMPLETE"}, {"attempts": []}, {"observation": "OBSERVED"}):
            row = clean_sample()
            row["probe_trace"].update(change)
            with self.assertRaises(RuntimeError):
                check_trace(row)

    def test_failure_fallback_includes_partial_attempts(self):
        row = clean_sample()
        row.update(
            status="FAIL",
            checks=[],
            probe_failure=[
                {"side": "A", "probe_statuses": [200]},
                {"side": "B", "probe_statuses": []},
            ],
        )
        row["probe_trace"]["attempts"].pop()
        row["probe_trace"]["collection"] = "INCOMPLETE"
        check_trace(row)
        row["probe_failure"][1]["probe_statuses"].append(429)
        with self.assertRaises(RuntimeError):
            check_trace(row)

    def test_legacy_cohorts_and_mixed_cohorts(self):
        rows = [clean_sample() for _ in range(10)]
        check_cohort(rows, True)
        del rows[0]["probe_trace"]
        for flag in (True, False, 1):
            with self.assertRaises(RuntimeError):
                check_cohort(rows, flag)
        for row in rows[1:]:
            del row["probe_trace"]
        check_cohort(rows, False)

    def test_legacy_recording_cannot_satisfy_a_new_trace_request(self):
        from verify_evidence import EVIDENCE, full_results

        with self.assertRaisesRegex(RuntimeError, "requested probe diagnostics missing"):
            full_results(EVIDENCE.parent / "m53_b17bf97", require_trace=True)

    def test_source_needs_all_four_stages_and_stderr(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            src = root / "crates/peerpact-node/src"
            src.mkdir(parents=True)
            main = src / "main.rs"
            main.write_text(
                'std::env::var("PEERPACT_LOG_LEVEL")\n.with_target(false)\n.with_writer(std::io::stderr)'
            )
            stages = [*SIMPLE_STAGES, DEFERRED]
            tools = src / "tools.rs"
            for n in range(5):
                tools.write_text(
                    "\n".join(
                        f'tracing::debug!(\n probe_stage = "{k}", "probe rate limited");'
                        for k in stages[:n]
                    )
                )
                self.assertEqual(supports_trace(root), n == 4)
            main.write_text("")
            self.assertFalse(supports_trace(root))
