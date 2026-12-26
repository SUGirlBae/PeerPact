"""Opt-in fresh-pair diagnostics. Only reviewed fields can leave the stderr reader."""

from __future__ import annotations

import asyncio
import re
import subprocess
import time

from lab import Agent
from run import Scenario
from rust_checks import require

LEVEL = "off,peerpact_node::tools=debug"
SIMPLE_STAGES = ("workload_admission", "local_peer_busy_pre_seal", "receiver_quota")
DEFERRED = "recipient_or_transport_deferred"
MAX_LINE = 2048
MAX_SIGNALS = 64
ANSI = re.compile(rb"\x1b\[[0-9;]*m")
PREFIX = rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z +DEBUG +probe rate limited"
SIMPLE = re.compile(PREFIX + rb' +probe_stage="([a-z_]{1,48})"')
DURABLE = re.compile(
    PREFIX + rb' after durable send attempt +probe_stage="recipient_or_transport_deferred"'
    rb" +attempt_before=(\d{1,10}) +attempt_after=(\d{1,10})"
)


def supports_trace(source):
    """A compatibility gate after the archive pin, never a replacement for that pin."""
    root = source / "crates/peerpact-node/src"
    tools = (root / "tools.rs").read_text(encoding="utf-8")
    main = (root / "main.rs").read_text(encoding="utf-8")
    return (
        'std::env::var("PEERPACT_LOG_LEVEL")' in main
        and ".with_writer(std::io::stderr)" in main
        and ".with_target(false)" in main
        and all(
            re.search(r'tracing::debug!\(\s*probe_stage\s*=\s*"' + label + '"', tools)
            for label in (*SIMPLE_STAGES, DEFERRED)
        )
    )


def parse_line(raw):
    clean = ANSI.sub(b"", raw.removesuffix(b"\r"))
    if match := SIMPLE.fullmatch(clean):
        stage = match[1].decode("ascii")
        if stage in SIMPLE_STAGES:
            return {"stage": stage}
    if match := DURABLE.fullmatch(clean):
        before, after = map(int, match.groups())
        if max(before, after) <= 0xFFFFFFFF:
            return {"stage": DEFERRED, "attempt_before": before, "attempt_after": after}
    return None


class ProbeTrace:
    def __init__(self):
        self.origin_ns = time.monotonic_ns()
        self.attempts = []
        self.signals = []
        self.ended = set()
        self.dropped = False

    def now(self):
        return (time.monotonic_ns() - self.origin_ns) // 1000

    async def drain(self, side, stream):
        # Keep draining even after a limit. Never save unparsed lines or block a child.
        partial = b""
        skipping = False
        while block := await stream.read(4096):
            for part in block.splitlines(keepends=True):
                if not skipping:
                    if len(partial) + len(part) > MAX_LINE:
                        self.dropped = skipping = True
                        partial = b""
                    else:
                        partial += part
                if not part.endswith(b"\n"):
                    continue
                if not skipping:
                    item = parse_line(partial[:-1])
                    if item is not None and len(self.signals) < MAX_SIGNALS:
                        self.signals.append({"side": side, "seen_us": self.now(), **item})
                    elif item is not None or b"probe_stage" in partial:
                        self.dropped = True
                partial = b""
                skipping = False
        if partial or skipping:
            self.dropped = True
        self.ended.add(side)

    def snapshot(self):
        return {
            "collection": "COMPLETE"
            if not self.dropped and self.ended == {"A", "B"}
            else "INCOMPLETE",
            "observation": "OBSERVED" if self.signals else "NOT_OBSERVED",
            "attempts": self.attempts,
            "signals": self.signals,
        }


class TracedAgent(Agent):
    def __init__(self, *args, trace):
        super().__init__(*args)
        self.trace = trace
        self.reader = None

    async def spawn(self, *args):
        self.env.update(PEERPACT_LOG_LEVEL=LEVEL, NO_COLOR="1")
        await super().spawn(*args, stderr=subprocess.PIPE)
        self.reader = asyncio.create_task(self.trace.drain(self.name, self.process.stderr))

    async def stop(self):
        try:
            await super().stop()
        finally:
            if self.reader is not None:
                await asyncio.wait_for(self.reader, 5)

    async def probe(self):
        start = self.trace.now()
        ok = await super().probe()
        self.trace.attempts.append(
            {
                "side": self.name,
                "ordinal": len(self.probe_statuses),
                "status": self.probe_statuses[-1],
                "start_us": start,
                "end_us": self.trace.now(),
            }
        )
        return ok


class TracedScenario(Scenario):
    def __init__(self, *args):
        super().__init__(*args)
        self.trace = ProbeTrace()

    def agent_factory(self, *args):
        return TracedAgent(*args, trace=self.trace)

    async def close(self):
        try:
            await super().close()
        finally:
            self.report["probe_trace"] = self.trace.snapshot()


def _number(value):
    return type(value) is int and 0 <= value < 2**63


def check_trace(row):
    from pairs import PROBE, phase_results

    trace = row["probe_trace"]
    require(row["case"] == PROBE and not row.get("change_to"), "wrong trace cohort")
    require(set(trace) == {"attempts", "signals", "collection", "observation"}, "trace fields")
    require(
        trace["collection"] == "COMPLETE"
        or (trace["collection"] == "INCOMPLETE" and row["status"] == "FAIL"),
        "false trace completeness",
    )
    signals = trace["signals"]
    require(
        isinstance(signals, list)
        and len(signals) <= MAX_SIGNALS
        and trace["observation"] == ("OBSERVED" if signals else "NOT_OBSERVED"),
        "incorrect observation",
    )
    last = 0
    for item in signals:
        keys = {"side", "stage", "seen_us"}
        if item["stage"] == DEFERRED:
            for field in ("attempt_before", "attempt_after"):
                require(_number(item[field]) and item[field] <= 0xFFFFFFFF, "invalid counter")
                keys.add(field)
        else:
            require(item["stage"] in SIMPLE_STAGES, "unknown probe stage")
        require(
            set(item) == keys
            and item["side"] in ("A", "B")
            and _number(item["seen_us"])
            and last <= item["seen_us"],
            "invalid signal",
        )
        last = item["seen_us"]

    phases = phase_results(row)
    require(len(phases) <= 1 and not (phases and "probe_failure" in row), "ambiguous probe phase")
    statuses = (
        phases[0]
        if phases
        else {p["side"]: p["probe_statuses"] for p in row.get("probe_failure", [])}
    )
    attempts = trace["attempts"]
    expected = [
        (side, i, code) for side in "AB" for i, code in enumerate(statuses.get(side, []), 1)
    ]
    require(isinstance(attempts, list) and len(attempts) == len(expected), "missing attempts")
    last = 0
    for item, (side, ordinal, code) in zip(attempts, expected, strict=True):
        require(
            set(item) == {"side", "ordinal", "status", "start_us", "end_us"}
            and all(_number(item[k]) for k in ("ordinal", "status", "start_us", "end_us"))
            and (item["side"], item["ordinal"], item["status"]) == (side, ordinal, code)
            and last <= item["start_us"] <= item["end_us"],
            "attempt order, duration or status mismatch",
        )
        last = item["end_us"]


def check_cohort(samples, enabled):
    require(type(enabled) is bool and len(samples) == 10, "invalid trace selection")
    for row in samples:
        require(("probe_trace" in row) == enabled, "mixed trace cohort")
        if enabled:
            check_trace(row)
