"""Post-M2 graph isolation with three bound V2 collaborators plus an unbound control."""

from __future__ import annotations

from collections import Counter

import asyncio
import json
import secrets
import tempfile

from gates import LOCAL, digest
from lab import Agent, eventually, file_hash, loopback, require
from run import Scenario
from source_gate import SHA, validate

POLICY = "/v1/graph/observation-policy"
OBS = "graph.board.observe.v1"
PREFIX = "observed:"
META = "Board metadata: recipient reported persisted"


def metadata_only(value, private):
    encoded = json.dumps(value, ensure_ascii=True)
    require(all(marker and marker not in encoded for marker in private), "Board material exposed")

    def visit(obj):
        if isinstance(obj, dict):
            for key, child in obj.items():
                key = key.lower().replace("_", "").replace("-", "")
                if key in {
                    "body",
                    "bodyjson",
                    "rawbody",
                    "nativeid",
                    "nativesession",
                    "sessionid",
                    "nativesessionid",
                    "agentsessionid",
                    "sessionkey",
                    "capability",
                    "token",
                }:
                    require(child is None or child == "", "unexpected private field")
                visit(child)
        elif isinstance(obj, list):
            for child in obj:
                visit(child)

    visit(value)


def observed(graph, project, directions, private):
    metadata_only(graph, private)
    require(graph["project_id"] == graph["project_filter"] == project, "wrong project boundary")
    edges = [e for e in graph["edges"] if e["id"].startswith(PREFIX)]
    flows = [f for f in graph["flows"] if f["id"].startswith(PREFIX)]
    expected = len(directions)
    require(len(edges) <= expected and len(flows) <= expected, "extra observations")
    if len(edges) != expected or len(flows) != expected:
        return None
    by_id = {e["id"]: (e["from"], e["to"]) for e in edges}
    require(
        len(by_id) == expected and sorted(by_id.values()) == sorted(directions),
        "wrong observer direction or repeated id",
    )
    require(
        {f["id"]: (f["from_fp"], f["to_fp"]) for f in flows} == by_id, "mismatched observer flows"
    )
    for row in edges + flows:
        require(
            SHA.fullmatch(row["id"][len(PREFIX) :])
            and row["kind"] == "unicast"
            and all(
                row.get(k) is None
                for k in ("ref_id", "channel", "transport_path", "delivery_evidence")
            ),
            "unexpected observer payload",
        )
    if any(e["state"] != "recipient_reported" for e in edges):
        return None
    require(
        all(e["label"] == META and e.get("seq") is None for e in edges)
        and all(f["summary"] == META for f in flows),
        "unexpected observer label",
    )
    return set(by_id)


def public_fields(value, node):
    identity = {k: value[k] for k in ("fingerprint", "signing_key", "static_key")}
    require(
        identity["fingerprint"] == node.fp
        and SHA.fullmatch(identity["signing_key"])
        and SHA.fullmatch(identity["static_key"]),
        "fixture identity mismatch",
    )
    return identity


async def auth(node, action, *args):
    """Bound-mode CLI proxies to this child's loopback daemon. No offline writer."""
    node.alive()
    require(
        action in {"bound-open", "bound-reply", "bound-import"}
        and node.data.resolve().parent == node.root
        and node.root.name.startswith("pp-qa05-pair-")
        and file_hash(node.binary) == node.expected_hash,
        "non-lab auth",
    )
    child = await asyncio.create_subprocess_exec(
        node.binary,
        "--data-dir",
        node.data,
        "--mcp-port",
        str(node.control),
        "--json",
        "auth",
        action,
        "--project-id",
        node.project,
        *args,
        cwd=node.root,
        env=node.env,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        out, _ = await asyncio.wait_for(child.communicate(), 35)
    finally:
        if child.returncode is None:
            child.kill()
            await child.wait()
    require(child.returncode == 0, "fixture CLI failed")
    answer = json.loads(out)
    require(answer["ok"] is True, "fixture pairing denied")
    return answer["data"]


async def bind(a, b):
    # Fixture files live only as long as their local CLI consumer.
    offer = await auth(a, "bound-open", "--endpoint", f"{LOCAL}:{a.peer}")
    with tempfile.NamedTemporaryFile(dir=a.root, mode="w", suffix=".json") as f:
        f.write(offer["content"])
        f.flush()
        reply = await auth(
            b,
            "bound-reply",
            "--role",
            "collaborator",
            "--endpoint",
            f"{LOCAL}:{b.incoming.port if hasattr(b, 'incoming') else b.peer}",
            "--in",
            f.name,
        )
    with tempfile.NamedTemporaryFile(dir=a.root, mode="w", suffix=".json") as f:
        f.write(reply["content"])
        f.flush()
        result = await auth(a, "bound-import", "--role", "collaborator", "--in", f.name)
    require(result["session_established"] is True, "missing bound session")
    return public_fields(offer["card"]["card"], a), public_fields(reply["card"]["responder"], b)


class GraphScenario(Scenario):
    def pins(self):
        snapshot = {}
        for node in self.nodes:
            rows = node.rows(
                "SELECT fingerprint,pubkey,role,trust_state FROM peers "
                "WHERE project_id=? ORDER BY fingerprint",
                (self.project,),
            )
            want = {n.fp for n in self.nodes[:3] if n is not node} if node.name != "D" else set()
            require({r[0] for r in rows} == want and len(rows) == len(want), "graph pin count")
            for fp, key, role, trust in rows:
                require(
                    role == "collaborator"
                    and trust == "pinned"
                    and key.hex() == self.public[fp]["signing_key"],
                    "bound pin mismatch",
                )
                snapshot[node.name, fp] = digest(key)
        return snapshot

    async def policy(self, node, share, accept, *, project=None, deny=False):
        body = {
            "project_id": project or self.project,
            "share_board_edges": bool(share),
            "share_with": [self.public[n.fp] for n in share],
            "accept_from": [self.public[n.fp] for n in accept],
        }
        code, raw = await asyncio.to_thread(loopback, node.control, POLICY, body, node.token)
        answer = json.loads(raw)
        if deny:
            require(code == 403 and answer.get("ok") is False, "observer policy not denied")
        else:
            require(
                code == 200 and answer.get("ok") and answer["data"]["updated"],
                "observer policy not installed",
            )

    def evidence_count(self, node):
        rows = node.rows(
            "SELECT detail_json FROM telemetry_events WHERE kind=? AND project_id=?",
            (OBS, self.project),
        )
        require(
            node.rows("SELECT count(*) FROM messages WHERE kind='board'") == [(0,)],
            "unintended observer Board delivery",
        )
        require(
            node.rows("SELECT count(*) FROM direct_wake_projections") == [(0,)], "observer wake"
        )
        seen = set()
        for (encoded,) in rows:
            detail = json.loads(encoded)
            metadata_only(detail, self.private)
            require(
                set(detail)
                == {"schema", "project_id", "edge_id", "from", "to", "phase", "created_at_ms"}
                and detail["project_id"] == self.project
                and SHA.fullmatch(detail["edge_id"])
                and detail["phase"] in {"local_persisted", "recipient_persisted"},
                "unsafe observation shape",
            )
            for side in ("from", "to"):
                who = detail[side]
                require(who == self.public.get(who["fingerprint"]), "unknown identity")
            seen.add((detail["edge_id"], detail["phase"]))
        require(len(seen) == len(rows), "duplicate durable observation")
        return seen

    async def snapshot(self, node, project, directions):
        response = await node.api("/v1/graph?project_id=" + project + "&limit=200")
        require(response.get("ok") and response["data"]["self_fp"] == node.fp, "observer identity")
        return observed(response["data"], project, directions, self.private)

    def sample(self, observer, rows, ids, expected, start):
        # Integer metadata only. Outbox counters cover all frames to C, not only graph traffic.
        peers = {}
        for peer in self.nodes[:2]:
            pending = peer.rows(
                "SELECT count(*) FROM telemetry_events WHERE kind=? AND project_id=?",
                ("graph.board.pending.v1", self.project),
            )[0][0]
            total, waiting, tries = peer.rows(
                "SELECT count(*),count(*) FILTER (WHERE acked_at IS NULL),coalesce(sum(attempts),0) "
                "FROM outbox WHERE project_id=? AND peer_fp=?",
                (self.project, observer.fp),
            )[0]
            peers[peer.name] = {
                "staged_observations": pending,
                "all_outbox_to_c": total,
                "waiting_to_c": waiting,
                "attempts_to_c": tries,
            }
        if self.report.get("trace_graph"):
            for peer in self.nodes[:2]:
                # Correlate only by the digest of the test frame in this peer's own
                # outbox for C. Only count replies, never serialize the digests or payload.
                frames = {
                    digest(blob)
                    for (blob,) in peer.rows(
                        "SELECT frame_blob FROM outbox WHERE project_id=? AND peer_fp=?",
                        (self.project, observer.fp),
                    )
                }
                direct = Counter(
                    "ok" if t.status == 200 else t.reason or "no_code"
                    for t in observer.incoming.transfers
                    if t.digest in frames
                )
                relay = Counter(str(t.status) for t in peer.server.transfers if t.digest in frames)
                peers[peer.name].update(
                    to_c_direct=dict(direct),
                    to_c_submit=dict(relay),
                    direct_gate_errors=observer.incoming.errors,
                    relay_gate_errors=peer.server.errors,
                )
        return {
            "elapsed_ms": int((asyncio.get_running_loop().time() - start) * 1000),
            "expected_edges": expected,
            "sender_phases": sum(p == "local_persisted" for _, p in rows),
            "recipient_phases": sum(p == "recipient_persisted" for _, p in rows),
            "distinct_edge_ids": len({i for i, _ in rows}),
            "api_complete": bool(ids),
            "observer_board_rows": 0,
            "observer_wakes": 0,
            "reporters": peers,
        }

    async def visible(self, observer, directions):
        start = asyncio.get_running_loop().time()
        samples = []
        self.report.setdefault("graph_progress", []).append(samples)

        async def ready():
            rows = self.evidence_count(observer)
            require(len(rows) <= 2 * len(directions), "excess graph rows")
            # A paired diagnostic changes only when we query the UI. It retains
            # the same 75 s deadline and every final policy/metadata assertion.
            defer = self.report.get("graph_read") == "after_both_phases" and len(rows) < 2 * len(
                directions
            )
            ids = None if defer else await self.snapshot(observer, self.project, directions)
            if len(samples) < 20 and (
                not samples
                or (ids and len(rows) == 2 * len(directions))
                or (asyncio.get_running_loop().time() - start) * 1000
                >= samples[-1]["elapsed_ms"] + 5000
            ):
                samples.append(self.sample(observer, rows, ids, len(directions), start))
            if not ids:
                return False
            expected = {
                (k[len(PREFIX) :], phase)
                for k in ids
                for phase in ("local_persisted", "recipient_persisted")
            }
            return ids if rows == expected else False

        return await eventually(ready, "observer phase reconciliation", budget_s=75)

    async def exchange(self, sender, parent=None):
        recipient = sender.other
        before = sender.outbox()
        text = secrets.token_hex(24)
        args = dict(
            project_id=self.project,
            channel="general",
            to=recipient.fp,
            text=text,
            mentions=[],
            observe_graph=True,
        )
        if parent:
            args["ref_seq"] = parent["recipient_seq"]
        result = await sender.tool("board_post", **args)
        mid = result["msg_id"]
        require(
            isinstance(mid, str) and 8 <= len(mid) <= 256 and sender.local_count(mid) == 1,
            "sender ID not persisted once",
        )
        self.private.extend([mid, text])
        rows = sender.outbox()
        new = rows.keys() - before.keys()
        require(len(new) == 1, "missing unique sender outbox row for Board")
        key = next(iter(new))
        frame = rows[key][0]

        async def arrived():
            messages = [m for m in await recipient.board() if m["msg_id"] == mid]
            if not messages:
                return False
            require(len(messages) == 1 and recipient.local_count(mid) == 1, "duplicate Board")
            row = messages[0]
            require(
                row["author_fp"] == sender.fp and json.loads(row["body"])["text"] == text,
                "graph message correlation",
            )
            if parent:
                require(row["ref_seq"] == parent["sender_seq"], "wrong reply reference")
            out = sender.outbox()[key]
            require(out[0] == frame, "changed outbox packet")
            return row if out[2] is not None else False

        row = await eventually(arrived, "missing Board or sender ACK", budget_s=50)
        self.record(
            "directed Board persisted once with transport ACK",
            direction=sender.name + "-" + recipient.name,
            id_sha256=digest(mid.encode()),
            reply_to_sha256=parent["hash"] if parent else None,
            recipient_rows=1,
            sender_rows=1,
        )
        return {
            "hash": digest(mid.encode()),
            "sender_seq": result["seq"],
            "recipient_seq": row["seq"],
            "id": mid,
        }

    async def run(self):
        validate(self.report["package"]["source"], full=True)
        self.private = []
        self.public = {}
        self.leases[8].close()
        await self.relay.start()
        for name, i in zip("ABCD", (0, 4, 9, 13), strict=True):
            bridge = (
                await self.gate(self.relay.port, False)
                if self.report.get("trace_graph")
                else self.relay
            )
            node = Agent(
                self.files["node"],
                self.root,
                name,
                self.relay.env["PEERPACT_RELAY_TOKEN"],
                self.project,
                self.ports[i : i + 4],
                bridge,
            )
            require(
                node.expected_hash == self.report["package"]["artifact_sha256"]["node"],
                "wrong graph binary",
            )
            self.nodes.append(node)
            if self.report.get("trace_graph"):
                node.server = bridge
                if name == "C":
                    node.incoming = await self.gate(node.peer, True)
            for sock in self.leases[i : i + 4]:
                sock.close()
            await node.start()
        a, b, c, d = self.nodes
        a.other, b.other = b, a
        require(len({n.fp for n in self.nodes}) == 4, "graph replicas not distinct")
        for source, target in ((a, b), (a, c), (b, c)):
            for identity in await bind(source, target):
                require(
                    self.public.setdefault(identity["fingerprint"], identity) == identity,
                    "inconsistent fixture public identity",
                )
        baseline = self.pins()
        await self.policy(a, [c], [])
        await self.policy(b, [c], [])
        await self.policy(c, [], [a, b])
        await self.policy(c, [], [a, b], project=self.project + ".other", deny=True)
        await self.policy(d, [], [a, b], deny=True)
        self.record("three V2-bound collaborators, unpaired D and wrong project denied")
        require(not self.evidence_count(c), "initial observation not empty")
        first = await self.exchange(a)
        directions = [(a.fp, b.fp)]
        original = await self.visible(c, directions)
        await c.stop()
        reply = await self.exchange(b, first)
        require(
            first["hash"] != reply["hash"] and len(self.evidence_count(c)) == 2,
            "offline observer changed",
        )
        await c.start()
        directions.append((b.fp, a.fp))
        both = await self.visible(c, directions)
        require(original < both and len(both) == 2, "offline observer replay missing")
        await c.stop()
        await c.start()
        require(await self.visible(c, directions) == both, "observer restart changed ids")
        require(
            await self.snapshot(c, self.project + ".other", []) == set(), "cross-project metadata"
        )
        await self.policy(c, [], [])
        require(await self.snapshot(c, self.project, []) == set(), "withdrawn grant still visible")
        await self.policy(c, [], [a, b])
        require(
            await self.visible(c, directions) == both and self.pins() == baseline,
            "pin drift or replay after re-approval",
        )
        require(not self.evidence_count(d), "unpaired control received metadata")
        require(
            all(n.local_count(m["id"]) == 1 for n in (a, b) for m in (first, reply)),
            "Board history changed",
        )
        self.record(
            "metadata only, one edge per directed ID across two C restarts",
            durable_phase_rows=4,
            observed_edges=2,
            observed_flows=2,
            observer_board_rows=0,
            observer_wakes=0,
            unpaired_rows=0,
            pins_preserved=True,
            withdrawal_hides_history=True,
            wrong_scope_edges=0,
        )
