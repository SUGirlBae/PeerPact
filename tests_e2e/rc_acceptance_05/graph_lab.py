"""Post-M2 graph isolation with three bound V2 collaborators plus an unbound control."""

from __future__ import annotations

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
            f"{LOCAL}:{b.peer}",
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

    async def visible(self, observer, directions):
        async def ready():
            rows = self.evidence_count(observer)
            require(len(rows) <= 2 * len(directions), "excess graph rows")
            ids = await self.snapshot(observer, self.project, directions)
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
            node = Agent(
                self.files["node"],
                self.root,
                name,
                self.relay.env["PEERPACT_RELAY_TOKEN"],
                self.project,
                self.ports[i : i + 4],
                self.relay,
            )
            require(
                node.expected_hash == self.report["package"]["artifact_sha256"]["node"],
                "wrong graph binary",
            )
            self.nodes.append(node)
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
