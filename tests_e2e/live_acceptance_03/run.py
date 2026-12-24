#!/usr/bin/env python3
"""Exercise two real PeerPact binaries in one isolated loopback lab."""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import secrets
import sys
import tempfile
from pathlib import Path

from gates import LOCAL, Gate, digest
from lab import (
    Agent,
    Failure,
    Relay,
    eventually,
    file_hash,
    require,
    reserve_ports,
    stage,
)


CONTROLS = ("durable-guards", "default-guards", "uncommitted", "observer-new", "revoked-new")


def utc():
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds")


class Scenario:
    def __init__(self, files, root, report, leases):
        self.report = report
        self.project = "pp03-" + secrets.token_hex(6)
        token = secrets.token_hex(32)
        self.leases = leases
        self.ports = [s.getsockname()[1] for s in leases]
        self.relay = Relay(files["relay"], root, token, self.ports[8])
        self.relay.volatile = report["relay_storage"] == "volatile"
        require(
            self.relay.expected_hash == report["package"]["artifact_sha256"]["relay"],
            "relay pin mismatch",
        )
        self.gates = []
        self.nodes = []
        self.files = files
        self.root = root

    def record(self, test, status="PASS", **fields):
        self.report["checks"].append({"check": test, "status": status, **fields})
        print(status, test, file=sys.stderr, flush=True)

    async def gate(self, target, direct):
        gate = Gate(target, self.project, direct=direct)
        self.gates.append(gate)
        return await gate.start()

    async def setup(self):
        self.leases[8].close()
        await self.relay.start()
        token = self.relay.env["PEERPACT_RELAY_TOKEN"]
        for i, name in enumerate("AB"):
            server = await self.gate(self.relay.port, False)
            node = Agent(
                self.files["node"],
                self.root,
                name,
                token,
                self.project,
                self.ports[4 * i : 4 * i + 4],
                server,
            )
            require(
                node.expected_hash == self.report["package"]["artifact_sha256"]["node"],
                "node pin mismatch",
            )
            self.nodes.append(node)
            node.server = server
            node.incoming = await self.gate(node.peer, True)
        a, b = self.nodes
        a.other, b.other = b, a
        require(
            len(set(self.ports).union(g.port for g in self.gates)) == len(self.ports) + 4,
            "lab port collision",
        )
        for i, node in enumerate(self.nodes):
            for sock in self.leases[4 * i : 4 * i + 4]:
                sock.close()
            await node.start()
        require(a.fp != b.fp, "two distinct lab identities required")
        self.record("loopback daemons and authenticated relay")
        opening = await a.tool("pair_create", project_id=self.project, role="collaborator")
        require(opening["host_fp"] == a.fp, "pair host mismatch")

        await eventually(a.relay_ready, "host relay registration", budget_s=30)
        result = await b.tool(
            "pair_join",
            project_id=self.project,
            host_fp=a.fp,
            code=opening["code"],
            timeout_ms=15000,
        )
        require(
            result["fingerprint"] == a.fp and result["proof_queued"] is True,
            "join did not confirm host",
        )

        async def host_complete():
            return (
                a.rows(
                    "select count(*) from peers where project_id=? and fingerprint=? "
                    "and trust_state in ('pending','pinned')",
                    (self.project, b.fp),
                )[0][0]
                == 1
            )

        await eventually(host_complete, "host did not finish pairing", budget_s=35)
        for node in self.nodes:
            result = await node.tool(
                "pair_approve",
                project_id=self.project,
                fingerprint=node.other.fp,
                role="collaborator",
            )
            require(result["approved"] is True, "approval failed")
            node.check_pin()
        await self.quiet()
        for node in self.nodes:
            reply = await node.api(
                "/v1/peers/" + node.other.fp + "/route",
                {"endpoint": f"{LOCAL}:{node.other.incoming.port}"},
            )
            require(reply.get("ok"), "setter rejected loopback endpoint")
        self.record(
            "one code pairing, two pinned collaborators", pairing="short_code", bound_v2=False
        )
        await self.healthy("initial")

    async def healthy(self, label):
        if label in {"server-only", "hybrid"}:
            for node in self.nodes:
                await eventually(
                    node.relay_ready, label + " " + node.name + " relay not subscribed", budget_s=30
                )
            await self.quiet()
        for node in self.nodes:
            node.probe_statuses.clear()
        for node in self.nodes:
            node.check_pin()
            try:

                async def probe(node=node):
                    if await node.probe():
                        return True
                    self.report["probe_anomalies"].append(
                        {
                            "phase": label,
                            "side": node.name,
                            "status": node.probe_statuses[-1],
                            "pending": {
                                p.name: sum(x[2] is None for x in p.outbox().values())
                                for p in self.nodes
                            },
                            "inbound": {p.name: await p.counters() for p in self.nodes},
                        }
                    )
                    await asyncio.sleep(2 if node.probe_statuses[-1] == 429 else 0.5)
                    return False

                await eventually(probe, label + " " + node.name + " missing peer ACK", budget_s=20)
                if label == "server-only":
                    await self.quiet()
            except Failure:
                self.report["probe_failure"] = [
                    {
                        "side": peer.name,
                        "inbound_tcp_attempts": peer.incoming.attempts,
                        "direct_status": [
                            [t.status, t.reason, t.kind] for t in peer.incoming.transfers[-5:]
                        ],
                        "relay_status": [t.status for t in peer.server.transfers[-5:]],
                        "pending": sum(row[2] is None for row in peer.outbox().values()),
                        "probe_statuses": peer.probe_statuses,
                        "inbound": await peer.counters(),
                    }
                    for peer in self.nodes
                ]
                raise
        self.record(
            label + " bidirectional probe 200",
            attempts={p.name: list(p.probe_statuses) for p in self.nodes},
        )

    async def quiet(self):
        # Do not change policy in the middle of an approved pairing's
        # asynchronous profile exchange. Outage restarts deliberately skip this.
        async def idle():
            return all(
                not any(ack is None for _, _, ack in node.outbox().values()) for node in self.nodes
            )

        await eventually(idle, "pending prior to planned restart")
        await asyncio.sleep(1)
        await eventually(idle, "pairing did not settle")

    async def change_mode(self, mode):
        await self.quiet()
        for node in self.nodes:
            await node.stop()
        for node in self.nodes:
            await node.policy(mode)
        for node in self.nodes:
            await node.start()
        await self.healthy(mode)

    async def post(self, sender, text, *, parent=None, mention="recipient"):
        receiver = sender.other
        before = sender.outbox()
        mentions = {"recipient": ["@" + receiver.fp], "other": ["@" + sender.fp], "none": []}
        args = {
            "project_id": self.project,
            "channel": "general",
            "to": receiver.fp,
            "text": text,
            "mentions": mentions[mention],
        }
        if parent is not None:
            args["ref_seq"] = parent["local_row"]["seq"]
        result = await sender.tool("board_post", **args)
        mid = result["msg_id"]
        require(isinstance(mid, str) and 0 < len(mid) < 256, "invalid returned Board ID")
        require(sender.local_count(mid) == 1, "sender Board was not durable")
        after = sender.outbox()
        new = after.keys() - before.keys()
        require(len(new) == 1, "ambiguous Board-to-outbox correlation")
        (key,) = new
        packet, _, _ = after[key]
        item = {
            "id": mid,
            "key": key,
            "digest": packet,
            "seq": result["seq"],
            "text": text,
            "sender": sender,
            "receiver": receiver,
            "mentioned": mention == "recipient",
            "parent": parent,
        }
        self.messages.append(item)
        return item

    def transfers(self, item):
        direct = [p for p in item["receiver"].incoming.transfers if p.digest == item["digest"]]
        relay = [p for p in item["sender"].server.transfers if p.digest == item["digest"]]
        return direct, relay

    async def delivered(self, item, label, path, *, events=True):
        sender, dest = item["sender"], item["receiver"]
        mid = item["id"]

        async def arrived():
            rows = [m for m in await dest.board() if m["msg_id"] == mid]
            if not rows:
                return False
            require(len(rows) == 1 and dest.local_count(mid) == 1, label + " duplicate Board ID")
            (row,) = rows
            require(
                row["author_fp"] == sender.fp and json.loads(row["body"])["text"] == item["text"],
                label + " wrong sender or payload",
            )
            if item["parent"]:
                require(row["ref_seq"] == item["parent"]["seq"], label + " wrong parent")
            return row

        row = await eventually(
            arrived, label + " exact ID absent from recipient Board", budget_s=35
        )
        if events:

            async def count_events(mentions_only):
                data = await dest.tool(
                    "inbox",
                    project_id=self.project,
                    channel="general",
                    kinds=["board.post"],
                    mentions_only=mentions_only,
                    since_seq=0,
                )
                return sum(
                    e["author_fp"] == sender.fp
                    and e["body"] == item["text"]
                    and e["project_id"] == self.project
                    for e in data["events"]
                )

            async def visible():
                count = await count_events(False)
                require(count <= 1, label + " unfiltered event duplicated")
                return count == 1

            await eventually(visible, label + " no corresponding event")
            require(
                await count_events(True) == int(item["mentioned"]), label + " mention filter/dedup"
            )
        direct, relay = self.transfers(item)
        d_ok = sum(p.status == 200 and not p.duplicate for p in direct)
        r_ok = sum(p.status == 200 for p in relay)
        if path == "direct":
            require(d_ok >= 1 and not relay, label + " expected direct ACK only")
        elif path == "server":
            require(r_ok >= 1 and not direct, label + " expected server ACK only")
        else:
            raise Failure("invalid route assertion")

        async def acked():
            entry = sender.outbox().get(item["key"])
            return entry and entry[2] is not None

        await eventually(acked, label + " sender transport ACK missing", budget_s=15)
        evidence = {
            "message_id_sha256": digest(mid.encode()),
            "route": path,
            "direction": sender.name + "->" + dest.name,
            "board_exact_count": 1,
            "transport": "peer_ack" if d_ok else "relay_accepted",
            "frame_sha256": item["digest"],
            "recipient_receipt": "NOT_VERIFIED",
            "sender_acked_at_present": True,
        }
        if item["parent"]:
            evidence["reply_to_sha256"] = digest(item["parent"]["id"].encode())
        self.record(label, **evidence)
        item["local_row"] = row
        return row

    async def retained(self, item, label):
        before = item["sender"].outbox().get(item["key"])
        await asyncio.sleep(1.4)
        after = item["sender"].outbox().get(item["key"])
        require(before and after and before[2] is None and after[2] is None, label + " false ACK")
        require(before[0] == after[0] == item["digest"], label + " resealed on retry")
        require(item["receiver"].local_count(item["id"]) == 0, label + " leaked through outage")
        d, r = self.transfers(item)
        require(not any(p.status == 200 for p in d + r), label + " unexpected route")
        self.record(label, pending=True, same_frame=True, board_on_peer=0)

    async def restart_both(self):
        await self.quiet()
        for node in self.nodes:
            await node.stop()
        for node in self.nodes:
            await node.start()

    async def graph_history(self, node):
        # Compare persisted flows after restart. Transport events in the
        # transient ring do not constitute signed delivery evidence.
        result = await node.api("/v1/graph?project_id=" + self.project + "&limit=200")
        graph = result["data"]
        require(
            result.get("ok") is True
            and graph["self_fp"] == node.fp
            and graph["project_filter"] == graph["project_id"] == self.project,
            "wrong graph scope",
        )
        for item in self.messages:
            flows = [
                f
                for f in graph["flows"]
                if f.get("ref_id") == item["id"]
                and f.get("delivery_evidence") in {"local_persisted", "recipient_persisted_local"}
            ]
            require(len(flows) == 1, "graph missing or duplicate persisted flow")
            (flow,) = flows
            expected = "local_persisted" if node is item["sender"] else "recipient_persisted_local"
            require(
                flow.get("delivery_evidence") == expected
                and flow.get("from_fp") == item["sender"].fp
                and item["text"] not in flow["summary"],
                "graph author, content or local evidence mismatch",
            )
            replies = [
                e for e in graph["edges"] if e["kind"] == "reply" and e.get("ref_id") == item["id"]
            ]
            require(len(replies) == int(item["parent"] is not None), "graph reply count mismatch")
            if replies:
                require(
                    replies[0]["from"] == item["sender"].fp
                    and replies[0]["to"] == item["parent"]["sender"].fp,
                    "graph reply direction mismatch",
                )

    async def verify_history(self, label):
        for node in self.nodes:
            node.check_pin()
            board = await node.board()
            expected = {x["id"] for x in self.messages}
            require(
                len(board) == len(expected) == len(self.messages), label + " missing or extra row"
            )
            require({x["msg_id"] for x in board} == expected, label + " changed ID")
            for item in self.messages:
                (row,) = [m for m in board if m["msg_id"] == item["id"]]
                require(
                    row["author_fp"] == item["sender"].fp
                    and json.loads(row["body"])["text"] == item["text"],
                    label + " persisted body or author changed",
                )
                if item["parent"]:
                    (root,) = [m for m in board if m["msg_id"] == item["parent"]["id"]]
                    require(
                        row["ref_seq"] == root["seq"], label + " persisted reply points elsewhere"
                    )
            entries = node.outbox()
            for item in self.messages:
                if item["sender"] is node:
                    saved = entries.get(item["key"])
                    require(
                        saved and saved[0] == item["digest"] and saved[2] is not None,
                        label + " missing or changed transport ACK",
                    )
            pending = node.rows(
                "select count(*) from outbox where project_id=? and acked_at is null",
                (self.project,),
            )[0][0]
            require(pending == 0, label + " pending rows")
            if self.report["package"]["kind"] == "source-candidate":
                await self.graph_history(node)
        if self.report["package"]["kind"] == "source-candidate":
            self.record(
                "post-restart graph scopes and local evidence on both replicas",
                persisted_flows_per_replica=len(self.messages),
                reply_edges_per_replica=sum(item["parent"] is not None for item in self.messages),
            )
        self.record(
            label,
            ids_per_replica=len(self.messages),
            duplicates=0,
            pending_per_replica=0,
            matching_ack_rows=len(self.messages),
            same_identities_and_pins=True,
        )

    async def p2p(self):
        await self.change_mode("p2p-only")
        a, b = self.nodes
        prefix = secrets.token_hex(4)
        control = await self.post(a, "unmentioned " + prefix, mention="none")
        await self.delivered(control, "unmentioned control excluded from mentions", "direct")
        wrong = await self.post(a, "other address " + prefix, mention="other")
        await self.delivered(wrong, "mention of A excluded from B inbox", "direct")
        event_filter = dict(
            project_id=self.project,
            channel="general",
            kinds=["board.post"],
            timeout_s=0,
            mentions_only=True,
            since_seq=0,
        )
        require(
            (await b.tool("wait", **event_filter))["event"] is None,
            "ordinary wait woke on unrelated event",
        )
        b.incoming.replay_once = True
        first = await self.post(a, "message " + prefix)
        await self.delivered(first, "A to B exact ID and targeted Board event", "direct")
        event = (await b.tool("wait", **event_filter))["event"]
        require(
            event
            and event["body"] == first["text"]
            and event["author_fp"] == a.fp
            and event.get("mentions") == ["@" + b.fp]
            and event["project_id"] == self.project,
            "ordinary wait missed intended recipient",
        )
        self.record("peerpact_wait selected only B mention at timeout zero", model_calls=0)
        direct, _ = self.transfers(first)
        require(sum(p.duplicate for p in direct) == 1, "duplicate injection missed the test frame")
        require(b.local_count(first["id"]) == 1, "duplicate committed twice")
        (duplicate,) = [p for p in direct if p.duplicate]
        require(duplicate.written in (None, 0), "peer reported a duplicate write")
        if self.report["package"]["kind"] == "source-candidate":
            require(
                duplicate.status == 200 and duplicate.written == 0,
                "exact committed duplicate did not get a zero-write ACK",
            )
        self.record(
            "one repeated sealed frame, one Board row and one addressed event",
            repeat_writes=duplicate.written,
            repeat_response=duplicate.reason or ("ok" if duplicate.status == 200 else "refused"),
            message_id_sha256=digest(first["id"].encode()),
        )
        reply = await self.post(b, "reply " + prefix, parent=first)
        await self.delivered(reply, "B to A reply resolves to the original ID", "direct")
        await self.restart_both()
        await self.verify_history("two-node restart retained conversation and pins")

        await b.incoming.disconnect()
        item = await self.post(a, "p2p outage " + prefix)
        await self.retained(item, "P2P outage with server available")
        await a.stop()
        await a.start()
        await self.retained(item, "P2P offline queue survived sender restart")
        b.incoming.enabled = True
        await self.delivered(item, "P2P automatic retry on restored link", "direct")

    async def server_only(self):
        await self.change_mode("server-only")
        a, b = self.nodes
        prefix = secrets.token_hex(4)
        direct_attempts = b.incoming.attempts
        await b.stop()
        item = await self.post(a, "offline recipient " + prefix)
        d, r = self.transfers(item)
        require(not d and any(p.status == 200 for p in r), "server did not accept offline message")
        require(b.local_count(item["id"]) == 0, "unexpected Board row on stopped recipient")
        acknowledged = a.outbox()[item["key"]][2] is not None
        if self.report["package"]["kind"] in {"baseline", "source-candidate"}:
            require(acknowledged, "base did not record transport ACK")
        self.record(
            "server ACK observed before recipient Board storage",
            relay_http_status=200,
            sender_acked_at_present=acknowledged,
            board_on_peer=0,
            message_id_sha256=digest(item["id"].encode()),
        )
        if not self.relay.volatile:
            await a.stop()
            await self.relay.stop()
            await self.relay.start()
            require(a.process is None and b.process is None, "replicas active at relay restart")
            require(b.local_count(item["id"]) == 0, "early offline delivery")
        await b.start()
        await self.delivered(
            item,
            "server mailbox delivered once with sender offline"
            if not self.relay.volatile
            else "volatile mailbox delivery",
            "server",
            events=False,
        )
        if not self.relay.volatile:
            require(a.process is None and self.transfers(item) == (d, r), "unexpected sender retry")
            self.record(
                "server disk persistence",
                sender_stopped_until_delivery=True,
                receiver_stopped_during_relay_restart=True,
                board_exact_count=1,
                message_id_sha256=digest(item["id"].encode()),
            )
            await a.start()
        else:
            self.record("server disk persistence", "NOT_RUN")
        reply = await self.post(b, "server reply " + prefix, parent=item)
        await self.delivered(reply, "server reply points to offline original", "server")

        await self.relay.stop()
        pending = await self.post(a, "server outage " + prefix)
        await self.retained(pending, "server-only outage with direct link available")
        require(b.incoming.attempts == direct_attempts, "server-only attempted direct TCP")
        await self.relay.start()
        await self.delivered(pending, "server-only recovered without a direct path", "server")
        require(b.incoming.attempts == direct_attempts, "server-only switched to TCP")

    async def hybrid(self):
        await self.change_mode("hybrid")
        a, b = self.nodes
        prefix = secrets.token_hex(4)
        first = await self.post(a, "hybrid preferred " + prefix)
        await self.delivered(first, "hybrid prefers direct when healthy", "direct")
        await b.incoming.disconnect()
        attempts = b.incoming.attempts
        via = await self.post(a, "hybrid alternate " + prefix)
        await self.delivered(via, "hybrid fallback to selected server", "server")
        require(b.incoming.attempts > attempts, "hybrid did not attempt direct first")
        reply = await self.post(b, "hybrid reply " + prefix, parent=via)
        await self.delivered(reply, "hybrid reply to server-delivered original", "direct")
        await self.relay.stop()
        pending = await self.post(a, "both unavailable " + prefix)
        await self.retained(pending, "hybrid total outage preserved the frame")
        await a.stop()
        b.incoming.enabled = True
        await a.start()
        await self.delivered(
            pending, "hybrid recovered over direct with server still down", "direct"
        )
        await self.relay.start()
        await self.restart_both()
        await self.verify_history("final restart, no loss or duplicate across all modes")

    async def lost_ack(self, server, restart):
        """A committed Board row can coexist with an unacknowledged outbox row."""
        await self.change_mode("server-only" if server else "p2p-only")
        a, b = self.nodes
        gate = a.server if server else b.incoming
        await self.quiet()
        gate.drop_next_board_ack = True
        item = await self.post(a, "response loss " + secrets.token_hex(4))
        mid, key = item["id"], item["key"]
        require(gate.dropped_digest == item["digest"], "did not intercept this Board ACK")
        if not server:
            require(
                any(t.digest == item["digest"] and t.written == 1 for t in gate.transfers),
                "first direct response did not confirm a write",
            )
        await gate.disconnect()

        async def stored():
            return b.local_count(mid) == 1

        async def mention_count():
            inbox = await b.tool(
                "inbox",
                project_id=self.project,
                channel="general",
                kinds=["board.post"],
                mentions_only=True,
                since_seq=0,
            )
            return sum(
                e["author_fp"] == a.fp and e["body"] == item["text"] for e in inbox["events"]
            )

        async def exactly_one():
            count = await mention_count()
            require(count <= 1, "more than one mention on initial delivery")
            return count == 1

        await eventually(stored, "recipient did not persist original while ACK lost")
        await eventually(exactly_one, "recipient did not observe initial mention")
        pending = a.outbox()[key]
        require(pending[2] is None and pending[0] == item["digest"], "false ACK during cut")
        self.record(
            "ACK lost after genuine acceptance, Board committed, sender pending",
            route="server" if server else "direct",
            board_exact_count=1,
            message_id_sha256=digest(mid.encode()),
            frame_sha256=pending[0],
            sender_acked_at_present=False,
            attempts=pending[1],
            mentions=1,
            peer_reported_writes=None if server else 1,
        )
        if restart:
            await a.stop()
            await b.stop()
            await b.start()
            await a.start()
        await asyncio.sleep(1.25)
        pending = a.outbox()[key]
        require(
            pending[0] == item["digest"] and pending[2] is None and b.local_count(mid) == 1,
            "pending frame or receiver row changed during outage",
        )
        before = await mention_count()
        require(before <= 1, "duplicate mention on restore")
        self.record(
            "outage preserved pending frame and one receiver row",
            both_restarted=restart,
            attempts=pending[1],
            matching_events_before_reconnect=before,
        )
        offset = len(gate.transfers)
        gate.enabled = True

        async def converged():
            current = a.outbox().get(key)
            return current and current[2] is not None

        try:
            await eventually(converged, "lost ACK did not converge on its own", budget_s=30)
        finally:
            retries = [t for t in gate.transfers[offset:] if t.digest == item["digest"]]
            current = a.outbox().get(key)
            observations = {
                "relay_http_statuses": [t.status for t in retries[:32]] if server else [],
                "peer_replies": []
                if server
                else [t.reason or ("ok" if t.status == 200 else "refused") for t in retries[:32]],
                "retry_writes": None if server else sum(t.written or 0 for t in retries),
                "same_frame_observations": len(retries),
                "attempts": current[1] if current else None,
                "outbox_acked_at_present": bool(current and current[2] is not None),
                "board_exact_count": b.local_count(mid),
                "matching_events_after_reconnect": await mention_count(),
            }
            self.report["reconnect"] = observations
        require(any(t.status == 200 for t in retries), "no real retry ACK for original frame")
        if not server:
            require(
                all(t.written == 0 for t in retries if t.status == 200),
                "idempotent ACK must report zero additional writes",
            )
        require(
            observations["matching_events_after_reconnect"] == before,
            "retry generated another mention",
        )
        require(observations["board_exact_count"] == 1, "retry inserted another Board row")
        if self.report["package"]["kind"] == "source-candidate":
            from guard_checks import receipt_count

            require(receipt_count(item) == 1, "expected one receiver commit proof after retry")
            observations["inbound_commit_records"] = 1
            require(current[0] == item["digest"], "outbox frame changed at ACK")
        self.record(
            "same-frame automatic retry acknowledged, Board count still one",
            recipient_receipt="NOT_VERIFIED",
        )
        await self.restart_both()
        await self.verify_history("post-loss restart retained one ID, ACK and pins")

    async def run(self):
        self.messages = []
        await self.setup()
        if self.report["case"] in CONTROLS:
            from guard_checks import denied_new, durable_guards, uncommitted

            if self.report["case"] in {"observer-new", "revoked-new"}:
                await denied_new(self, revoked=self.report["case"] == "revoked-new")
            elif self.report["case"] == "uncommitted":
                await uncommitted(self)
            else:
                await durable_guards(self, explicit_policy=self.report["case"] == "durable-guards")
            return
        if self.report["case"] != "matrix":
            await self.lost_ack(
                server=self.report["case"] == "lost-server-ack",
                restart=self.report["case"] != "lost-peer-ack-warm",
            )
            return
        await self.p2p()
        await self.server_only()
        await self.hybrid()

    async def close(self):
        stopped = await asyncio.gather(
            *(node.stop() for node in self.nodes), self.relay.stop(), return_exceptions=True
        )
        closed = await asyncio.gather(
            *(gate.close() for gate in self.gates), return_exceptions=True
        )
        require(all(result is None for result in stopped + closed), "lab shutdown incomplete")
        require(
            all(node.process is None for node in [*self.nodes, self.relay]),
            "a lab process was not reaped",
        )
        require(all(not g.clients for g in self.gates), "gate still active")
        require(all(g.server is None or not g.server.is_serving() for g in self.gates), "gate open")
        self.report["children_stopped"] = True
        require(all(g.errors == 0 for g in self.gates), "gate parsing failure")
        for kind, path in self.files.items():
            require(
                file_hash(path) == self.report["package"]["artifact_sha256"][kind],
                "staged artifact changed during test",
            )


async def execute(options, report):
    scenario = None
    root = None
    try:
        with tempfile.TemporaryDirectory(prefix="pp-live-acceptance-03-") as path:
            root = Path(path).resolve()
            files, report["package"] = stage(
                options.manifest,
                options.manifest_sha256,
                root,
                options.baseline,
                options.approved_commit,
                candidate=options.source_candidate,
            )
            with reserve_ports(9) as leases:
                scenario = Scenario(files, root, report, leases)
                try:
                    async with asyncio.timeout(600):
                        await scenario.run()
                        if options.source_candidate:
                            for node in scenario.nodes:
                                node.alive()
                                require(
                                    node.rows(
                                        "SELECT (SELECT count(*) FROM direct_wake_grants), "
                                        "(SELECT count(*) FROM direct_wake_projections)"
                                    )
                                    == [(0, 0)],
                                    "unexpected direct wake state",
                                )
                            report["direct_wake"] = {
                                "enabled": False,
                                "grants_across_both": 0,
                                "projections_across_both": 0,
                            }
                finally:
                    await scenario.close()
    finally:
        if root and not root.exists() and (scenario is None or report.get("children_stopped")):
            report["cleanup"] = "PASS"
    require(report["cleanup"] == "PASS", "lab cleanup not verified")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument(
        "--case",
        choices=("matrix", "lost-peer-ack", "lost-peer-ack-warm", "lost-server-ack", *CONTROLS),
        default="matrix",
        help="each invocation starts a fresh isolated pair",
    )
    cli.add_argument("--manifest", required=True, type=Path)
    cli.add_argument("--manifest-sha256", required=True, help="digest from the build owner")
    source = cli.add_mutually_exclusive_group()
    source.add_argument(
        "--baseline", action="store_true", help="rehearsal at the prescribed base only"
    )
    source.add_argument(
        "--source-candidate",
        action="store_true",
        help="isolated PP-QA04 build from the exact checkpoint, never release approval",
    )
    cli.add_argument(
        "--volatile-relay",
        action="store_true",
        help="test server routing only, never claim server disk persistence",
    )
    cli.add_argument(
        "--approved-commit", help="full GitHub commit from the RC owner, required for RC"
    )
    options = cli.parse_args()
    if options.case in CONTROLS and not options.source_candidate:
        cli.error("negative controls require --source-candidate")
    report = {
        "schema": 1,
        "case": options.case,
        "scope": "simulated-network-two-processes-one-machine",
        "relay_storage": "volatile" if options.volatile_relay else "durable",
        "started_utc": utc(),
        "checks": [],
        "probe_anomalies": [],
        "model_invoked": False,
        "two_machine": "NOT_RUN",
        "wake_wait_live": "NOT_RUN_NO_APPROVAL",
        "v2_recovery": "NOT_TESTED",
        "signed_recipient_receipt": "NOT_VERIFIED",
        "release_approval": "BLOCKED",
        "cleanup": "NOT_VERIFIED",
        "status": "FAIL",
    }
    try:
        asyncio.run(execute(options, report))
        report["status"] = "PASS"
    except Failure as err:
        report["failure"] = str(err)
    except Exception as err:
        # Never echo subprocess output, full envelopes, tokens or filesystem paths.
        import traceback

        trace = traceback.extract_tb(err.__traceback__)
        report["failure"] = type(err).__name__
        report["locations"] = [
            Path(t.filename).name + "#" + str(t.lineno)
            for t in trace
            if Path(t.filename).parent == Path(__file__).resolve().parent
        ]
    report["finished_utc"] = utc()
    if report["probe_anomalies"]:
        report["first_probe_reliability"] = "FAIL"
    elif sum("attempts" in x and isinstance(x["attempts"], dict) for x in report["checks"]) == (
        {"matrix": 4, "default-guards": 1}.get(options.case, 2)
    ):
        report["first_probe_reliability"] = "PASS"
    else:
        report["first_probe_reliability"] = "INCOMPLETE"
    print(json.dumps(report, ensure_ascii=True, indent=2))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
