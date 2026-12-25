"""Timed membership checks in fresh loopback processes with only synthetic signed records."""

from __future__ import annotations

import asyncio
import json
import secrets
import tempfile
import time
from pathlib import Path

from gates import digest
from guard_checks import receipt_count, event_counts
from lab import environment, eventually, file_hash, loopback, require, safe_code
from membership import DURATIONS, REQUIRED
from run import Scenario
from source_gate import validate

STATES = {
    "expired": "expired",
    "signed_revocation": "revoked_by_authority",
    "left": "left_by_subject",
    "clock_rollback": "clock_rollback",
}


class MembershipScenario(Scenario):
    def __init__(self, files, root, report, leases, fixture):
        super().__init__(files, root, report, leases)
        self.route, self.guard, self.helper, self.pin = fixture
        require((self.route, self.guard) in REQUIRED, "unexpected route or guard")
        self.worker = None
        self.public = None
        self.messages = []
        self.report.update(
            route=self.route, guard=self.guard, helper_sha256=self.pin, active_control=False
        )
        self.report["steps"] = []

    def step(self, label, **values):
        self.report["steps"].append({"phase": label, **values})

    async def exchange(self, command):
        require(
            command in {self.project, self.guard, "watermark-A", "watermark-B"},
            "unexpected lab action",
        )
        self.worker.stdin.write(command.encode("ascii") + b"\n")
        await self.worker.stdin.drain()
        data = await asyncio.wait_for(self.worker.stdout.readline(), 30)
        require(data and len(data) < 16384, "fixture unavailable")
        return json.loads(data)

    async def bootstrap(self):
        validate(self.report["package"]["source"], full=True)
        require(
            self.root.parent == Path(tempfile.gettempdir()).resolve()
            and self.root.name.startswith("pp-qa05-pair-")
            and all(not (self.root / ("state-" + n)).exists() for n in "AB")
            and self.helper.name == "membership-fixture"
            and not self.helper.is_symlink()
            and file_hash(self.helper) == self.pin,
            "fixture provenance",
        )
        self.worker = await asyncio.create_subprocess_exec(
            self.helper,
            cwd=self.root,
            env=dict(environment(self.root), QA05_FIXTURE="fresh-loopback"),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        self.public = await self.exchange(self.project)
        await self.setup()
        a, b = self.nodes
        require(
            a.fp == self.public["member"]["fingerprint"]
            and b.fp == self.public["authority"]["fingerprint"],
            "wrong disposable identities",
        )
        await self.change_mode("p2p-only" if self.route == "p2p" else "server-only")
        self.original_pins = {n.name: n.pin for n in self.nodes}
        for node in self.nodes:
            status, raw = await asyncio.to_thread(
                loopback,
                node.control,
                "/v1/members/authority",
                {"project_id": self.project, "authority": self.public["authority"]},
                node.token,
                28,
            )
            if status != 200:
                self.report["control_http_status"] = status
                self.report["authority_step"] = node.name
                self.report["authority_result"] = safe_code(json.loads(raw))
                require(False, "lab authority was not installed")
            response = json.loads(raw)
            require(
                response["ok"] and response["data"]["authority_fp"] == b.fp, "authority mismatch"
            )
        observed = []
        for i, (term, days, record) in enumerate(
            zip(DURATIONS, (15, 30, 365, None), self.public["grants"], strict=True), 1
        ):
            for node in self.nodes:
                await self.apply(node, record)
                row = await self.state(node, "active")
                exp = row["expires_at_ms"]
                require(
                    row["generation"] == i
                    and (
                        exp is None
                        if days is None
                        else exp - row["issued_at_ms"] == days * 86400000
                    ),
                    "term drift",
                )
            observed.append(term)
        self.step("grants", both_replicas=observed)
        for node in self.nodes:
            await self.apply(node, self.public["grants"][-1], repeat=True)
        item = await self.post(a, secrets.token_hex(16))
        await self.delivered(
            item, "active member control", "direct" if self.route == "p2p" else "server"
        )
        require(receipt_count(item) == 1, "expected control proof")
        self.control = item
        self.report["active_control"] = True
        await self.quiet()

    async def apply(self, node, record, repeat=False):
        reply = await node.api("/v1/members/record", {"record": record})
        require(
            reply["ok"] and reply["data"] == ("idempotent_replay" if repeat else "applied"),
            "unexpected signed membership result",
        )

    async def state(self, node, want):
        response = await node.api("/v1/members/list?project_id=" + self.project)
        require(response["ok"] and response["data"]["project_id"] == self.project, "wrong ledger")
        member = self.public["member"]
        rows = [
            r for r in response["data"]["memberships"] if r["subject_fp"] == member["fingerprint"]
        ]
        require(len(rows) == 1, "missing unique membership")
        row = rows[0]
        require(
            row["state"] == want
            and row["can_communicate"] is (want == "active")
            and row["timed_policy_enabled"] is True
            and row["subject_pubkey"] == member["signing_key"]
            and row["authority_pubkey"] == self.public["authority"]["signing_key"],
            "membership drift",
        )
        if want in ("left_by_subject", "revoked_by_authority"):
            require(
                row["generation"] == 5
                and row["project_wide_ejection"] is (want == "revoked_by_authority")
                and row["self_left"] is (want == "left_by_subject")
                and not row["local_revocation_only"],
                "wrong tombstone semantics",
            )
        if want == "expired":
            require(
                row["generation"] == 5 and row["expires_at_ms"] <= time.time_ns() // 1_000_000,
                "missing actual expiry boundary",
            )
        return row

    async def transition(self, node):
        want = STATES[self.guard]
        if self.guard == "clock_rollback":
            await node.stop()
            require(node.process is None, "clock fixture requires stopped replica")
            advanced = await self.exchange("watermark-" + node.name)
            require(advanced == {"advanced": True}, "watermark not advanced")
            await node.start()
        else:
            if self.guard == "expired" or not hasattr(self, "terminal"):
                self.terminal = (await self.exchange(self.guard))["record"]
            await self.apply(node, self.terminal)
            if self.guard == "expired":
                await self.state(node, "active")
                wait = (self.terminal["expires_at_ms"] - time.time_ns() // 1_000_000) / 1000
                require(0 < wait <= 3, "expected positive short lab lifetime")
                await asyncio.sleep(wait + 0.08)
        await self.state(node, want)
        self.step("policy", side=node.name, observed=want, can_communicate=False)

    def pins_and_history(self):
        for node in self.nodes:
            ((fp, key),) = node.rows(
                "select fingerprint,pubkey from peers where project_id=?", (self.project,)
            )
            require((fp, digest(key)) == self.original_pins[node.name], "public pin changed")
            require(node.local_count(self.control["id"]) == 1, "original history changed")
            require(
                node.rows("SELECT count(*) FROM direct_wake_projections") == [(0,)],
                "unexpected wake",
            )

    async def receiver_trial(self):
        # Only the receiver has learned the new policy. The still-authorized local
        # sender exercises the real configured route. No raw frame injection.
        a, b = self.nodes
        await self.transition(b)
        baseline = await b.counters()
        require((await self.state(a, "active"))["generation"] == 4, "sender already synchronized")
        item = await self.post(a, secrets.token_hex(16))
        self.denied = item

        async def refused():
            direct, relay = self.transfers(item)
            if self.route == "p2p":
                require(not relay, "unexpected relay fallback")
                return bool(direct)
            require(not direct, "unexpected direct connection")
            counts = await b.counters()
            return any(t.status == 200 for t in relay) and any(
                counts[k] > baseline[k] for k in ("permanent_rejected", "transient_deferred")
            )

        await eventually(refused, "no rejection on the selected route", budget_s=45)
        await asyncio.sleep(0.3)
        direct, relay = self.transfers(item)
        current = await b.counters()
        packet, _, ack = a.outbox()[item["key"]]
        direct_ack = any(t.status == 200 for t in direct)
        received = b.local_count(item["id"])
        commits = receipt_count(item)
        events, mentions = await event_counts(item)
        transport = any(t.status == 200 for t in relay)
        self.step(
            "inbound",
            id_sha256=digest(item["id"].encode()),
            direct_attempts=len(direct),
            peer_replies=[t.reason for t in direct[:5]],
            peer_ack=direct_ack,
            relay_accepted=transport,
            sender_transport_acked=ack is not None,
            recipient_rows=received,
            commit_rows=commits,
            events=events,
            mentions=mentions,
            rejection_delta={
                k: current[k] - baseline[k]
                for k in ("permanent_rejected", "transient_deferred", "recipient_board_persisted")
            },
        )
        require(
            received == commits == events == mentions == 0
            and packet == item["digest"]
            and not direct_ack,
            "recipient accepted unauthorized operation",
        )
        if self.route == "p2p":
            require(
                ack is None
                and all(
                    t.reason in {"consent_required", "peer_revoked", "not_paired"} for t in direct
                ),
                "direct denial mismatch",
            )
        else:
            require(
                transport
                and current["recipient_board_persisted"] == baseline["recipient_board_persisted"],
                "relay acceptance confused with persistence",
            )
        self.pins_and_history()
        self.report["inbound_denied"] = True

    async def sender_trial(self):
        a, b = self.nodes
        await self.transition(a)
        await self.state(b, STATES[self.guard])
        self.attempts = []
        live = await self.synced_check("synced_live")
        await self.reopen()
        self.report["restart_denied"] = True
        restarted = await self.synced_check("synced_restart")
        await self.reopen()
        durable = 0
        for phase, sender, receiver, marker, local, remote in self.attempts:
            after = matched_ids(sender, sender, receiver, marker)
            remote_after = matched_ids(receiver, sender, receiver, marker)
            self.step(
                "reopened",
                source_phase=phase,
                side=sender.name,
                same_local_ids=after == local,
                same_remote_ids=remote_after == remote,
                persisted_on_sender=len(after),
                persisted_on_recipient=len(remote_after),
            )
            require(after == local and remote_after == remote, "Board proof changed on reopen")
            durable += len(after) + len(remote_after)
        self.report["persisted_denied_rows"] = durable
        self.report["synced_live_clean"] = live
        self.report["synced_restart_clean"] = restarted
        self.report["pins_preserved"] = True
        self.report["denied_wake_projections"] = 0
        self.report["denied_inbound_rows_after_reopen"] = 0
        good = live and restarted and durable == 0
        require(good, "post-convergence sender guard did not fully reject")
        self.report["sender_denied"] = True
        self.report["observation"] = {
            "route": self.route,
            "guard": self.guard,
            "fresh_fixture": True,
            "authorized_control": True,
            "route_exercised": True,
            "denial_observed": True,
            "pin_unchanged": True,
            "sender_delivery_ack": False,
            "recipient_commit": False,
            "board_inserts": 0,
            "wakes": 0,
            "relay_transport_ack": self.route == "relay",
            "revocation_verified": self.guard == "signed_revocation",
            "rollback_guard_triggered": self.guard == "clock_rollback",
            "restart_still_blocked": True,
        }
        self.record(
            "membership refusal and persistence after synchronization",
            route=self.route,
            guard=self.guard,
        )

    async def reopen(self):
        a, b = self.nodes
        for node in (a, b):
            await node.stop()
        # Revocation and leave intentionally change trust_state. Retain the full
        # public key snapshot and check it separately after reopening.
        for node in (a, b):
            node.pin = None
            await node.start()
            await self.state(node, STATES[self.guard])
        self.pins_and_history()
        require(
            b.local_count(self.denied["id"]) == receipt_count(self.denied) == 0,
            "unauthorized message appeared after restart",
        )

    async def synced_check(self, phase):
        a, b = self.nodes
        good = True
        for sender, receiver in ((a, b), (b, a)):
            marker = secrets.token_hex(16)
            require(
                not matched_ids(sender, sender, receiver, marker)
                and not matched_ids(receiver, sender, receiver, marker),
                "duplicate lab marker",
            )
            floor_before = seq_floor(sender)
            before = sender.outbox()
            counts = [board_count(n) for n in (sender, receiver)]
            before_direct = len(receiver.incoming.transfers)
            before_relay = len(sender.server.transfers)
            status, encoded = await asyncio.to_thread(
                loopback,
                sender.control,
                "/mcp",
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "peerpact_board_post",
                        "arguments": {
                            "project_id": self.project,
                            "channel": "general",
                            "to": receiver.fp,
                            "text": marker,
                            "mentions": ["@" + receiver.fp],
                        },
                    },
                },
                sender.token,
            )
            require(status == 200, "missing MCP control response")
            answer = json.loads(encoded)
            result = json.loads(answer["result"]["content"][0]["text"])
            await asyncio.sleep(0.4)
            after = sender.outbox()
            created = [after[k] for k in after.keys() - before.keys()]
            added = [board_count(n) - counts[i] for i, n in enumerate((sender, receiver))]
            sent = [x for x in created if x[2] is not None]
            transfers = (
                receiver.incoming.transfers[before_direct:] + sender.server.transfers[before_relay:]
            )
            hit = any(t.digest == r[0] for t in transfers for r in created)
            refused = result.get("ok") is False
            code = safe_code(result) if refused else "accepted"
            local = matched_ids(sender, sender, receiver, marker)
            remote = matched_ids(receiver, sender, receiver, marker)
            delta = seq_floor(sender) - floor_before
            self.attempts.append((phase, sender, receiver, marker, local, remote))
            ok = (
                refused
                and code in {"not_paired", "peer_revoked", "consent_required"}
                and delta == 0
                and not any(added)
                and not local
                and not remote
                and not sent
                and not hit
                and not created
            )
            good = good and ok
            self.step(
                phase,
                side=sender.name,
                result=code,
                denied=refused,
                local_rows=added[0],
                recipient_rows=added[1],
                new_outbox_rows=len(created),
                exact_local_ids=local,
                exact_remote_ids=remote,
                sequence_delta=delta,
                new_transport_acks=len(sent),
                new_frame_on_link=hit,
                clean_denial=ok,
            )
        self.pins_and_history()
        return good

    async def run(self):
        await self.bootstrap()
        await self.receiver_trial()
        await self.sender_trial()

    async def close(self):
        try:
            if self.worker:
                if self.worker.returncode is None:
                    self.worker.stdin.close()
                    try:
                        await asyncio.wait_for(self.worker.wait(), 8)
                    except TimeoutError:
                        self.worker.kill()
                        await self.worker.wait()
                self.report["fixture_exit"] = self.worker.returncode
                require(
                    self.worker.returncode == 0 and file_hash(self.helper) == self.pin,
                    "fixture shutdown failed",
                )
        finally:
            await super().close()


def board_count(node):
    return node.rows(
        "select count(*) from messages where project_id=? and kind='board'", (node.project,)
    )[0][0]


def matched_ids(node, sender, receiver, marker):
    # Exact synthetic marker, peer pair, scope and channel. Return only ID digests.
    rows = node.rows(
        "SELECT msg_id FROM messages WHERE project_id=? AND channel_id=? "
        "AND author_fp=? AND kind='board' AND json_extract(body_json,'$.text')=? "
        "AND json_extract(body_json,'$.to_fp')=? ORDER BY msg_id",
        (node.project, node.project + ":general", sender.fp, marker, receiver.fp),
    )
    return [digest(row[0].encode()) for row in rows]


def seq_floor(node):
    rows = node.rows(
        "SELECT CAST(v AS INTEGER) FROM local_device WHERE k=?",
        ("seq." + node.project + "." + node.project + ":general",),
    )
    return rows[0][0] if rows else 0
