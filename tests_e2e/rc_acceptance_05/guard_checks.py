"""QA05 negative controls. Only the two children of a fresh candidate lab."""

from __future__ import annotations

import asyncio
import json
import re
import secrets
import sqlite3
import struct
import tempfile
from contextlib import closing
from pathlib import Path

from gates import LOCAL, digest, tcp_packet
from lab import eventually, require
from source_gate import validate


def validate_lab(lab):
    package = lab.report["package"]
    validate(package["source"], full=True)
    root = lab.root
    require(
        package["kind"] == "source-candidate"
        and root.parent == Path(tempfile.gettempdir()).resolve()
        and root.name.startswith("pp-qa05-pair-")
        and re.fullmatch(r"pp05-[0-9a-f]{12}", lab.project)
        and len(lab.nodes) == 2,
        "negative controls require a disposable QA05 lab",
    )
    for idx, (name, node) in enumerate(zip("AB", lab.nodes, strict=True)):
        db = root / ("state-" + name) / "replica.db"
        require(
            db == node.db == db.resolve(strict=True)
            and db.is_file()
            and db.stat().st_nlink == 1
            and node.root == root
            and node.project == lab.project
            and node.name == name
            and node.peer == lab.ports[4 * idx + 1]
            and node.other is lab.nodes[1 - idx],
            "unrecognized fixture",
        )
        node.alive()
        node.check_pin()


def set_fault(lab, fault):
    """One B-only transaction. Never accept an external DB path, packet or SQL."""
    a, b = lab.nodes
    project = lab.project
    other = project + "-other"
    require(
        fault in {"rollback", "scope", "downgrade", "observer", "revoke", "revoked"},
        "invalid fault",
    )
    db = lab.root / "state-B" / "replica.db"
    require(db == b.db == db.resolve(strict=True) and db.stat().st_nlink == 1, "wrong fixture")
    with closing(sqlite3.connect(db.as_uri() + "?mode=rw", uri=True, timeout=3)) as conn, conn:
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("BEGIN IMMEDIATE")
        current = other if fault == "downgrade" else project
        role = "observer" if fault == "revoke" else "collaborator"
        rows = conn.execute(
            "SELECT project_id, fingerprint, pubkey, role, trust_state FROM peers"
        ).fetchall()
        require(
            len(rows) == 1
            and rows[0][:2] == (current, a.fp)
            and (a.fp, digest(rows[0][2])) == b.pin
            and rows[0][3:] == (role, "pinned"),
            "unexpected membership before fault",
        )
        if fault == "rollback":
            conn.execute(
                "CREATE TRIGGER qa04_abort BEFORE INSERT ON messages WHEN NEW.kind='board' "
                "BEGIN SELECT RAISE(ABORT, 'QA05 Board rollback'); END"
            )
            return
        if fault == "scope":
            conn.execute(
                "INSERT INTO projects(project_id,name,created_at,updated_at) VALUES(?,?,0,0)",
                (other, "QA05 alternate scope"),
            )
        new_state = {
            "scope": (other, "collaborator", "pinned"),
            "downgrade": (project, "observer", "pinned"),
            "observer": (project, "observer", "pinned"),
            "revoke": (project, "collaborator", "revoked"),
            "revoked": (project, "collaborator", "revoked"),
        }[fault]
        changed = conn.execute(
            "UPDATE peers SET project_id=?,role=?,trust_state=? "
            "WHERE project_id=? AND fingerprint=? AND role=? AND trust_state='pinned'",
            (*new_state, current, a.fp, role),
        )
        require(changed.rowcount == 1, "membership fault not installed")


def receipt_count(item):
    # Only count matching local commit records. No key material leaves SQLite.
    a, b = item["sender"], item["receiver"]
    return b.rows(
        "SELECT count(*) FROM local_device, json_each(local_device.v) AS proof "
        "WHERE local_device.k=? AND json_extract(proof.value,'$.durable_board_msg_id')=? "
        "AND json_extract(proof.value,'$.project_id')=?",
        ("inbound_commit.v1." + a.fp, item["id"], b.project),
    )[0][0]


async def event_counts(item):
    a, b = item["sender"], item["receiver"]
    counts = []
    for mentions in (False, True):
        result = await b.tool(
            "inbox",
            project_id=b.project,
            channel="general",
            kinds=["board.post"],
            since_seq=0,
            mentions_only=mentions,
        )
        counts.append(
            sum(e["author_fp"] == a.fp and e["body"] == item["text"] for e in result["events"])
        )
    return tuple(counts)


async def check_duplicate(lab, item, change, expected):
    """Return only an allowlisted outcome for this run's single local Board ID."""
    a, b = lab.nodes
    a.alive()
    b.alive()
    require(
        item is lab.messages[0] and item["sender"] is a and item["receiver"] is b,
        "unexpected message source",
    )
    ((packet,),) = a.rows(
        "SELECT frame_blob FROM outbox WHERE project_id=? AND peer_fp=? AND msg_id=?",
        (lab.project, b.fp, item["key"]),
    )
    frame = json.loads(packet)
    header = frame["header"]
    require(
        digest(packet) == item["digest"]
        and header["kind"] == "board"
        and header["sender"] == a.fp
        and header["recipient"] == b.fp
        and header["project_id"] == lab.project,
        "unexpected local Board envelope",
    )
    if change == "wrong project":
        header["project_id"] += "-other"
    elif change == "altered sequence":
        header["seq"] += 1
    else:
        require(change is None, "unknown test variant")
    if change:
        packet = json.dumps(frame, separators=(",", ":")).encode()
        require(digest(packet) != item["digest"], "control did not change the frame")

    async with asyncio.timeout(10):
        reader, writer = await asyncio.open_connection(LOCAL, b.peer)
        try:
            writer.write(struct.pack(">I", len(packet)) + packet)
            await writer.drain()
            result = json.loads((await tcp_packet(reader))[4:])
        finally:
            writer.close()
            await writer.wait_closed()

    if expected == "ok":
        require(
            result.get("ok") is True
            and result.get("code") in (None, "")
            and result.get("error") is None
            and result.get("by") == b.fp
            and type(result.get("written")) is int
            and result["written"] == 0,
            "committed repeat lacks authentic zero-write ACK",
        )
    else:
        require(result.get("ok") is False, "unexpected ACK for negative control")
        observed = result.get("code")
        if observed not in {
            "consent_required",
            "not_paired",
            "hash_mismatch",
            "peer_revoked",
            "rate_limited",
            "killed",
            "version_unsupported",
        }:
            observed = "other_rejection"
        require(observed == expected, "expected " + expected + ", observed " + observed)


async def durable_guards(lab, *, explicit_policy):
    # The deployed P2P-only TCP handler checks the project pin first. A new
    # pair without an explicit transport policy reaches the inner role check.
    if explicit_policy:
        await lab.change_mode("p2p-only")
    validate_lab(lab)
    a, b = lab.nodes
    item = await lab.post(a, "lab " + secrets.token_hex(4))
    await lab.delivered(item, "authorized Board delivery before controls", "direct")
    await lab.quiet()
    saved = a.outbox()[item["key"]]
    require(receipt_count(item) == 1, "no unique committed-frame proof")
    for label, change, fault, expected in (
        ("exact committed repeat", None, None, "ok"),
        ("wrong project header", "wrong project", None, "hash_mismatch"),
        ("altered replay", "altered sequence", None, "hash_mismatch"),
        ("unchanged repeat after invalid frames", None, None, "ok"),
        (
            "intact frame, durable project changed",
            None,
            "scope",
            "not_paired" if explicit_policy else "consent_required",
        ),
        ("intact frame, durable observer role", None, "downgrade", "consent_required"),
        (
            "intact frame, durable revocation",
            None,
            "revoke",
            "not_paired" if explicit_policy else "peer_revoked",
        ),
    ):
        if fault:
            set_fault(lab, fault)
        await check_duplicate(lab, item, change, expected)
        await asyncio.sleep(0.15)
        require(
            b.local_count(item["id"]) == 1 and receipt_count(item) == 1,
            "Board or commit proof count changed",
        )
        require(await event_counts(item) == (1, 1), "duplicate event or mention")
        require(a.outbox()[item["key"]] == saved, "sender ACK changed")
        a.check_pin()
        ((fp, key),) = b.rows("SELECT fingerprint, pubkey FROM peers")
        require((fp, digest(key)) == b.pin, "receiver pin changed")
        lab.record(
            label,
            exact_frame=not change,
            response=expected,
            ack=expected == "ok",
            board_exact_count=1,
            commit_records=1,
            mentions=1,
            sender_ack_unchanged=True,
            pins_unchanged=True,
        )


async def denied_new(lab, *, revoked):
    """Isolate each refusal, since a pending head can block later sends."""
    await lab.change_mode("p2p-only")
    validate_lab(lab)
    a, b = lab.nodes
    fault, code = ("revoked", "not_paired") if revoked else ("observer", "consent_required")
    set_fault(lab, fault)
    item = await lab.post(a, "lab " + secrets.token_hex(4))

    async def seen():
        direct, relay = lab.transfers(item)
        require(not relay, "unexpected alternate route")
        return direct

    await eventually(seen, "new message was not tested at receiver")
    await asyncio.sleep(0.5)
    direct = await seen()
    require(direct[0].reason == code, "wrong new frame response")
    require(all(t.status == 0 for t in direct), "unauthorized ACK")
    packet, _, ack = a.outbox()[item["key"]]
    require(packet == item["digest"] and ack is None, "rejection recorded as ACK")
    require(b.local_count(item["id"]) == receipt_count(item) == 0, "unauthorized row")
    require(await event_counts(item) == (0, 0), "unauthorized mention or event")
    a.check_pin()
    ((fp, key),) = b.rows("SELECT fingerprint, pubkey FROM peers")
    require((fp, digest(key)) == b.pin, "receiver pin changed")
    lab.record(
        "new Board denied by durable membership",
        state=fault,
        first_response=code,
        message_id_sha256=digest(item["id"].encode()),
        board_exact_count=0,
        sender_acked_at_present=False,
        commit_records=0,
        mentions=0,
        pins_unchanged=True,
    )


async def uncommitted(lab):
    await lab.change_mode("p2p-only")
    validate_lab(lab)
    a, b = lab.nodes
    set_fault(lab, "rollback")
    item = await lab.post(a, "lab " + secrets.token_hex(4))

    async def rejected_twice():
        direct, relay = lab.transfers(item)
        require(
            not relay and all(t.status == 0 and t.reason for t in direct),
            "unexpected ACK or relay fallback before commit",
        )
        return len(direct) >= 2

    await eventually(rejected_twice, "no observed rejection on automatic retry", budget_s=35)
    await asyncio.sleep(0.6)
    await rejected_twice()
    direct, _ = lab.transfers(item)
    require(
        all(t.reason == "hash_mismatch" for t in direct),
        "rollback did not produce the expected rejection",
    )
    packet, attempts, ack = a.outbox()[item["key"]]
    require(packet == item["digest"] and ack is None, "uncommitted frame marked delivered")
    require(b.local_count(item["id"]) == receipt_count(item) == 0, "failed Board insert has proof")
    require(await event_counts(item) == (0, 0), "uncommitted event or mention")
    for node in (a, b):
        node.check_pin()
    lab.record(
        "Board insert aborted, no success on same-frame automatic retry",
        message_id_sha256=digest(item["id"].encode()),
        frame_sha256=packet,
        peer_replies=[t.reason for t in direct[:8]],
        attempts=attempts,
        sender_acked_at_present=False,
        board_exact_count=0,
        commit_records=0,
        mentions=0,
        pins_unchanged=True,
    )
