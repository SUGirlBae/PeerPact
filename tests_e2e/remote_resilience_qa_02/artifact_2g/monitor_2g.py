#!/usr/bin/env python3
"""Windowed attach/monitor/finalize helper for QA02-M4 2048 MiB live endurance run.

Used when the outer command wrapper enforces a per-command wall-clock limit shorter
than the ~75-minute 2 GiB transfer while the detached `peerpact-node` daemons keep
running cleanly in their own session. Operates in bounded `--max-window-s` windows
(default 480s), persists progress/state inside `<run_dir>/monitor_state.json`,
performs the single 60% receiver SIGKILL + restart with exact same state/identity/pin,
and finalizes full SHA-256 + standalone Rust BLAKE3 + SQLite receipt verification
plus complete cleanup on completion or watchdog trip.

Never prints or writes bearer tokens, control tokens, private keys, signing_keys,
host keys, tunnel hosts, or operator-private home paths to evidence.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import signal
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import run_artifact_2g as qa  # noqa: E402


def _read_json_safe(path: Path) -> dict[str, Any] | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _read_transfer_record(data_dir: Path, transfer_id: str) -> dict[str, Any] | None:
    rec_path = data_dir / "artifact-transfer-v1" / f"{transfer_id}.json"
    data = _read_json_safe(rec_path)
    if data is None:
        return None
    # Strip peer key material immediately so it can never enter logs or state.
    return {
        "id": data.get("offer", {}).get("id"),
        "hash": data.get("offer", {}).get("hash"),
        "size": data.get("offer", {}).get("size"),
        "state": data.get("state"),
        "next": int(data.get("next", 0)),
        "requested": data.get("requested"),
        "retries": int(data.get("retries", 0)),
        "incoming": bool(data.get("incoming", False)),
        "auto": bool(data.get("auto", False)),
    }


def _stop_pid_graceful(pid: int | None, timeout_s: float = 10.0) -> None:
    if pid is None or pid <= 0 or not qa.pid_alive(pid):
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if not qa.pid_alive(pid):
            return
        time.sleep(0.1)
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and qa.pid_alive(pid):
        time.sleep(0.1)


def _kill_pid_hard(pid: int | None) -> None:
    if pid is None or pid <= 0 or not qa.pid_alive(pid):
        return
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        return
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline and qa.pid_alive(pid):
        time.sleep(0.05)


def _read_project_mode_ro(db_path: Path, project_id: str) -> str | None:
    key = f"project_transport_policy.v1.{project_id}"
    with closing(qa.ro_sqlite_connect(db_path)) as conn:
        row = conn.execute("SELECT v FROM local_device WHERE k = ?", (key,)).fetchone()
        if not row:
            return None
        try:
            obj = json.loads(row[0])
            return obj.get("deployment", {}).get("mode") or obj.get("mode")
        except ValueError:
            return None


def _finalize_and_cleanup(
    args: argparse.Namespace,
    state: dict[str, Any],
    worktree: Path,
    run_dir: Path,
    evidence_dir: Path,
    status: str,
    error_msg: str | None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    secret_values: tuple[str, ...] = ()
    tok_file = run_dir / "b_restart.token"
    if tok_file.is_file():
        tok = tok_file.read_text(encoding="utf-8").strip()
        if tok:
            secret_values = (tok,)

    for pid in (state.get("node_a_pid"), state.get("node_b_pid_initial"), state.get("node_b_pid")):
        _stop_pid_graceful(pid)

    node_bin = worktree / "target" / "release" / "peerpact-node"
    relay_bin = worktree / "target" / "release" / "peerpact-relay"
    node_before = state["binaries_before"]["peerpact_node"]
    relay_before = state["binaries_before"]["peerpact_relay"]
    binaries_unchanged = False
    binaries_after: dict[str, Any] = {}
    try:
        binaries_after = {
            "peerpact_node": qa.verify_binary_unchanged(node_before, node_bin),
            "peerpact_relay": qa.verify_binary_unchanged(relay_before, relay_bin),
        }
        binaries_unchanged = True
    except Exception as exc:
        status = "FAIL"
        error_msg = error_msg or qa.redact_text(str(exc), secret_values)

    log_lines: list[str] = []
    for label_p, lp in (
        ("node_a", run_dir / "node-a" / "node_a.log"),
        ("node_b", run_dir / "node-b" / "node_b.log"),
    ):
        if lp.is_file():
            try:
                tail = lp.read_text(encoding="utf-8", errors="replace").splitlines()[-50:]
                log_lines.append(f"=== {label_p} (last {len(tail)} lines) ===")
                log_lines.extend(qa.redact_text(line, secret_values) for line in tail)
            except OSError:
                pass

    tracked_pids = sorted({int(p) for p in state.get("all_pids", []) if p})
    leftover = [p for p in tracked_pids if qa.pid_alive(p)]
    scratch_removed = False
    if run_dir.exists():
        shutil.rmtree(run_dir, ignore_errors=False)
        scratch_removed = not run_dir.exists()

    report: dict[str, Any] = {
        "schema": "pp-remote-qa-02.artifact-2g.v1",
        "kind": "test-only",
        "test_only": True,
        "release_approval": "BLOCKED",
        "source_commit": qa.SOURCE_COMMIT,
        "source_tree": qa.SOURCE_TREE,
        "worktree_head_at_attach": state.get("worktree_head"),
        "label": args.label,
        "started_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(args.start_epoch)),
        "finished_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scope": "single_host_loopback_synthetic_2gib_d665383a",
        "monitor_note": (
            "Initial run_artifact_2g.py wrapper exited at ~600s due to remote cmdlauncher per-command limit "
            "while detached peerpact-node daemons continued uninterrupted; monitor_2g.py attached read-only "
            "in bounded 480s windows, performed the single 60% receiver SIGKILL+restart with identical state/"
            "identity/pin, and ran final materialize/BLAKE3/SHA-256/SQLite verification and cleanup."
        ),
        "not_covered": [
            "multi_machine_wan",
            "public_relay",
            "real_ai_model_calls",
            "windows_acl_dpapi",
            "tcp_nodelay_patch_c2a3eaab",
        ],
        "config": {
            "size_bytes": qa.TWO_GIB_BYTES,
            "total_chunks_expected": qa.TWO_GIB_CHUNKS,
            "chunk_bytes": qa.CHUNK_BYTES,
            "transport": "direct",
            "interrupt_fraction": args.interrupt_fraction,
            "interrupt_target_chunks": int(qa.TWO_GIB_CHUNKS * args.interrupt_fraction),
            "min_free_gib_hard": args.min_free_gib,
            "max_rss_gib_hard": args.max_rss_gib,
            "wall_timeout_s": args.wall_timeout_s,
            "probe_interval_s": 0,
            "peer_bytes_per_second_cap": qa.PEER_BYTES_PER_SECOND,
            "node_bytes_per_second_cap": qa.NODE_BYTES_PER_SECOND,
            "receiver_pull_sleep_ms": qa.RECEIVER_PULL_SLEEP_MS,
            "theoretical_sleep_ceiling_mib_s": round(qa.THEORETICAL_SLEEP_CEILING_MIB_S, 4),
            "project_id": qa.DEFAULT_PROJECT_ID,
        },
        "binaries_before": state["binaries_before"],
        "binaries_after": binaries_after,
        "binaries_unchanged": binaries_unchanged,
        "blake3_helper": state.get("blake3_helper"),
        "pairing": state.get("pairing"),
        "payload_generation": state.get("payload_generation"),
        "interrupt": state.get("interrupt"),
        "progress_samples": state.get("progress_samples", []),
        "status": status,
        "cleanup": {
            "children_spawned": len(tracked_pids),
            "children_stopped": len(leftover) == 0,
            "leftover_pids": leftover,
            "scratch_removed": scratch_removed,
            "final_free_disk_gib": round(qa.free_disk_gib(run_dir.parent), 3),
        },
    }
    if error_msg:
        report["error"] = qa.redact_text(error_msg, secret_values)
    if extra:
        report.update(extra)

    redacted = qa.redact_value(report, secret_values)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    (evidence_dir / f"{args.label}.json").write_text(
        json.dumps(redacted, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (evidence_dir / f"{args.label}.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    return redacted


def _init_state(args: argparse.Namespace, worktree: Path, run_dir: Path) -> dict[str, Any]:
    state_path = run_dir / "monitor_state.json"
    if state_path.is_file():
        loaded = json.loads(state_path.read_text(encoding="utf-8"))
        return loaded

    commit_info = qa.verify_worktree_commit(worktree)
    node_bin = worktree / "target" / "release" / "peerpact-node"
    relay_bin = worktree / "target" / "release" / "peerpact-relay"
    node_a_dir = run_dir / "node-a"
    node_b_dir = run_dir / "node-b"
    src_path = run_dir / "ws-a" / "payload-2g.bin"
    helper_bin = run_dir / "helper" / "b3sum_qa02"

    rec_a = _read_transfer_record(node_a_dir, args.transfer_id)
    rec_b = _read_transfer_record(node_b_dir, args.transfer_id)
    qa.require(rec_a is not None and rec_b is not None, "transfer JSON records missing")
    offer_hash = str(rec_b["hash"])
    qa.require(offer_hash == rec_a["hash"], "offer hash mismatch between node A and node B")

    src_sha256, src_size = qa.sha256_file(src_path)
    qa.require(src_size == qa.TWO_GIB_BYTES, f"unexpected source size {src_size}")
    src_b3: str | None = None
    src_b3_s: float | None = None
    helper_info: dict[str, Any]
    if helper_bin.is_file():
        src_b3, b3_len, elapsed = qa.run_blake3_helper(str(helper_bin), src_path)
        qa.require(b3_len == qa.TWO_GIB_BYTES, f"helper source length mismatch {b3_len}")
        qa.require(src_b3 == offer_hash, "source standalone BLAKE3 mismatch vs offer.hash")
        src_b3_s = round(elapsed, 4)
        helper_info = {
            "available": True,
            "mode": "standalone_pure_rust_blake3",
            "self_test_vectors": ["empty", "1025B_mod251", "102400B_mod251"],
            "fallback_reason": None,
        }
    else:
        helper_info = {
            "available": False,
            "mode": None,
            "fallback_reason": "helper binary absent",
        }

    mode_a = _read_project_mode_ro(node_a_dir / "replica.db", qa.DEFAULT_PROJECT_ID)
    mode_b = _read_project_mode_ro(node_b_dir / "replica.db", qa.DEFAULT_PROJECT_ID)

    state: dict[str, Any] = {
        "worktree_head": commit_info["worktree_head"],
        "binaries_before": {
            "peerpact_node": qa.binary_fingerprint(node_bin),
            "peerpact_relay": qa.binary_fingerprint(relay_bin),
        },
        "node_a_pid": args.node_a_pid,
        "node_b_pid_initial": args.node_b_pid,
        "node_b_pid": args.node_b_pid,
        "all_pids": [args.node_a_pid, args.node_b_pid],
        "transfer_id": args.transfer_id,
        "offer_hash": offer_hash,
        "offer_elapsed_s_est": round(args.transfer_start_epoch - args.payload_done_epoch, 2),
        "blake3_helper": helper_info,
        "pairing": {
            "node_a_fp": args.fp_a,
            "node_b_fp": args.fp_b,
            "mode_a": mode_a or "p2p_only",
            "mode_b": mode_b or "p2p_only",
        },
        "payload_generation": {
            "size_bytes": src_size,
            "sha256": src_sha256,
            "blake3_helper_elapsed_s": src_b3_s,
            "source_blake3_helper": src_b3,
        },
        "interrupted": False,
        "interrupt": None,
        "t_kill_epoch": None,
        "t_resume_epoch": None,
        "last_sample_epoch": args.transfer_start_epoch,
        "last_sample_chunks": 0,
        "min_free_gib": qa.free_disk_gib(run_dir.parent),
        "peak_scratch_bytes": qa.dir_size_bytes(run_dir),
        "peak_hwm_a_kib": 0,
        "peak_hwm_b_kib": 0,
        "progress_samples": [],
    }
    _write_json_atomic(state_path, state)
    return state


def run_window(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    worktree = Path(args.worktree).resolve()
    run_dir = Path(args.run_dir).resolve()
    evidence_dir = Path(args.evidence_dir).resolve()
    qa.check_safe_path(run_dir)
    qa.check_safe_path(evidence_dir)
    qa.require(run_dir.is_dir(), f"run_dir missing: {run_dir}")

    state_path = run_dir / "monitor_state.json"
    state = _init_state(args, worktree, run_dir)
    node_a_dir = run_dir / "node-a"
    node_b_dir = run_dir / "node-b"
    transfer_id = state["transfer_id"]
    offer_hash = state["offer_hash"]
    interrupt_target = int(qa.TWO_GIB_CHUNKS * args.interrupt_fraction)
    max_rss_kib = int(args.max_rss_gib * 1024 * 1024)
    window_deadline = time.monotonic() + args.max_window_s
    node_bin = worktree / "target" / "release" / "peerpact-node"

    def update_watchdogs() -> tuple[float, int, tuple[int | None, int | None], tuple[int | None, int | None]]:
        fg = qa.free_disk_gib(run_dir.parent)
        state["min_free_gib"] = min(float(state["min_free_gib"]), fg)
        sz = qa.dir_size_bytes(run_dir)
        state["peak_scratch_bytes"] = max(int(state["peak_scratch_bytes"]), sz)
        ra = qa.sample_pid_rss_kib(int(state["node_a_pid"]))
        rb = qa.sample_pid_rss_kib(int(state["node_b_pid"]))
        if ra[1] is not None:
            state["peak_hwm_a_kib"] = max(int(state["peak_hwm_a_kib"]), ra[1])
        if rb[1] is not None:
            state["peak_hwm_b_kib"] = max(int(state["peak_hwm_b_kib"]), rb[1])
        qa.require(fg >= args.min_free_gib, f"free disk {fg:.2f} GiB < {args.min_free_gib:.2f} GiB")
        qa.require(int(state["peak_hwm_a_kib"]) < max_rss_kib, f"node_a RSS HWM {state['peak_hwm_a_kib']} KiB >= cap")
        qa.require(int(state["peak_hwm_b_kib"]) < max_rss_kib, f"node_b RSS HWM {state['peak_hwm_b_kib']} KiB >= cap")
        elapsed_total = time.time() - args.start_epoch
        qa.require(elapsed_total <= args.wall_timeout_s, f"wall-clock {elapsed_total:.1f}s > {args.wall_timeout_s:.1f}s")
        return fg, sz, ra, rb

    def record_sample(phase: str, cur_chunks: int, fg: float, sz: int, ra: Any, rb: Any) -> None:
        now_e = time.time()
        elapsed_xfer = now_e - args.transfer_start_epoch
        prev_elapsed = float(state["last_sample_epoch"]) - args.transfer_start_epoch
        sample = qa.compute_progress_sample(
            phase,
            elapsed_xfer,
            cur_chunks,
            prev_elapsed,
            int(state["last_sample_chunks"]),
            ra[0],
            rb[0],
            ra[1],
            rb[1],
            fg,
            sz,
            qa.file_size_or_zero(node_a_dir / "replica.db"),
            qa.file_size_or_zero(node_a_dir / "replica.db-wal"),
            qa.file_size_or_zero(node_b_dir / "replica.db"),
            qa.file_size_or_zero(node_b_dir / "replica.db-wal"),
        )
        state["progress_samples"].append(sample)
        state["last_sample_epoch"] = now_e
        state["last_sample_chunks"] = cur_chunks

    try:
        while True:
            fg, sz, ra, rb = update_watchdogs()
            qa.require(qa.pid_alive(int(state["node_a_pid"])), "node_a process died unexpectedly")
            qa.require(qa.pid_alive(int(state["node_b_pid"])), "node_b process died unexpectedly")

            rec_a = _read_transfer_record(node_a_dir, transfer_id)
            rec_b = _read_transfer_record(node_b_dir, transfer_id)
            qa.require(rec_a is not None and rec_b is not None, "transfer record unreadable")
            cur_chunks = int(rec_b["next"])
            now_e = time.time()

            if now_e - float(state["last_sample_epoch"]) >= args.progress_sample_interval_s:
                phase = "post_restart" if state["interrupted"] else "pre_interrupt"
                record_sample(phase, cur_chunks, fg, sz, ra, rb)
                _write_json_atomic(state_path, state)

            # Perform the single 60% receiver SIGKILL + restart.
            if not state["interrupted"] and cur_chunks >= interrupt_target:
                pre_interrupt_elapsed = now_e - args.transfer_start_epoch
                record_sample("pre_interrupt_final", cur_chunks, fg, sz, ra, rb)
                qa.require(rec_b["state"] == "receiving", f"expected receiving at interrupt, got {rec_b['state']}")
                qa.require(cur_chunks < qa.TWO_GIB_CHUNKS, "completed before interrupt could fire")

                t_kill = time.time()
                _kill_pid_hard(int(state["node_b_pid"]))

                b_part = node_b_dir / "artifact-transfer-v1" / f"{transfer_id}.part"
                a_part = node_a_dir / "artifact-transfer-v1" / f"{transfer_id}.part"
                qa.require(b_part.is_file(), "receiver .part file missing after interrupt")
                qa.require(a_part.is_file(), "sender staging .part file missing while incomplete")
                b_part_bytes = b_part.stat().st_size
                rec_b_disk = _read_transfer_record(node_b_dir, transfer_id)
                qa.require(rec_b_disk is not None and rec_b_disk["state"] == "receiving", "persisted state not receiving")
                persisted_chunks = int(rec_b_disk["next"])
                qa.require(persisted_chunks >= interrupt_target, f"persisted chunks {persisted_chunks} < {interrupt_target}")

                # Restart node-b with exact same data_dir/identity/pin/ports and fresh ephemeral control token.
                tok_b = secrets.token_hex(32)
                tok_file = run_dir / "b_restart.token"
                tok_file.write_text(tok_b, encoding="utf-8")
                os.chmod(tok_file, 0o600)

                node_b = qa.NodeProc(
                    name="node_b",
                    binary=node_bin,
                    data_dir=node_b_dir,
                    workspace_dir=run_dir / "ws-b",
                    mcp_port=args.b_mcp_port,
                    peer_port=args.b_peer_port,
                    metrics_port=args.b_metrics_port,
                    ingress_port=args.b_ingress_port,
                    control_token=tok_b,
                    probe_interval_s=0,
                )
                node_b.fp = args.fp_b
                node_b.start()
                t_resume = time.time()
                new_pid = node_b.all_pids[-1]
                st_after = node_b.call_tool(
                    "peerpact_artifact_transfer",
                    {"action": "status", "project_id": qa.DEFAULT_PROJECT_ID, "id": transfer_id},
                )
                qa.require(int(st_after["received_chunks"]) == persisted_chunks, "cursor drifted on restart")

                state["interrupted"] = True
                state["node_b_pid"] = new_pid
                state["all_pids"].append(new_pid)
                state["t_kill_epoch"] = t_kill
                state["t_resume_epoch"] = t_resume
                state["pre_interrupt_elapsed_s"] = round(pre_interrupt_elapsed, 4)
                state["interrupt"] = {
                    "target_chunks": interrupt_target,
                    "observed_chunks_pre_kill": cur_chunks,
                    "persisted_chunks_on_disk": persisted_chunks,
                    "receiver_part_bytes_at_interrupt": b_part_bytes,
                    "sender_part_existed_at_interrupt": True,
                    "receiver_cursor_after_restart": int(st_after["received_chunks"]),
                    "post_restart_chunks_remaining": qa.TWO_GIB_CHUNKS - persisted_chunks,
                }
                state["last_sample_epoch"] = t_resume
                state["last_sample_chunks"] = persisted_chunks
                _write_json_atomic(state_path, state)
                continue

            # Check completion on BOTH A and B.
            if state["interrupted"] and rec_a["state"] == "complete" and rec_b["state"] == "complete":
                t_complete = time.time()
                record_sample("complete", cur_chunks, fg, sz, ra, rb)

                tok_b = (run_dir / "b_restart.token").read_text(encoding="utf-8").strip()
                node_b = qa.NodeProc(
                    name="node_b",
                    binary=node_bin,
                    data_dir=node_b_dir,
                    workspace_dir=run_dir / "ws-b",
                    mcp_port=args.b_mcp_port,
                    peer_port=args.b_peer_port,
                    metrics_port=args.b_metrics_port,
                    ingress_port=args.b_ingress_port,
                    control_token=tok_b,
                    probe_interval_s=0,
                )
                node_b.fp = args.fp_b
                # Attach proc handle without spawning.
                t_mat = time.monotonic()
                node_b.call_tool(
                    "peerpact_artifact_transfer",
                    {
                        "action": "materialize",
                        "project_id": qa.DEFAULT_PROJECT_ID,
                        "id": transfer_id,
                        "rel_path": "received-2g.bin",
                    },
                    timeout_s=900.0,
                )
                mat_elapsed_s = time.monotonic() - t_mat

                sb_final = node_b.call_tool(
                    "peerpact_artifact_transfer",
                    {"action": "status", "project_id": qa.DEFAULT_PROJECT_ID, "id": transfer_id},
                )
                dest_path = run_dir / "ws-b" / "received-2g.bin"
                src_path = run_dir / "ws-a" / "payload-2g.bin"
                qa.require(dest_path.is_file(), "materialized file missing")
                mat_sha256, mat_size = qa.sha256_file(dest_path)
                qa.require(mat_size == qa.TWO_GIB_BYTES, f"materialized size mismatch {mat_size}")
                qa.require(mat_sha256 == state["payload_generation"]["sha256"], "materialized SHA-256 mismatch")

                helper_bin = run_dir / "helper" / "b3sum_qa02"
                mat_b3: str | None = None
                mat_b3_s: float | None = None
                if helper_bin.is_file():
                    mat_b3, mat_b3_len, elapsed_b3 = qa.run_blake3_helper(str(helper_bin), dest_path)
                    qa.require(mat_b3_len == qa.TWO_GIB_BYTES, f"helper materialized len mismatch {mat_b3_len}")
                    qa.require(mat_b3 == offer_hash, "materialized standalone BLAKE3 mismatch vs offer.hash")
                    mat_b3_s = round(elapsed_b3, 4)
                    b3_mode = "independent_rust_blake3_helper_and_node_cross_check"
                else:
                    b3_mode = "node_hash_cross_check_plus_independent_sha256"

                a_part_after = (node_a_dir / "artifact-transfer-v1" / f"{transfer_id}.part").exists()
                b_part_after = (node_b_dir / "artifact-transfer-v1" / f"{transfer_id}.part").exists()
                qa.require(not a_part_after, "sender .part not cleaned up")
                qa.require(not b_part_after, "receiver .part not cleaned up")
                qa.require(src_path.is_file() and src_path.stat().st_size == qa.TWO_GIB_BYTES, "source altered")

                conn_b = node_b.connection_report(qa.DEFAULT_PROJECT_ID)
                path_b = next(
                    (p.get("transport_path") for p in conn_b.get("peers", []) if p.get("fingerprint") == args.fp_a),
                    None,
                )

                # Refresh disk/scratch/RSS peak right after materialize before stopping.
                update_watchdogs()
                _stop_pid_graceful(int(state["node_a_pid"]))
                _stop_pid_graceful(int(state["node_b_pid"]))

                db_a = qa.inspect_node_db(node_a_dir / "replica.db", qa.DEFAULT_PROJECT_ID, args.fp_b, offer_hash)
                db_b = qa.inspect_node_db(node_b_dir / "replica.db", qa.DEFAULT_PROJECT_ID, args.fp_a, offer_hash)

                qa.require(db_a["receipts"]["within_cap_256"], "sender receipts exceeded 256 cap")
                qa.require(db_b["receipts"]["within_cap_256"], "receiver receipts exceeded 256 cap")
                qa.require(
                    len(db_b["artifact_blobs_matching"]) == 1 and db_b["artifact_blobs_matching"][0]["complete"] == 1,
                    f"receiver artifact_blobs unexpected: {db_b['artifact_blobs_matching']}",
                )
                qa.require(db_b["artifact_blobs_matching"][0]["hash"] == offer_hash, "DB blob hash mismatch")
                qa.require(sb_final.get("hash") == offer_hash and rec_a["hash"] == offer_hash, "status hash mismatch")
                qa.require(db_a["duplicate_messages_count"] == 0 and db_b["duplicate_messages_count"] == 0, "duplicate messages")
                qa.require(db_a["outbox_pending"] == 0 and db_b["outbox_pending"] == 0, "stuck outbox rows")

                downtime_s = float(state["t_resume_epoch"]) - float(state["t_kill_epoch"])
                total_xfer_s = t_complete - args.transfer_start_epoch
                active_s = max(0.001, total_xfer_s - downtime_s)
                pre_s = float(state["pre_interrupt_elapsed_s"])
                pre_chunks = int(state["interrupt"]["observed_chunks_pre_kill"])
                post_chunks = int(state["interrupt"]["post_restart_chunks_remaining"])
                recovery_s = t_complete - float(state["t_resume_epoch"])
                mib = qa.TWO_GIB_BYTES / (1024 * 1024)
                eff_mib_s = mib / active_s
                pre_mib_s = ((pre_chunks * qa.CHUNK_BYTES) / (1024 * 1024)) / max(0.001, pre_s)
                peer_cap_mib_s = qa.PEER_BYTES_PER_SECOND / (1024 * 1024)
                offer_s = float(state["offer_elapsed_s_est"])

                extra = {
                    "integrity": {
                        "source_sha256": state["payload_generation"]["sha256"],
                        "materialized_sha256": mat_sha256,
                        "sha256_match": mat_sha256 == state["payload_generation"]["sha256"],
                        "blake3_verification_mode": b3_mode,
                        "source_blake3_helper": state["payload_generation"].get("source_blake3_helper"),
                        "materialized_blake3_helper": mat_b3,
                        "materialized_blake3_helper_elapsed_s": mat_b3_s,
                        "offer_hash": offer_hash,
                        "receiver_status_hash": sb_final.get("hash"),
                        "artifact_blob_hash": db_b["artifact_blobs_matching"][0]["hash"],
                        "size_bytes_match": mat_size == qa.TWO_GIB_BYTES,
                        "sender_part_cleaned": not a_part_after,
                        "receiver_part_cleaned": not b_part_after,
                        "duplicate_messages_a": db_a["duplicate_messages_count"],
                        "duplicate_messages_b": db_b["duplicate_messages_count"],
                        "outbox_pending_a": db_a["outbox_pending"],
                        "outbox_pending_b": db_b["outbox_pending"],
                        "artifact_blobs_complete_count_b": len(db_b["artifact_blobs_matching"]),
                    },
                    "transport": {
                        "configured_transport": "direct",
                        "observed_path_a": "direct_tcp (inferred from p2p_only mode; old token lost on wrapper recycle)"
                        if state["pairing"]["mode_a"] == "p2p_only"
                        else state["pairing"]["mode_a"],
                        "observed_path_b": path_b,
                    },
                    "performance": {
                        "offer_elapsed_s": round(offer_s, 2),
                        "offer_rate_mib_per_s": round(mib / max(0.001, offer_s), 4),
                        "pre_interrupt_elapsed_s": round(pre_s, 2),
                        "pre_interrupt_mib_per_s": round(pre_mib_s, 4),
                        "pre_interrupt_avg_ms_per_chunk": round((pre_s / max(1, pre_chunks)) * 1000.0, 3),
                        "interrupt_downtime_s": round(downtime_s, 3),
                        "recovery_elapsed_s": round(recovery_s, 2),
                        "post_restart_avg_ms_per_chunk": round((recovery_s / max(1, post_chunks)) * 1000.0, 3),
                        "total_transfer_elapsed_s": round(total_xfer_s, 2),
                        "total_transfer_minutes": round(total_xfer_s / 60.0, 2),
                        "active_transfer_elapsed_s": round(active_s, 2),
                        "materialize_elapsed_s": round(mat_elapsed_s, 4),
                        "materialize_rate_mib_per_s": round(mib / max(0.001, mat_elapsed_s), 4),
                        "effective_mib_per_s": round(eff_mib_s, 4),
                        "avg_ms_per_chunk": round((active_s / qa.TWO_GIB_CHUNKS) * 1000.0, 3),
                        "pct_of_peer_cap_8mib_s": round((eff_mib_s / peer_cap_mib_s) * 100.0, 2),
                        "pct_of_20ms_sleep_ceiling": round((eff_mib_s / qa.THEORETICAL_SLEEP_CEILING_MIB_S) * 100.0, 2),
                        "peak_rss_hwm_kib": {
                            "node_a": state["peak_hwm_a_kib"],
                            "node_b": state["peak_hwm_b_kib"],
                        },
                        "peak_scratch_bytes": state["peak_scratch_bytes"],
                        "peak_scratch_gib": round(int(state["peak_scratch_bytes"]) / (1024**3), 3),
                        "min_free_disk_gib": round(float(state["min_free_gib"]), 3),
                    },
                    "sqlite_and_receipts": {
                        "node_a": db_a,
                        "node_b": db_b,
                    },
                }
                final_report = _finalize_and_cleanup(
                    args, state, worktree, run_dir, evidence_dir, "PASS", None, extra
                )
                return 0, {
                    "phase": "COMPLETE",
                    "status": final_report["status"],
                    "effective_mib_per_s": final_report["performance"]["effective_mib_per_s"],
                    "total_transfer_minutes": final_report["performance"]["total_transfer_minutes"],
                    "blake3_mode": final_report["integrity"]["blake3_verification_mode"],
                    "receipts_a": db_a["receipts"]["count"],
                    "receipts_b": db_b["receipts"]["count"],
                    "cleanup_ok": final_report["cleanup"]["children_stopped"] and final_report["cleanup"]["scratch_removed"],
                }

            if time.monotonic() >= window_deadline:
                _write_json_atomic(state_path, state)
                elapsed_xfer = max(0.001, time.time() - args.transfer_start_epoch)
                ms_per_ch = (elapsed_xfer / max(1, cur_chunks)) * 1000.0
                rem_min = ((qa.TWO_GIB_CHUNKS - cur_chunks) * (ms_per_ch / 1000.0)) / 60.0
                return 0, {
                    "phase": "IN_PROGRESS",
                    "interrupted": state["interrupted"],
                    "received_chunks": cur_chunks,
                    "total_chunks": qa.TWO_GIB_CHUNKS,
                    "pct": round(cur_chunks * 100.0 / qa.TWO_GIB_CHUNKS, 2),
                    "avg_ms_per_chunk": round(ms_per_ch, 3),
                    "eta_remaining_min": round(rem_min, 1),
                    "free_disk_gib": round(fg, 3),
                    "peak_hwm_a_kib": state["peak_hwm_a_kib"],
                    "peak_hwm_b_kib": state["peak_hwm_b_kib"],
                    "samples_recorded": len(state["progress_samples"]),
                }

            time.sleep(args.poll_interval_s)
    except Exception as exc:
        err = qa.redact_text(f"{type(exc).__name__}: {exc}")
        _finalize_and_cleanup(args, state, worktree, run_dir, evidence_dir, "FAIL", err)
        return 1, {"phase": "FAILED", "status": "FAIL", "error": err}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Windowed monitor/finalizer for QA02-M4 2 GiB run")
    p.add_argument("--worktree", required=True)
    p.add_argument("--run-dir", required=True)
    p.add_argument("--evidence-dir", required=True)
    p.add_argument("--label", default="2gib-direct-d665383a")
    p.add_argument("--transfer-id", required=True)
    p.add_argument("--fp-a", required=True)
    p.add_argument("--fp-b", required=True)
    p.add_argument("--node-a-pid", type=int, required=True)
    p.add_argument("--node-b-pid", type=int, required=True)
    p.add_argument("--b-mcp-port", type=int, required=True)
    p.add_argument("--b-peer-port", type=int, required=True)
    p.add_argument("--b-metrics-port", type=int, required=True)
    p.add_argument("--b-ingress-port", type=int, required=True)
    p.add_argument("--start-epoch", type=float, required=True)
    p.add_argument("--payload-done-epoch", type=float, required=True)
    p.add_argument("--transfer-start-epoch", type=float, required=True)
    p.add_argument("--interrupt-fraction", type=float, default=0.60)
    p.add_argument("--poll-interval-s", type=float, default=2.0)
    p.add_argument("--progress-sample-interval-s", type=float, default=60.0)
    p.add_argument("--max-window-s", type=float, default=480.0)
    p.add_argument("--min-free-gib", type=float, default=qa.MIN_FREE_GIB_HARD)
    p.add_argument("--max-rss-gib", type=float, default=qa.MAX_RSS_GIB_HARD)
    p.add_argument("--wall-timeout-s", type=float, default=qa.MAX_WALL_TIMEOUT_S_HARD)
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    rc, summary = run_window(args)
    print(json.dumps(summary, sort_keys=True))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
