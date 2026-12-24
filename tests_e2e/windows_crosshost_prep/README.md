# PP-WIN-06 M4 — Windows <-> Linux Cross-Host Offline Prep Kit

**Live execution status:** `NOT_RUN_AWAITING_SHIRO_LOCK`  
**Storage scope separation:**
- Linux relay: `"linux_relay_storage": "durable"` (separate durable `--state-dir` on approved Linux host)
- Windows client: `"windows_local_storage": "volatile_test_only"` (brand-new isolated lab `--data-dir`; Windows `peerpact-relay.exe server` durable state is `Unsupported` and is **not** used here)
- AI models: `"model_invoked": false` (mention test uses `wake_wait` mock only)

> **Security & Hygiene:** This kit is strictly offline (`network_sockets_opened=0`, `processes_spawned=0`, Python 3.11+ stdlib only). It never connects to any host, opens ports, invokes models, touches production `~/.peerpact`, `D:\AI-Community`, or WakeTrial `2f72f9d1`, and never stores or prints tokens, private keys, raw SIDs, or URL userinfo.

## Convention Note (Offline Snapshot)

In this offline workspace, `origin/test/remote-resilience-qa-01` was not present locally in `D:\PeerPact-TransportModes-1224-repo.git` (and no network fetch was executed). This kit follows the local repo's verified QA03 conventions (`tests_e2e/live_acceptance_03/` on `origin/test/peerpact-live-acceptance-03`: Python 3.11+ stdlib only, duplicate-key JSON rejection, pinned SHA-256 verification before use, PE `x86_64` header check, strict fixed-code redaction, stripped env guidance) plus `docs/PP-WIN-06-HANDOFF.md` and `docs/PEERPACT_LIVE_HANDOFF.md`. Cross-check any Remote M4 manifest field names once `test/remote-resilience-qa-01` is fetched locally.

## Prerequisites From Shiro Before ANY Live Run

Do **not** run live cross-host commands until all four locks are received via an authenticated channel:

1. **Source commit lock:** Exact 40-hex lowercase Git commit SHA (post writer-lock validation; e.g., after `c7915b86...` or successor fix is verified). Do not relabel lab manifests as approved RC.
2. **Verified private endpoint:** Either:
   - An approved private `https://` relay endpoint (multi-label DNS hostname; bare IPv4 literals only with `--allow-private-ip` and strictly inside RFC1918 `10/8`, `172.16/12`, `192.168/16` or Tailscale `100.64.0.0/10`), **or**
   - An SSH-forwarded loopback tunnel `http://127.0.0.1:<port>` with explicit port.
   - Public/non-loopback `http://`, `0.0.0.0`, `::`, query strings, fragments, and embedded userinfo are refused.
3. **Scope approval reference:** Non-placeholder reference ID (`--approval-ref`, e.g. `SHIRO-LOCK-YYYYMMDD-NN`) authorizing the exact fresh lab project ID, Windows client binary SHA-256, and Linux durable relay target.
4. **Operator OK:** Explicit human confirmation to begin the live two-machine window with synthetic data only and zero historical trial access.

## Offline Validation Commands (Available Now)

Run the offline unit self-test suite:

```powershell
python -B D:\PeerPact-Win06-1224\tests_e2e\windows_crosshost_prep\prepare_win_client.py --mode self-test
```

Run an offline dry-run preflight against concrete inputs (zero sockets, zero spawns, never creates `--data-dir`):

```powershell
python -B D:\PeerPact-Win06-1224\tests_e2e\windows_crosshost_prep\prepare_win_client.py `
  --mode dry-run `
  --source-commit <40-hex-locked-commit> `
  --node-bin <path-to-verified-peerpact-node.exe> `
  --node-sha256 <64-hex-sha256> `
  --data-dir <new-empty-win-lab-dir> `
  --relay-url http://127.0.0.1:<forwarded-port> `
  --project-id <synthetic-project-id> `
  --approval-ref <shiro-approval-ref> `
  --report-out <redacted-preflight.json>
```

Or pass `--manifest <manifest.json> --manifest-sha256 <64-hex-sha256>` (CLI arguments, if also passed, must match the manifest verbatim; duplicate JSON keys and unknown fields are rejected).

Add `--allow-private-ip` only when Shiro approves an RFC1918 or Tailscale (`100.64.0.0/10`) `https://` IPv4 literal. Add `--fresh-lab` only for an explicitly pre-created non-empty lab directory that contains no PeerPact replica files (`replica.db*`, `identity.*`, `peerpact.replica-*.lock`).

## 7-Check Priority 3 Acceptance Checklist

All checks remain `NOT_RUN` until Shiro lock + operator OK:

| # | Check ID | Storage Scope | Required Evidence |
|---:|---|---|---|
| 1 | `two_way_board_delivery` | Windows volatile -> Linux durable relay | Exact A->B message ID/author/project on B; B->A reply linked to parent ID on A |
| 2 | `v2_bound_pairing_pin_invariance` | Windows volatile test only | Full peer fingerprints, roles, and pin digest identical before/after Windows restart |
| 3 | `server_outage_queue_retention_and_flush` | Windows volatile outbox | `server-only` outage shows 0 direct TCP attempts and pending retained; flush after restore |
| 4 | `linux_durable_relay_restart_persistence` | Linux durable `--state-dir` | Relay stopped & restarted while Windows recipient stopped; queued ID arrives after reconnect |
| 5 | `exactly_once_ack_zero_duplicates` | Cross-host end-to-end | Separate transport ACK, outbox `acked_at`, and recipient durable Board count; 0 dupes, 0 pending |
| 6 | `graph_observation` | Windows loopback MCP | Authenticated `/v1/graph` and `/health` show paired nodes/edges, 0 unapproved endpoints |
| 7 | `wake_wait_mention_mock` | Windows loopback mock only | Wrong session, non-target, and replay denied; signed target wakes once; `model_invoked=false` |

## Operator Sequence Once Approved (Reference Only — Do Not Execute Early)

1. Confirm `prepare_win_client.py --mode dry-run` exits `0` with `status: "PASS"` and save the redacted preflight JSON.
2. Start the approved Linux durable relay on the Linux host using its dedicated durable `--state-dir` and private TLS or SSH-forwarded endpoint (record Linux relay commit + SHA-256 separately).
3. On Windows, initialize and run the fresh lab node with a stripped environment (no inherited prod `PEERPACT_*`, `PEERPACT_COLDSTART=off`, `PEERPACT_UPDATE_OFFLINE=1`, `PEERPACT_PEER_BIND=127.0.0.1`) and explicit ephemeral loopback ports:
   - `peerpact-node.exe --data-dir <lab-dir> --json init --name WinCrossHostLab`
   - `peerpact-node.exe --data-dir <lab-dir> --mcp-port <p_mcp> --peer-port <p_peer> --metrics-port <p_metrics> --tunnel-ingress-port <p_ing> --json project-mode --project-id <project-id> --mode server-only --server-base <relay-url> --confirm` (stop daemon before changing mode; pass `--expected-revision <rev>` on updates)
   - `peerpact-node.exe --data-dir <lab-dir> --mcp-port <p_mcp> --peer-port <p_peer> --metrics-port <p_metrics> --tunnel-ingress-port <p_ing> serve`
4. Execute checks 1–7 in order; preserve transport ACK vs outbox `acked_at` vs recipient Board count separately, and keep `model_invoked=false`.
5. Stop all lab children cleanly, verify zero stray lab processes remain, redact any local logs, and publish results with exact binary SHA-256s and failure records (if any). Never mutate historical trials or production `.peerpact`.
