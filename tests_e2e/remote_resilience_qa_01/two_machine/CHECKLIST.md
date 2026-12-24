# PP-REMOTE-QA-01 Milestone 4 — Two-Machine Acceptance Checklist

**Target Pairing:** Windows Client (`peerpact-node.exe`) ↔ Linux Durable Relay (`peerpact-relay server`) *(optional second Linux peer)*  
**Status:** **`NOT RUN`** (`release_approval: "BLOCKED"`)  
**Scope:** Independent cross-host acceptance runbook & fail-closed verification harness. Does **not** authorize production rollout, merge to `main`, or release approval.

> **Current Explicit Blocker (`NOT RUN`):**  
> Live two-machine execution has **not** been run. It is blocked awaiting:
> 1. An approved Windows client lab host (fresh isolated directory, owner-only `D:PAI` ACL, DPAPI user account).
> 2. An approved Linux durable relay host and reachable endpoint (approved SSH local port forward or external TLS `https://` / `wss://` terminator in front of loopback `peerpact-relay server`).
> 3. Explicit written sign-off from **Hùng** or **Shiro** (`--operator-approval-ref`) naming the approved commit SHA, endpoint, and test window.

---

## 1. Approval Gate & Manifest Prerequisites

Before running any live step, **every** prerequisite below must hold:

- [ ] Written approval reference from Hùng or Shiro recorded (passed as `--operator-approval-ref`, non-placeholder).
- [ ] Approved integration commit SHA frozen (current QA target: `7bbe64df96850e4728c48aff3d2acc0e88d058b1`; if superseded, stop and re-approve).
- [ ] Official or explicitly approved `PEERPACT-RC-MANIFEST.json` received over a trusted channel with out-of-band SHA-256 digest:
  - `schema`: integer `1`
  - `kind`: `"rc"` (not baseline `fb8e8f4f32b71f421406d30cdbd41e1557c50383`)
  - `commit`: 40 lowercase hex chars matching `--approved-commit`
  - `os` / `arch`: `windows` or `linux`; `x86_64` or `aarch64` (matches target host & PE/ELF header)
  - `node`, `relay`, `wake_wait`: each specifies relative POSIX `path`, integer `size`, and 64-char lowercase hex `sha256`
  - Duplicate JSON keys rejected; manifest SHA-256 checked **before** parsing
- [ ] Static wake-marker screening passes (read-only byte scan; **never** execute `wake-wait-mcp.mjs`):
  - `peerpact-node` / `peerpact-node.exe`: `/v1/wake/register-wait`, `/v1/wake/wait`, `wake_wait.v1.`
  - `plugin/scripts/wake-wait-mcp.mjs`: `wake_wait`, `/v1/wake/wait`
- [ ] Approved relay endpoint is strictly one of:
  - Remote external TLS: `https://<host>[:port][/<alias>]` (or `wss://` for WS URL display; note `normalise_relay_url` in `crates/peerpact-node/src/peer/server.rs` rewrites `wss://` → `https://` for `PEERPACT_RELAY_URL`, whereas `project-mode --server-base` in `crates/peerpact-node/src/project_transport_policy.rs` accepts **only** `https://` remotely or numeric loopback `http://127.0.0.1:<port>` / `http://[::1]:<port>` locally, rejecting `localhost`, `wss://`, credentials, queries, fragments, and port `0`).
  - SSH local port forward to Linux loopback: `http://127.0.0.1:<local_port>` or `http://[::1]:<local_port>`.
- [ ] Fresh, empty, absolute lab state directories created separately on each host:
  - Linux relay state dir: mode `0700`, owned by the lab operator account.
  - Windows client data dir: fresh directory with owner-only protected `D:PAI` NTFS ACL (no widened ACEs, no reparse points).
  - Non-default loopback lab ports selected (never `8787..8790` on any host running a production node).
- [ ] Fresh ephemeral `PEERPACT_RELAY_TOKEN` generated per run (32–256 visible ASCII bytes, passed via environment variable only — **never** written into Git, CLI args, or evidence JSON).

---

## 2. Strict Prohibitions

- **DO NOT** touch historical trial data (`2f72f9d1`, `WakeWait`, `WakeTrial`, `replica.db` from `D:\PeerPact-WakeWait-1224-trial\`).
- **DO NOT** retry historical queues, reset identities, or re-issue old Auth Cards.
- **DO NOT** bind `peerpact-relay server` to `0.0.0.0`, `::`, or any non-loopback address; **DO NOT** open public ports.
- **DO NOT** run durable `peerpact-relay server` on Windows — it is intentionally fail-closed (`ErrorKind::Unsupported`); durable relay durability is Linux-first.
- **DO NOT** execute `wake-wait-mcp.mjs`, invoke `wake_wait` live, load agent hooks, or call real AI models.
- **DO NOT** modify the protected `main` repository checkout, `main`, production ports `8787..8790`, or machine-wide permissions/trust stores.
- **DO NOT** commit or log bearer tokens, `control.token`, `PEERPACT_RELAY_TOKEN`, private keys, signing secrets, capabilities, or operator-private filesystem paths.
- **DO NOT** treat HTTP 200 relay ACK, `acked_at`, or `peerpact_wait --timeout-s 0` as proof of end-to-end signed receipt or agent wake.

---

## 3. Exact CLI & Read-Only Control API Reference (`7bbe64df`)

### Linux Durable Relay (loopback only)
```sh
# PEERPACT_RELAY_TOKEN must already be exported in env (32..256 visible ASCII bytes)
peerpact-relay server --bind 127.0.0.1 --port <RELAY_PORT> --state-dir <ABS_EMPTY_RELAY_DIR>
```
External reachability from Windows must come from an approved SSH local port forward (`ssh -N -L 127.0.0.1:<LOCAL_PORT>:127.0.0.1:<RELAY_PORT> <approved-host>`) or an approved external TLS terminator proxying to `127.0.0.1:<RELAY_PORT>`.

### Windows Client (and optional Linux peer)
```powershell
# Initialize identity once in fresh isolated directory
peerpact-node.exe --data-dir <LAB_DATA_DIR> init --name win-lab-client

# Start daemon on disjoint loopback ports (PEERPACT_RELAY_URL / PEERPACT_RELAY_TOKEN via env)
peerpact-node.exe --data-dir <LAB_DATA_DIR> `
  --mcp-port <MCP_PORT> --peer-port <PEER_PORT> `
  --metrics-port <METRICS_PORT> --tunnel-ingress-port <INGRESS_PORT> serve

# Status & peers
peerpact-node.exe --data-dir <LAB_DATA_DIR> --mcp-port <MCP_PORT> --json status
peerpact-node.exe --data-dir <LAB_DATA_DIR> --mcp-port <MCP_PORT> --json peers --project-id <PROJECT_ID>

# V2 bound pairing (3-step file exchange; there is no implicit `project create` CLI command)
peerpact-node.exe --data-dir <LAB_DATA_DIR> --mcp-port <MCP_PORT> auth bound-open --project-id <PROJECT_ID>
peerpact-node.exe --data-dir <LAB_DATA_DIR> --mcp-port <MCP_PORT> auth bound-reply --project-id <PROJECT_ID> --in opening.json --role collaborator
peerpact-node.exe --data-dir <LAB_DATA_DIR> --mcp-port <MCP_PORT> auth bound-import --project-id <PROJECT_ID> --in reply.json --role collaborator

# Explicit local mode switch (daemon MUST be stopped first; CAS revision required after first set)
peerpact-node.exe --data-dir <LAB_DATA_DIR> --mcp-port <MCP_PORT> project-mode `
  --project-id <PROJECT_ID> --mode <p2p-only|server-only|hybrid> `
  [--server-base <HTTPS_OR_LOOPBACK_HTTP>] [--expected-revision <REV>] --confirm

# Board send / read / ordinary filter wait (stdin avoids message text in argv)
peerpact-node.exe --data-dir <LAB_DATA_DIR> --mcp-port <MCP_PORT> message --project-id <PROJECT_ID> --channel general send --to <PEER_FP> --stdin
peerpact-node.exe --data-dir <LAB_DATA_DIR> --mcp-port <MCP_PORT> message --project-id <PROJECT_ID> --channel general read --since-seq 0 --limit 50
peerpact-node.exe --data-dir <LAB_DATA_DIR> --mcp-port <MCP_PORT> message --project-id <PROJECT_ID> --channel general wait --since-seq 0 --timeout-s 0 --mentions-only
```

### Read-Only Loopback Control Endpoints (Bearer from `<LAB_DATA_DIR>/control.token` or `PEERPACT_CONTROL_TOKEN`)
- `GET http://127.0.0.1:<MCP_PORT>/v1/connection/report?project_id=<PROJECT_ID>`  
  Envelope: `{"ok": true, "data": {"transport_state": ..., "transport_policy": {"project_id", "mode", "revision", "server_base", "approved_relays"}, "peers": [...], "relays": [...], "outbox_pending": ...}}`
- `GET http://127.0.0.1:<MCP_PORT>/v1/deck?project_id=<PROJECT_ID>`  
  Envelope: `{"ok": true, "data": {"transport_state": ..., "transport_policy": {...}, "peers": [...], "local_node": ..., "graph": ...}}`

---

## 4. Test Matrix & Acceptance Criteria

| ID | Scenario | Required Evidence & Pass Criteria | Status |
| --- | --- | --- | :---: |
| **T0** | Preflight & approval gate | `harness.py --preflight-only` exits `0`; manifest SHA-256, OS/arch, byte sizes, ELF/PE header, static wake markers verified; non-loopback bind & trial markers rejected; `release_approval: "BLOCKED"`. | `NOT RUN` (live) |
| **T1** | Identity, full-pin & V2 pairing preservation | Exact same `device_fp`, `project_id`, and full 32-byte (64-hex) Ed25519 peer pubkeys preserved before and after daemon stop/start on Windows client (and optional Linux peer). Zero implicit re-pairing. | `NOT RUN` |
| **T2** | All 3 explicit transport modes (`p2p_only`, `server_only`, `hybrid`) | Switch with daemon stopped + `--confirm` + CAS `--expected-revision`. Verify `mode`, monotonic `revision`, and `approved_relays` agree on **both** `/v1/connection/report` and `/v1/deck`. Confirm: `p2p_only` never falls back to relay; `server_only` never leaks `direct_tcp` and reports `offline_outbox` on relay outage; `hybrid` prefers `direct_tcp` and falls back only to the approved `server_base`. | `NOT RUN` |
| **T3** | Linux durable `peerpact-relay server` restart persistence | Enqueue sealed frame(s) via relay while Windows client is offline. Stop Linux relay cleanly. Restart `peerpact-relay server` on the **exact same** durable `--state-dir` (`state.v1` + `state.lock`). Reconnect Windows client. Verify 100% delivery with matching SHA-256 `msg_id` digests, `0` duplicates, `0` lost, `0` stuck `outbox_pending`. Record relay HTTP ACK separately from recipient Board persistence and signed receipt (`NOT RUN` until non-test issuance exists). | `NOT RUN` |
| **T4** | Windows client offline recovery & idempotent lost-ACK dedup | Drop ACK or restart Windows client after recipient commits a single Board row. Recover link and allow automatic node retry only (no manual DB edit or queue reset). Verify recipient Board has exactly `1` row per `msg_id` digest, reply `ref_seq` links to original message ID, `0` duplicates, `outbox_pending == 0`, and `0` new mention/wake events on replay. | `NOT RUN` |
| **T5** | Real `wake_wait` / adapter / model invocation | Out of scope for this harness. Refused fail-closed by `harness.py`. Requires separate Hùng/Shiro approval per step. | `NOT RUN` (blocked) |
| **T6** | Evidence redaction & cleanup proof | `harness.py --role verifier` writes redacted JSON (no bearer tokens, private keys, signing secrets, capabilities, or operator-private paths). Stop all lab processes, close SSH forward, remove temp lab dirs, verify `children_stopped: true`, `leftover_pids: 0`, `production_untouched: true`, `historical_trial_untouched: true`. | `NOT RUN` |

---

## 5. Harness Usage (`harness.py`)

```sh
# 1. Offline preflight (never executes binaries or opens sockets)
python3 -B tests_e2e/remote_resilience_qa_01/two_machine/harness.py \
  --preflight-only \
  --role linux-relay \
  --manifest /path/to/PEERPACT-RC-MANIFEST.json \
  --manifest-sha256 <64-hex-sha256> \
  --approved-commit <40-hex-commit> \
  --state-dir /abs/empty/lab-relay-state \
  --bind 127.0.0.1 --port 18888 \
  --project-id pp-two-machine-lab-01

# 2. Live Linux durable relay (requires explicit approval + endpoint + env token)
python3 -B tests_e2e/remote_resilience_qa_01/two_machine/harness.py \
  --role linux-relay \
  --approved-endpoint https://approved-relay.example \
  --operator-approval-ref "HUNG-20261224-TWO-MACHINE-01" \
  --manifest /path/to/PEERPACT-RC-MANIFEST.json \
  --manifest-sha256 <64-hex-sha256> \
  --approved-commit <40-hex-commit> \
  --state-dir /abs/empty/lab-relay-state \
  --bind 127.0.0.1 --port 18888 \
  --project-id pp-two-machine-lab-01 \
  --execute

```powershell
# 3. Live Windows client read-only loopback control snapshot (running isolated lab dir;
#    non-empty --state-dir is permitted ONLY for --role windows-client --execute,
#    while symlinks, trial markers, and default ports 8787..8790 stay refused)
python -B tests_e2e/remote_resilience_qa_01/two_machine/harness.py `
  --role windows-client `
  --approved-endpoint https://approved-relay.example `
  --operator-approval-ref "HUNG-20261224-TWO-MACHINE-01" `
  --manifest C:\lab\PEERPACT-RC-MANIFEST.json `
  --manifest-sha256 <64-hex-sha256> `
  --approved-commit <40-hex-commit> `
  --state-dir C:\lab\win-client-state `
  --project-id pp-two-machine-lab-01 `
  --mcp-base-url http://127.0.0.1:18787 `
  --control-token-file C:\lab\win-client-state\control.token `
  --execute
```

```sh
# 4. Read-only snapshot verifier (produces redacted acceptance summary JSON)
python3 -B tests_e2e/remote_resilience_qa_01/two_machine/harness.py \
  --role verifier \
  --approved-endpoint https://approved-relay.example \
  --operator-approval-ref "HUNG-20261224-TWO-MACHINE-01" \
  --snapshots-json /abs/path/redacted-snapshots.json \
  --output /abs/path/two-machine-summary.json
```

Exit codes: `0` = preflight or verifier checks passed; `1` = guardrail refusal or verification failure.

---

## 6. Routing & Ownership

- **Shiro:** runtime/protocol defects, signed recipient-to-sender receipt issuance, Linux durable relay persistence issues, RC manifest freeze.
- **Antigravity (Windows):** Windows DPAPI, owner-only `D:PAI` ACLs, `CREATE_NO_WINDOW` / CI checks, Windows client lab evidence.
- **Hùng:** host/endpoint approval, migration windows, live wake/model authorization, release/merge sign-off.
