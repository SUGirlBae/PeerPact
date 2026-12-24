# PP-REMOTE-02 / QA02-M2 — Mixed-Platform Lab Checklist (`d665383a`)

**Target Pairing:** Windows Client (`peerpact-node.exe`, local P1 `d665383a`) ↔ Linux Durable Relay (`peerpact-relay server`, `127.0.0.1` ONLY via verified SSH loopback forward)  
**Source Commit:** `d665383a7886ac6344d842a2df9da5d9de5d5e63`  
**Source Tree:** `c1c3ef929379e1466a0a70cd22ba4d9a1638d4ba`  
**Manifest Kind:** **`TEST-ONLY`** (`kind: "test-only"`, **never** relabeled as official `"rc"`)  
**Status:** **`NOT RUN (AWAITING_SHIRO_ROUTE_PACKAGE_CONFIRMATION)`** (`release_approval: "BLOCKED"`)

> **Current Explicit Blocker:**  
> Live mixed-platform execution across Windows and Linux has **not** been run. It is blocked awaiting:
> 1. **Shiro route confirmation** (`--shiro-route-ref` & `--approved-endpoint`): confirmation of the approved private SSH local port forward targeting Linux `127.0.0.1:<RELAY_PORT>`.
> 2. **Shiro package confirmation**: confirmation of the exact `TEST-ONLY` binary SHA-256 digests for both participating hosts (never conflating toolchains and never substituting `TCP_NODELAY` `c2a3eaab` or baseline `fb8e8f4f`).
> 3. **Fresh isolated lab window approval** (Hùng / Shiro sign-off for the dedicated project and 2 fresh identities).

---

## 1. Reference `d665383a` Build Digests (`TEST-ONLY`, Toolchains Kept Separate)

Observed in Shiro's `afd8dccf` live handoff checkpoint (separate toolchains — do **not** expect identical bytes across different compilers/runners, and do **not** relabel any package as official `"rc"`):

| Platform / Source | File | Bytes | SHA-256 (lowercase) |
| --- | --- | ---: | --- |
| Windows local P1 (`PP-WIN-05`, GNU x64) | `peerpact-node.exe` | `50,099,679` | `550f6b643a7629fa4e69cf6a3748fb4452f8f2b77ea52969db008864803bbc52` |
| Windows local P1 (`PP-WIN-05`, GNU x64) | `peerpact-relay.exe` | `11,337,101` | `dda38fe741a351b6f5152fff4755b27196fa5c8806bab3d38962090628d83f0a8` |
| Windows local P1 (`PP-WIN-05`, GNU x64) | `plugin/scripts/wake-wait-mcp.mjs` | `5,748` | `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d` |
| Linux local (`afd8dccf`, exact `d665383a`) | `peerpact-node` | `44,272,112` | `9a8f55dac24774b19d770ace8b99cba09cc220a1675a27666189ea67aa7469d9` |
| Linux local (`afd8dccf`, exact `d665383a`) | `peerpact-relay` | `5,309,768` | `b742031b49f69d610b0f28c589425de59c2fa79f9b4cebbe9515b72719e4b78f` |
| Linux local (`afd8dccf`, exact `d665383a`) | `plugin/scripts/wake-wait-mcp.mjs` | `5,748` | `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d` |

- Shiro's Linux local `TEST-ONLY` manifest SHA-256: `803cc8cb2d4671ff5b155f36c81aa020a233cae5126acb2872c03090228bc6cb`.
- Remote QA02 Linux release binaries built from exact `d665383a` / `c1c3ef92` carry their own `TEST-ONLY-MANIFEST.json` recorded in `QA02-M1`.
- **Excluded commits:** `c2a3eaab` (`TCP_NODELAY` experiment) and `fb8e8f4f32b71f421406d30cdbd41e1557c50383` (legacy baseline).

### `TEST-ONLY` Manifest Contract (`lab_kit.py`)
- `schema`: integer `1`
- `kind`: `"test-only"` (**`"rc"` is rejected**)
- `release_approval`: `"BLOCKED"` (**any other value is rejected**)
- `commit`: `"d665383a7886ac6344d842a2df9da5d9de5d5e63"`
- `tree`: `"c1c3ef929379e1466a0a70cd22ba4d9a1638d4ba"`
- `os` / `arch`: `linux` or `windows`; `x86_64` or `aarch64`
- `node`, `relay`, `wake_wait`: relative POSIX `path`, integer `size`, 64-char lowercase hex `sha256`
- Static wake markers checked read-only (never execute `wake-wait-mcp.mjs`):
  - `node`: `/v1/wake/register-wait`, `/v1/wake/wait`, `wake_wait.v1.`
  - `wake_wait`: `wake_wait`, `/v1/wake/wait`

---

## 2. Strict Prohibitions & Safety Rules

- **Fresh lab only:** 1 fresh project + 2 fresh identities + empty absolute state dirs (`0700` on Linux, owner-only `D:PAI` NTFS ACL on Windows).
- **No concurrent writers:** per PP-WIN-05 `C6b`, **never** start two `peerpact-node` daemons against the same `--data-dir` (even on distinct ports).
- **Zero historical touch:** never touch `2f72f9d1`, `WakeWait`, `WakeTrial`, historical queues, or old Auth Cards.
- **Zero production touch:** never touch `main`, default ports `8787..8790`, active user data dirs, or machine-wide trust/permissions.
- **Loopback only:** `peerpact-relay server` binds strictly `127.0.0.1` or `::1` on a non-default port. External access occurs **only** via the Shiro-confirmed SSH loopback forward (or approved external TLS proxy). No public ports, no `0.0.0.0`.
- **Windows relay durability:** durable `peerpact-relay server` remains intentionally unsupported/fail-closed on Windows (`ErrorKind::Unsupported`); run durable relay on Linux only.
- **Zero live wake/model:** never execute `wake-wait-mcp.mjs`, invoke `wake_wait` live, load hooks, or call AI models.
- **Zero secret/endpoint leaks:** never commit or log SSH tunnel hostnames, host keys, private keys, `PEERPACT_RELAY_TOKEN`, `control.token`, signing secrets, capabilities, or operator-private home paths.
- **Ephemeral relay token:** generate a fresh `PEERPACT_RELAY_TOKEN` (32–256 visible ASCII bytes) per run; pass via environment variable only.

---

## 3. Exact CLI & Read-Only Control API (`d665383a`)

*(Verified unchanged from `7bbe64df` on `crates/peerpact-relay/src/main.rs`, `crates/peerpact-node/src/project_transport_policy.rs`, and `crates/peerpact-node/src/cli_message.rs`.)*

### Linux Durable Relay (loopback only)
```sh
# Export fresh ephemeral PEERPACT_RELAY_TOKEN (32..256 visible ASCII bytes) in env only
peerpact-relay server --bind 127.0.0.1 --port <RELAY_PORT> --state-dir <ABS_EMPTY_RELAY_DIR>
```
SSH local port forward from Windows (only after Shiro confirms the private route; **never** commit the tunnel hostname or host key):
```powershell
ssh -N -L 127.0.0.1:<LOCAL_FORWARD_PORT>:127.0.0.1:<RELAY_PORT> <SHIRO_APPROVED_ALIAS>
```

### Windows Client (fresh isolated lab dir, non-default ports)
```powershell
peerpact-node.exe --data-dir <LAB_DATA_DIR> init --name win-mixed-lab-01

# PEERPACT_RELAY_URL=http://127.0.0.1:<LOCAL_FORWARD_PORT> and PEERPACT_RELAY_TOKEN via env
peerpact-node.exe --data-dir <LAB_DATA_DIR> `
  --mcp-port <MCP_PORT> --peer-port <PEER_PORT> `
  --metrics-port <METRICS_PORT> --tunnel-ingress-port <INGRESS_PORT> serve

# V2 bound pairing (3-step file exchange; exact project_id + role)
peerpact-node.exe --data-dir <LAB_DATA_DIR> --mcp-port <MCP_PORT> auth bound-open --project-id <PROJECT_ID>
peerpact-node.exe --data-dir <LAB_DATA_DIR> --mcp-port <MCP_PORT> auth bound-reply --project-id <PROJECT_ID> --in opening.json --role collaborator
peerpact-node.exe --data-dir <LAB_DATA_DIR> --mcp-port <MCP_PORT> auth bound-import --project-id <PROJECT_ID> --in reply.json --role collaborator

# Explicit mode switch (STOP daemon first; CAS --expected-revision required after rev 1)
peerpact-node.exe --data-dir <LAB_DATA_DIR> --mcp-port <MCP_PORT> project-mode `
  --project-id <PROJECT_ID> --mode <p2p-only|server-only|hybrid> `
  [--server-base <HTTPS_OR_LOOPBACK_HTTP>] [--expected-revision <REV>] --confirm

# Board send (--stdin keeps text out of argv) / read
peerpact-node.exe --data-dir <LAB_DATA_DIR> --mcp-port <MCP_PORT> message --project-id <PROJECT_ID> --channel general send --to <PEER_FP> --stdin
peerpact-node.exe --data-dir <LAB_DATA_DIR> --mcp-port <MCP_PORT> message --project-id <PROJECT_ID> --channel general read --since-seq 0 --limit 50
```

Note on URL normalization: `PEERPACT_RELAY_URL` rewrites `wss://` → `https://` (`normalise_relay_url`), whereas `project-mode --server-base` accepts **only** `https://` remotely or numeric loopback `http://127.0.0.1:<port>` / `http://[::1]:<port>` locally (rejects `localhost`, `wss://`, credentials, queries, fragments, and port `0`).

### Read-Only Loopback Control Endpoints (Bearer from `<LAB_DATA_DIR>/control.token`)
- `GET http://127.0.0.1:<MCP_PORT>/v1/connection/report?project_id=<PROJECT_ID>`
- `GET http://127.0.0.1:<MCP_PORT>/v1/deck?project_id=<PROJECT_ID>`

Both return `{"ok": true, "data": {...}}` with `transport_state`, `transport_policy`, and `peers[]`.

---

## 4. Test Matrix & Explicit 4-Level Evidence Separation

Never conflate transport ACK with recipient storage or signed receipts. Record every level independently:
1. **Relay Submit ACK**: HTTP status from `POST /v1/relay/submit` (e.g., `200`).
2. **Sender Outbox ACK**: sender `acked_at` set / `outbox_pending == 0`.
3. **Recipient Durable Board Persistence**: read-only SQLite `messages` row count + `board_read` SHA-256 `msg_id` digest, author, and `ref_seq` reply linkage.
4. **Signed Recipient-to-Sender Receipt**: recorded separately (`false` / `NOT RUN` while non-test production issuance does not exist).

| ID | Scenario | Required Evidence & Pass Criteria | Status |
| --- | --- | --- | :---: |
| **T0** | Preflight & `TEST-ONLY` manifest gate | `lab_kit.py --preflight-only` exits `0`; `kind == "test-only"`, `release_approval == "BLOCKED"`, exact `d665383a`/`c1c3ef92`, PE/ELF magic, static wake markers `(1,1,1)`/`(2,1)`, loopback-only bind, zero trial markers, `8787..8790` refused. | `NOT RUN` (live) |
| **T1** | Fresh project, 2 fresh identities & full-pin preservation | Same `device_fp`, `project_id`, and full 32-byte (64-hex) Ed25519 peer pubkeys preserved across daemon stop/start on both sides. Zero implicit re-pairing; single daemon writer per state dir. | `NOT RUN` |
| **T2** | Explicit transport modes (`p2p_only`, `server_only`, `hybrid`) | Switch stopped daemon with `--confirm` + CAS `--expected-revision`. Verify `mode`, monotonic `revision`, and `approved_relays` agree on **both** `/v1/connection/report` and `/v1/deck`. `p2p_only` never relays; `server_only` never leaks `direct_tcp` and reports `offline_outbox` on outage; `hybrid` prefers `direct_tcp` and falls back only to approved `server_base`. | `NOT RUN` |
| **T3** | Offline recipient + Relay ACK vs Board commit + durable relay restart | Stop Windows client. Send `M_pre` from Linux peer via relay: assert **Relay submit HTTP `200` AND sender outbox ACK == `true` WHILE recipient SQLite `messages` has `0` rows**. Stop Linux durable relay cleanly; restart `peerpact-relay server` on the **exact same** `--state-dir` (`state.v1` + `state.lock`). Restart Windows client with same state/identity/pin: assert `M_pre` delivers exactly once (`0` dup, `0` lost, `0` stuck outbox), `board_read` SHA-256 digest matches, reply `ref_seq` links to root. | `NOT RUN` |
| **T4** | Lost-ACK replay & idempotent dedup | Replay committed sealed frame / drop ACK after recipient commit; allow automatic node retry only. Assert `0` duplicate Board rows, `outbox_pending == 0`, matching SHA-256 `msg_id` digests, and `0` extra wake events on replay. | `NOT RUN` |
| **T5** | Live `wake_wait` / adapter / model calls | Out of scope — refused fail-closed by `lab_kit.py`. Requires separate Hùng/Shiro approval per step. | `NOT RUN` (blocked) |
| **T6** | Redaction, preservation & cleanup proof | `lab_kit.py --role verifier` emits redacted JSON (`release_approval: "BLOCKED"`). Stop lab processes, close SSH forward, remove temp lab dirs, verify `children_stopped: true`, `leftover_pids: 0`, `scratch_removed: true`, `no_concurrent_daemon_writers: true`, `production_untouched: true`, `historical_trial_untouched: true`. | `NOT RUN` |

---

## 5. `lab_kit.py` Usage

```sh
# 1. Offline preflight (never executes binaries or opens sockets)
python3 -B tests_e2e/remote_resilience_qa_02/mixed_lab/lab_kit.py \
  --preflight-only \
  --role linux-relay-preflight \
  --manifest /abs/path/TEST-ONLY-MANIFEST.json \
  --manifest-sha256 <64-hex-sha256> \
  --state-dir /abs/empty/lab-relay-state \
  --bind 127.0.0.1 --port 18888 \
  --project-id pp-mixed-lab-02

# 2. Linux durable relay plan check (requires Shiro route confirmation + TEST-ONLY manifest)
python3 -B tests_e2e/remote_resilience_qa_02/mixed_lab/lab_kit.py \
  --role linux-relay-preflight \
  --approved-endpoint http://127.0.0.1:18888 \
  --shiro-route-ref "SHIRO-ROUTE-CONFIRMED-<ID>" \
  --manifest /abs/path/TEST-ONLY-MANIFEST.json \
  --manifest-sha256 <64-hex-sha256> \
  --state-dir /abs/empty/lab-relay-state \
  --bind 127.0.0.1 --port 18888 \
  --project-id pp-mixed-lab-02
```

```powershell
# 3. Windows client read-only loopback control snapshot (running isolated lab dir;
#    non-empty --state-dir permitted ONLY for --role windows-client-preflight --execute;
#    symlinks, trial markers, and default ports 8787..8790 stay refused)
python -B tests_e2e/remote_resilience_qa_02/mixed_lab/lab_kit.py `
  --role windows-client-preflight `
  --approved-endpoint http://127.0.0.1:19888 `
  --shiro-route-ref "SHIRO-ROUTE-CONFIRMED-<ID>" `
  --manifest C:\lab\TEST-ONLY-MANIFEST.json `
  --manifest-sha256 <64-hex-sha256> `
  --state-dir C:\lab\win-mixed-client-state `
  --project-id pp-mixed-lab-02 `
  --mcp-base-url http://127.0.0.1:18787 `
  --control-token-file C:\lab\win-mixed-client-state\control.token `
  --execute
```

```sh
# 4. Read-only snapshot verifier (produces redacted acceptance summary JSON)
python3 -B tests_e2e/remote_resilience_qa_02/mixed_lab/lab_kit.py \
  --role verifier \
  --approved-endpoint http://127.0.0.1:18888 \
  --shiro-route-ref "SHIRO-ROUTE-CONFIRMED-<ID>" \
  --snapshots-json /abs/path/redacted-snapshots.json \
  --output /abs/path/mixed-lab-summary.json
```

Exit codes: `0` = preflight or verifier passed; `1` = guardrail refusal or verification failure.

---

## 6. Routing & Ownership

- **Shiro:** private SSH forward route confirmation, `TEST-ONLY` package digest confirmation, runtime/protocol/relay-durability defects, signed receipt issuance, official RC freeze.
- **Antigravity (Windows):** Windows P1 `d665383a` client lab execution, DPAPI / owner-only `D:PAI` ACLs, `C6b` single-writer invariant follow-up.
- **Hùng:** lab window authorization, migration windows, live wake/model authorization, release/merge sign-off.
