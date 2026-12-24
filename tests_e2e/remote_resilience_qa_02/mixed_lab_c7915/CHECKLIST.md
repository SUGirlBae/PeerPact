# PP-REMOTE-02 / QA02-M2b — Mixed-Platform Lab Checklist (`c7915b86`, P0 Writer Fence)

**Target Pairing:** Windows Client (`peerpact-node.exe`, `c7915b86` local P0/P1 build pending hash confirmation) ↔ Linux Durable Relay (`peerpact-relay server` on `127.0.0.1:18888`, reached from Windows via SSH-forwarded local `127.0.0.1:19888`)  
**Source Commit:** `c7915b86a68e35255ddd088d5663fb311f737dc6`  
**Source Tree:** `8432ffb9235be743a7d6d7bc7a9b4fd3f43ddb5d`  
**Manifest Kind:** **`TEST-ONLY`** (`kind: "test-only"`, **never** relabeled as official `"rc"`)  
**Status:** **`NOT RUN (AWAITING_HUNG_APPROVAL_WINDOWS_P0_HASH_AND_WINDOW)`** (`release_approval: "BLOCKED"`)

> **Current Explicit Blocker:**  
> Live mixed-platform execution across Windows and Linux has **not** been run (and neither `18888` nor `19888` listener has been started). It is blocked awaiting:
> 1. **Hùng approval** for the dedicated mixed-platform lab window (`--shiro-route-ref` & `--approved-endpoint`).
> 2. **Windows P0 (`c7915b86`) package hash confirmation** from Antigravity Windows / Shiro (do **not** substitute `d665383a` P1 `550f6b64...` or conflate toolchains).
> 3. **Shiro confirmation** of the private SSH forward & ephemeral-only token exchange procedure.

---

## 1. Exact Staged Linux `c7915b86` Package (`TEST-ONLY`, NOT an Official RC)

Staged read-only by Shiro (verified byte-for-byte with `sha256sum -c` and `lab_kit.py --preflight-only`, **never** executed during preflight):

| File (relative to package root) | Bytes | SHA-256 (lowercase) |
| --- | ---: | --- |
| `peerpact-node` | `44,268,536` | `f48ca082feba4d75b556b0f05f7a6fcb9b150dfcfb4dfca711971a278a48747a` |
| `peerpact-relay` | `5,309,768` | `b742031b49f69d610b0f28c589425de59c2fa79f9b4cebbe9515b72719e4b78f` |
| `wake-wait-mcp.mjs` | `5,748` | `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d` |
| `LAB-TEST-CANDIDATE.json` *(unmodified baseline copy)* | `432` | `73a7c175adb17bc34e7cdc721aa626479e3b7e7ee5494521792288de65e3a061` |

- `LAB-TEST-CANDIDATE.json` is preserved byte-for-byte unmodified under `evidence/c7915b86/mixed_lab/`.
- `TEST-ONLY-MANIFEST.json` wraps exact `c7915b86` / `8432ffb9` metadata (`kind: "test-only"`, `release_approval: "BLOCKED"`, `baseline_manifest_ref: "LAB-TEST-CANDIDATE.json"`, `wake_wait_executed: false`).
- **Explicitly rejected commits:** `d665383a` (prior pre-fence source), `7bbe64df` (QA01 source), `c2a3eaab` (`TCP_NODELAY` experiment), and `fb8e8f4f` (legacy baseline).
- **Windows `c7915b86` package:** pending local build/hash confirmation (`PP-WIN-06`). Separate toolchains produce distinct binaries; never expect byte equality with Linux.

### Planned Loopback Ports & Ephemeral Token Exchange
- **Remote Linux durable relay loopback listener:** `127.0.0.1:18888` *(verified free; NOT started yet)*
- **Windows client SSH-forwarded local port:** `127.0.0.1:19888` *(mapped over authenticated SSH to remote `127.0.0.1:18888`; NOT started yet)*
- **Production ports strictly forbidden:** `8787`, `8788`, `8789`, `8790`.
- **Ephemeral token exchange:** generate a fresh `PEERPACT_RELAY_TOKEN` (32–256 visible ASCII bytes) per test window and pass it **only** over the authenticated SSH session / process environment — **never** in Git, docs, chat, CLI argv, or evidence JSON.

---

## 2. Strict Prohibitions & P0 Writer-Fence Note

- **Exclusive replica writer fence (`c7915b86`):** every actual local `peerpact-node` process now acquires an exclusive writer lock on its `data_dir` for its lifetime (in addition to the shared mode fence) before opening `Store`/identity/session.
  - Older binaries do **not** honor this lock: always stop any older daemon cleanly before upgrading or running tests.
  - Explicitly verify in the lab that a **second `peerpact-node serve` targeting the same `--data-dir` (even on distinct ports) is refused** before opening Store/listener while the first daemon stays healthy (`second_writer_same_state_refused: true`).
  - Read-only `project-mode` show, authenticated connected MCP proxy, and `auth route-sign` remain usable.
- **Fresh lab only:** 1 fresh project + 2 fresh pinned identities + empty absolute state dirs (`0700` on Linux, owner-only `D:PAI` NTFS ACL on Windows).
- **Zero historical/prod touch:** never touch `2f72f9d1`, `WakeWait`, `WakeTrial`, historical queues, old Auth Cards, `main`, or ports `8787..8790`.
- **Loopback only:** `peerpact-relay server` binds strictly `127.0.0.1` or `::1` on a non-default port. Never bind `0.0.0.0`, never open public ports, never run durable `peerpact-relay server` on Windows (`ErrorKind::Unsupported`).
- **Zero live wake/model:** never execute `wake-wait-mcp.mjs`, invoke `wake_wait` live, load hooks, or call AI models.
- **Zero secret/endpoint leaks:** never commit or log SSH tunnel hostnames, host keys, private keys, `PEERPACT_RELAY_TOKEN`, `control.token`, signing secrets, capabilities, or operator-private home paths.

---

## 3. Exact CLI & Read-Only Control API (`c7915b86`)

### Linux Durable Relay (loopback only — do NOT start until approved)
```sh
# Export fresh ephemeral PEERPACT_RELAY_TOKEN (32..256 visible ASCII bytes) in env only
peerpact-relay server --bind 127.0.0.1 --port 18888 --state-dir <ABS_EMPTY_RELAY_DIR>
```
SSH local port forward from Windows (only after Hùng/Shiro confirm route & window; **never** commit tunnel hostname or host key):
```powershell
ssh -N -L 127.0.0.1:19888:127.0.0.1:18888 <SHIRO_APPROVED_ALIAS>
```

### Windows Client (fresh isolated lab dir, non-default ports)
```powershell
peerpact-node.exe --data-dir <LAB_DATA_DIR> init --name win-c7915-lab

# PEERPACT_RELAY_URL=http://127.0.0.1:19888 and PEERPACT_RELAY_TOKEN via env only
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

Read-only loopback control endpoints (Bearer from `<LAB_DATA_DIR>/control.token`):
- `GET http://127.0.0.1:<MCP_PORT>/v1/connection/report?project_id=<PROJECT_ID>`
- `GET http://127.0.0.1:<MCP_PORT>/v1/deck?project_id=<PROJECT_ID>`

---

## 4. Test Matrix & Explicit 4-Level Evidence Separation

Record every delivery level independently (never conflate transport ACK with recipient storage or signed receipts):
1. **Relay Submit ACK** (HTTP `200` on `POST /v1/relay/submit`)
2. **Sender Outbox ACK** (`acked_at` set / `outbox_pending == 0`)
3. **Recipient Durable Board Persistence** (read-only SQLite `messages` row count + `board_read` SHA-256 `msg_id` digest, author, `ref_seq` linkage)
4. **Signed Recipient-to-Sender Receipt** (kept separate; `false` / `NOT RUN` while non-test production issuance does not exist)

| ID | Scenario | Required Evidence & Pass Criteria | Status |
| --- | --- | --- | :---: |
| **T0** | Preflight & `TEST-ONLY` `c7915b86` manifest gate | `lab_kit.py --preflight-only` exits `0` against staged Linux package: `kind == "test-only"`, `release_approval == "BLOCKED"`, exact `c7915b86`/`8432ffb9`, ELF magic, static wake markers `(1,1,1)`/`(2,1)`, rejects `d665383a`/`7bbe64df`/`c2a3eaab`/`fb8e8f4f`/`rc`. | **PASS** (offline Linux preflight only; live `NOT RUN`) |
| **T1** | P0 writer fence (`c7915b86`) + identity/pin preservation | On both hosts, second `peerpact-node serve` targeting the **same** `--data-dir` on distinct ports is refused before opening Store/listener while original daemon remains healthy (`second_writer_same_state_refused: true`). Same `device_fp`, `project_id`, and full 32-byte (64-hex) pins preserved across restarts. | `NOT RUN` |
| **T2** | Explicit transport modes (`p2p_only`, `server_only`, `hybrid`) | Switch stopped daemon + `--confirm` + CAS `--expected-revision`; verify agreement on `/v1/connection/report` & `/v1/deck`; `p2p_only` never relays, `server_only` never leaks `direct_tcp`, `hybrid` prefers `direct_tcp` and falls back only to approved `server_base`. | `NOT RUN` |
| **T3** | Offline recipient + Relay ACK vs Board commit + durable relay restart | Stop Windows client -> Linux peer submits `M_pre` via relay -> assert **Relay HTTP `200` AND sender outbox ACK == `true` WHILE recipient SQLite `messages` has `0` rows** -> restart Linux durable relay on exact same `--state-dir` (`state.v1` + `state.lock`) -> restart Windows client -> `M_pre` delivers once (`0` dup, `0` lost, `0` stuck outbox), `board_read` SHA-256 digest matches, reply `ref_seq` linked. | `NOT RUN` |
| **T4** | Lost-ACK replay & idempotent dedup | Replay committed sealed frame / drop ACK after commit; automatic node retry only -> `0` duplicate Board rows, `outbox_pending == 0`, matching digests, `0` extra wake events. | `NOT RUN` |
| **T5** | Live `wake_wait` / adapter / model calls | Refused fail-closed by `lab_kit.py`. Requires separate Hùng/Shiro approval per step. | `NOT RUN` (blocked) |
| **T6** | Redaction, preservation & cleanup proof | `lab_kit.py --role verifier` emits redacted JSON (`release_approval: "BLOCKED"`). Stop lab procs, close SSH forward, remove temp lab dirs, verify `children_stopped: true`, `leftover_pids: 0`, `scratch_removed: true`, `no_concurrent_daemon_writers: true`, `second_writer_same_state_refused: true`, `production_untouched: true`, `historical_trial_untouched: true`. | `NOT RUN` |

---

## 5. `lab_kit.py` Usage

```sh
# 1. Offline preflight against staged TEST-ONLY Linux c7915b86 package
python3 -B tests_e2e/remote_resilience_qa_02/mixed_lab_c7915/lab_kit.py \
  --preflight-only \
  --role linux-relay-preflight \
  --manifest tests_e2e/remote_resilience_qa_02/evidence/c7915b86/mixed_lab/TEST-ONLY-MANIFEST.json \
  --manifest-sha256 <64-hex-sha256> \
  --package-dir <ABS_STAGED_C7915_PKG_DIR> \
  --expect-os linux --expect-arch x86_64 \
  --state-dir <ABS_EMPTY_LAB_RELAY_DIR> \
  --bind 127.0.0.1 --port 18888 \
  --project-id pp-mixed-c7915-01

# 2. Linux durable relay plan check (requires Shiro route confirmation; never spawns relay)
python3 -B tests_e2e/remote_resilience_qa_02/mixed_lab_c7915/lab_kit.py \
  --role linux-relay-preflight \
  --approved-endpoint http://127.0.0.1:18888 \
  --shiro-route-ref "SHIRO-ROUTE-CONFIRMED-<ID>" \
  --manifest tests_e2e/remote_resilience_qa_02/evidence/c7915b86/mixed_lab/TEST-ONLY-MANIFEST.json \
  --manifest-sha256 <64-hex-sha256> \
  --package-dir <ABS_STAGED_C7915_PKG_DIR> \
  --state-dir <ABS_EMPTY_LAB_RELAY_DIR> \
  --bind 127.0.0.1 --port 18888 \
  --project-id pp-mixed-c7915-01
```

```powershell
# 3. Windows client read-only loopback control snapshot (running isolated lab dir;
#    non-empty --state-dir permitted ONLY for --role windows-client-preflight --execute)
python -B tests_e2e/remote_resilience_qa_02/mixed_lab_c7915/lab_kit.py `
  --role windows-client-preflight `
  --approved-endpoint http://127.0.0.1:19888 `
  --shiro-route-ref "SHIRO-ROUTE-CONFIRMED-<ID>" `
  --manifest C:\lab\TEST-ONLY-MANIFEST.json `
  --manifest-sha256 <64-hex-sha256> `
  --state-dir C:\lab\win-c7915-client-state `
  --project-id pp-mixed-c7915-01 `
  --mcp-base-url http://127.0.0.1:18787 `
  --control-token-file C:\lab\win-c7915-client-state\control.token `
  --execute
```

```sh
# 4. Read-only snapshot verifier
python3 -B tests_e2e/remote_resilience_qa_02/mixed_lab_c7915/lab_kit.py \
  --role verifier \
  --approved-endpoint http://127.0.0.1:19888 \
  --shiro-route-ref "SHIRO-ROUTE-CONFIRMED-<ID>" \
  --snapshots-json /abs/path/redacted-snapshots.json \
  --output /abs/path/mixed-lab-c7915-summary.json
```

Exit codes: `0` = preflight or verifier passed; `1` = guardrail refusal or verification failure.

---

## 6. Routing & Ownership

- **Shiro:** P0 writer-fence source (`c7915b86`), private SSH route & ephemeral token exchange coordination, durable relay/protocol defects, signed receipt issuance, official RC freeze.
- **Antigravity (Windows):** Windows `c7915b86` P0/P1 build & hash confirmation (`PP-WIN-06`), DPAPI / owner-only `D:PAI` ACLs, hosted init diagnostic.
- **Hùng:** lab window approval, live wake/model authorization, migration windows, release/merge sign-off.
