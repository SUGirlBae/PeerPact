# PP-REMOTE-QA-01 Handoff

**Status:** Experimental QA candidate — **`release_approval: BLOCKED`** (not approved for production, no `main` merge, no release tag).
**Updated:** 2026-12-24 UTC
**Role & Scope:** Independent Linux x86_64 QA verification (`builder` + QA swarm on branch `test/remote-resilience-qa-01`). Strictly read-only with respect to product runtime (`crates/*/src/*`, `plugin/*`, `Cargo.toml`, `Cargo.lock` unchanged — 0-byte diff vs `7bbe64df96850e4728c48aff3d2acc0e88d058b1`). Loopback `127.0.0.1` only; no public ports, no public relays, no real AI model calls, no historical trial data (`2f72f9d1`), no Auth Card re-issue, no historical queue resets.

## Source & Governance Anchors

| Reference | Branch / Target | SHA |
|---|---|---|
| Integration source (build input) | `experiment/rc-win04-integration-20261224` | `7bbe64df96850e4728c48aff3d2acc0e88d058b1` |
| Exact source tree | `7bbe64df^{tree}` | `8b24fad9d71d55f146d0e34dc251883385fbd264` |
| Main repo checkout (untouched) | `main` | `332ad2cd9a9272a5b939fc1a89ff8f185b82757d` |
| QA branch | `test/remote-resilience-qa-01` | M4 `4d6638711b002a73ea7a697608e0c9dff1ca149b`, M1 `0fc59bfe2da8263311202c6972b73b1cba6d3624`, M2 `ca43ed944992526584840ed44356865a474ac531`, handoff `ff9dc185a30160ae215e9d582af3ae4ee0ae7066`, M3 `1f775544d4be2fe3cc7fb3d7e8158d76c519f516` |
| Live handoff observed (M1 start / M5 closeout) | `docs/peerpact-live-progress-20261224` | M1 start: `34dec8154c5b166dd2225472f9ff0c280524f29b`; M5 closeout: `243a21829657a3a88705f214e71d3c96e1aba54f` |
| Master plan observed (at M1 start) | `docs/peerpact-team-rc-plan-20261224` | `c0a14069b5252058cb7afbcdf4d13bbc3e8a4dc7` |

Confirmed `docs/PEERPACT_LIVE_HANDOFF.md` on both `34dec8154c5b166dd2225472f9ff0c280524f29b` (M1 start) and `243a21829657a3a88705f214e71d3c96e1aba54f` (M5 closeout) still points to `7bbe64df96850e4728c48aff3d2acc0e88d058b1` (`8b24fad9d71d55f146d0e34dc251883385fbd264`) as the current integration source target.

## Milestone Status Table

| Milestone | Scope | Status | Evidence / Commit |
|---|---|---|---|
| **M1** | Locked release build (`peerpact-node`, `peerpact-relay`), binary manifest, static wake markers, baseline sanity tests | **PASS** (verified & pushed) | Commit `0fc59bfe2da8263311202c6972b73b1cba6d3624`; `tests_e2e/remote_resilience_qa_01/evidence/7bbe64df/m1/` |
| **M2** | Direct artifact transfer resume/integrity & committed-frame receipt benchmarks (`8 MiB` direct & relay-gap, `64 MiB` direct, bottleneck breakdown; `2 GiB` HELD) | **PASS (8/64 MiB) / 2 GiB NOT RUN (HELD)** (verified & pushed) | Commit `ca43ed944992526584840ed44356865a474ac531`; `tests_e2e/remote_resilience_qa_01/evidence/7bbe64df/artifact/` |
| **M3** | Synthetic 50-node single-host loopback WSS resilience/scale lab (NOT 50 real machines, NOT WAN, NOT public relay, NO real model calls) | **PASS** (`N=2`: 20/20, `N=8`: 24/24, `N=50`: 25/25; verified & pushed) | Commit `1f775544d4be2fe3cc7fb3d7e8158d76c519f516`; `tests_e2e/remote_resilience_qa_01/evidence/7bbe64df/scale50/` |
| **M4** | Two-machine independent acceptance kit (Windows client ↔ Linux durable relay) | **KIT PUSHED / LIVE NOT RUN** (16/16 offline unit tests + preflight-only PASS; live run blocked awaiting approved hosts & sign-off) | Commit `4d6638711b002a73ea7a697608e0c9dff1ca149b`; `tests_e2e/remote_resilience_qa_01/evidence/7bbe64df/two_machine/` |
| **M5** | Final consolidated audit, routing of defects/follow-ups, and handoff closeout | **READY FOR FINAL AUDIT** (pending verifier sign-off & push) | `docs/PP-REMOTE-QA-01-HANDOFF.md` |

## Host Environment

| Property | Value |
|---|---|
| OS / Kernel | Ubuntu 24.04.5 LTS / Linux 6.18.65 x86_64 |
| CPU | 4 vCPU (`Intel(R) Xeon(R) CPU @ 2.30GHz`) |
| RAM / Swap | 15 GiB RAM (14 GiB available before build), 8.0 GiB swap |
| Disk (free after M1) | 80.26 GiB free (`86179315712` bytes; 82 GiB before build; threshold ≥ 1.5 GiB OK) |
| File descriptor limits | `soft_nofile=1024`, `hard_nofile=4096` |
| Rust toolchain | `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0 (3acc79c0c 2026-11-05)`, `CARGO_HOME=/opt/cargo` |
| Other tools | Node `v22.23.5`, Python `3.12.16`, OpenSSL `3.0.13`, `b3sum`: not installed |

## M1 Build & Binary Inventory (`7bbe64df`)

Exact build command:

```sh
cargo build --release --locked -j 2 -p peerpact-node -p peerpact-relay
```

- `build.log` final line: `Finished release profile [optimized] target(s) in 10m 18s`.
- Note: The initial background runner wrapper exited `-1` around ~591s when the terminal was reused; immediate rerun (`cargo build --release --locked -j 2 -p peerpact-node -p peerpact-relay`) exited `0` in `0.39s` (`build-verify.log`), confirming both release artifacts are current and complete.
- `target/` apparent size: `830123542` bytes (~792 MiB).
- Full manifest: `tests_e2e/remote_resilience_qa_01/evidence/7bbe64df/m1/build-manifest.json`.

| Artifact | Bytes | SHA-256 | Executed in M1? |
|---|---:|---|---|
| `target/release/peerpact-node` | `44196712` | `0ce37e9fa619f38052328a98959a5e18a12017fcc7a7b12286be07407fe1aff8` | Compiled (baseline test ran `cargo test` harness binary) |
| `target/release/peerpact-relay` | `5060584` | `e73271729a706a61dc33ab1f89fce541e70d2c2467abf6c893c127ac4e1f3b87` | Compiled (relinked at `13:26:17Z` during `cargo test --release -p peerpact-relay`; baseline tests ran `cargo test` harness binaries) |
| `plugin/scripts/wake-wait-mcp.mjs` | `5748` | `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d` | **No** (hashed & statically inspected only) |

### Static Wake-Marker Inspection (Read-Only)

| File | Marker | Present | Count |
|---|---|---|---:|
| `target/release/peerpact-node` | `/v1/wake/register-wait` | `true` | 1 |
| `target/release/peerpact-node` | `/v1/wake/wait` | `true` | 1 |
| `target/release/peerpact-node` | `wake_wait.v1.` | `true` | 1 |
| `plugin/scripts/wake-wait-mcp.mjs` | `wake_wait` | `true` | 2 |
| `plugin/scripts/wake-wait-mcp.mjs` | `/v1/wake/wait` | `true` | 1 |

## M1 Baseline Sanity Tests (`7bbe64df`)

| Test Command | Exit | Wall (s) | Summary |
|---|---:|---:|---|
| `cargo test --release --locked -j 2 -p peerpact-node --test two_node_e2e artifact -- --nocapture` | 0 | 96.171 | **1 passed; 0 failed; 0 ignored; 3 filtered out** (`artifact_transfer_resumes_at_sixty_percent_after_receiver_restart`, test runtime `26.80s`) |
| `cargo test --release --locked -j 2 -p peerpact-relay -- --nocapture` | 0 | 93.485 | **69 passed; 0 failed; 0 ignored** (lib `29`, bin `11`, `health` `3`, `private_server` `2`, `relay_opaque` `6`, `wire` `18`, doc-tests `0`) |

Redacted logs saved in `tests_e2e/remote_resilience_qa_01/evidence/7bbe64df/m1/`:
- `build-manifest.json`
- `build.log`
- `build-verify.log`
- `two_node_e2e_artifact.log`
- `peerpact_relay_all.log`

## M2 Direct Artifact Transfer Resume & Bottleneck Summary (`ca43ed94`)

**Scope:** `single_host_loopback_synthetic` (`release_approval: "BLOCKED"`). Exact M1 release binaries verified unchanged (`peerpact-node` `0ce37e9f...`, `peerpact-relay` `e7327172...`). Offline harness unit tests: **13/13 PASS** (`unittest.log`). Evidence: `tests_e2e/remote_resilience_qa_01/evidence/7bbe64df/artifact/`.

| Run | Chunks / Kill | Status | Steady (ms/ch) | Steady (MiB/s) | Offer (s) | Materialize (s) | Integrity | Receipts A/B (max B) | Peak RSS HWM (MiB) |
|---|---|---|---:|---:|---:|---:|---|---|---|
| `8mib-direct` (`direct_tcp`) | 128 / kill@76 | **PASS** | 127.244 | 0.4912 | 0.9414 | 0.0731 | py-BLAKE3 + SHA-256 + node hash match | 129/129 (52,484) | A `33.88` / B `28.22` |
| `8mib-relay-gap` (`relay_ws_http`, dropped `Data` wm=78, `526,313 B`) | 128 / kill@76 | **PASS** | 166.913 | 0.3744 | 0.9222 | 0.0717 | py-BLAKE3 + SHA-256 + node hash match | 130/129 (52,891) | A `42.68` / B `32.19` / relay `15.74` |
| `64mib-direct` (`direct_tcp`) | 1,024 / kill@615 (target 614) | **PASS** | 131.217 | 0.4763 (`5.95%` of 8 MiB/s) | 7.4182 (`8.627` MiB/s) | 0.1379 (`464.104` MiB/s) | node BLAKE3 cross-check + independent SHA-256 match | 256/256 (104,474; FIFO cap holds) | A `42.52` / B `32.84` |
| `2 GiB` (32,768 chunks) | — | **NOT RUN (HELD)** | — | — | — | — | Extrapolated `75.62 min` (`71.66` steady + `3.96` offer) > `25.0 min` cap (disk OK: `80.062 GiB` ≥ `10.0 GiB`) | — | — |

- All 3 completed runs verified `duplicate_messages_a=0`, `duplicate_messages_b=0`, `outbox_pending_a=0`, `outbox_pending_b=0`, `artifact_blobs_complete_count_b=1`, and `.part` files cleaned up on both nodes.
- `64mib-direct` total active rate: `133.079 ms/ch` (`0.4696 MiB/s`), max WAL `4,400,192 B`, `outbox_compacted_acked`: A=`1,024`, B=`0`.
- **Bottleneck breakdown (`bottleneck-breakdown.json` — routed to Shiro):**
  - `record_committed_receipt` (`inbound_commit.v1.<peer_fp>`, WAL + `synchronous=NORMAL`, capped at 256 entries / `~104.5 KiB` JSON) is **not** the primary bottleneck (`~7.11 ms/ch` total = `5.4%` of `131.2 ms`; 8→64 MiB delta `+3.97 ms/ch`).
  - Residual stop-and-wait round-trip overhead: **`~79.049 ms/ch` (`60.2%`)** — single-chunk stop-and-wait across outbox SQLite insert/read/compact of ~262 KiB double-hex `Data` frames (`bytes_hex` + `hex_bytes`), `save_peer_session` writes, Ed25519 sign/verify + ChaCha20-Poly1305, `spawn_blocking` hops, and direct TCP framing (no `set_nodelay` found in node/transport).
  - `4× sync_all()` per chunk round-trip (`artifact_transfer.rs` sender `save()` L948, receiver `.part` L1014, receiver `save()` L1020, redundant second receiver `save()` L1026): **`25.058 ms/ch` (`19.1%`)**.
  - Hard-coded `tokio::time::sleep(20ms)` per `Packet::Pull` (`artifact_transfer.rs:1079`): **`20.0 ms/ch` (`15.2%`)** (caps theoretical stop-and-wait at `3.125 MiB/s` vs `8 MiB/s` `PEER_BYTES_PER_SECOND`).
  - Durable relay overhead vs direct: **`+39.669 ms/ch`** (`crates/peerpact-transport/src/wire.rs:1019` hex-encodes `SealedFrame` JSON into a `526,313 B` POST body, **`8.03×`** raw 64 KiB chunk, plus durable `state.v1` commit).
  - Secondary observation: `node_a` compacted `1024/1024` `Data` outbox rows, while `node_b` compacted `0/1025` small `Pull`/`Complete` outbox rows (DB grew to `1.35 MB` decimal / `1.29 MiB`, `1,347,584 B`, for 64 MiB transfer).

## M3 Synthetic 50-Node Loopback WSS Resilience/Scale Lab (`1f775544`)

**Scope:** **Synthetic N-process single-host loopback WSS lab (NOT 50 real machines, NOT WAN, NOT public relay, NO real model calls)** (`release_approval: "BLOCKED"`). Exact M1 release binaries verified unchanged across all runs (`peerpact-node` `0ce37e9f...`, `peerpact-relay` `e7327172...`). Offline harness unit tests: **10/10 PASS** (`0.466s`, `evidence/7bbe64df/scale50/unittest.log`). Pre-defined thresholds recorded before runs (`thresholds-n{2,8,50}.json`).

| Run | Status | Checks | Wall (s) | Key Result |
|---|---|---:|---:|---|
| `N=2` WSS smoke | **PASS** | 20/20 | 35.781 | `SSL_CERT_FILE` trusted natively by both `reqwest-0.12.28` and `tokio-tungstenite-0.24.0` (ephemeral `openssl` EC P-256 CA + SAN `127.0.0.1`/`localhost`, no system trust changes); 0 idle drain |
| `N=8` preflight | **PASS** | 24/24 | 37.05 | All stages passed cleanly prior to `N=50` |
| `N=50` full lab | **PASS** | 25/25 | 52.373 | **0 defects found**; all quantitative thresholds met |

**`N=50` Verified Metrics (`scale-n50-result.json`):**
- **Connectivity:** `50/50` nodes connected over `wss://127.0.0.1` (`100` active WS streams across `default` + `pp-remote-qa-01-scale`, `85` pair edges, `0` upstream connect errors).
- **Idle window (`30.000s` ≥ `25.0s`, `probe_interval_s=0`):** **`0`** `GET /v1/relay/drain` requests (empty HTTP histogram `{}`), node report delta `0`.
- **Offline recovery across durable `peerpact-relay server` restart:** **4 non-adjacent offline nodes**, **`8/8` (`100%`)** messages delivered exact-once (1 pre-restart + 1 post-restart per offline node; relay state `32,470 B` before restart), `0` duplicate messages, `0` lost messages, `0` stuck outbox rows.
- **Graph metadata fanout (`MAX_PEERS = 16`):** **`16/16`** authorized observers received both `local_persisted` and `recipient_persisted` metadata phases; attempting `17 > MAX_PEERS` was policy-rejected (**`HTTP 403`**); `0` unauthorized metadata leaks; `0` body leaks on observers.
- **Direct-wake passive projection (NO real model calls):** plain `0`, prose `@` `0`, unauthorized sender `0`, authorized target **`1`** (`wake_next_api_count=1`, `wake_next_matches_msg_id=true`), live WS replay injected (`replay_frames_captured=1`) → `0` extra wakes, revoked grant `0`, wrong-agent wakes across 49 non-targets `0`.
- **Resources & cleanup:** node peak RSS avg `26.90 MiB` (`28,208,496 B`) / max `28.76 MiB` (`30,158,848 B`, sum `1,410,424,832 B`), relay `10.59 MiB` (`11,104,256 B`), controller+proxy **`113.46 MiB`** (`118,976,512 B`), aggregate **`1.43 GiB`** (`1,540,505,600 B` < `6 GiB`); CPU `14.23s` nodes / `0.99s` relay; peak FDs `60` node / `250` relay (`nofile` raised `1024 -> 4096`); peak scratch `34.88 MiB` (`36,577,908 B`); min free disk `80.23 GiB` (`86,141,206,528 B`).

## M4 Two-Machine Acceptance Kit Summary (`4d663871`)

- **Scope:** Operator-ready Windows Client ↔ Linux Durable Relay runbook and fail-closed verification kit (`tests_e2e/remote_resilience_qa_01/two_machine/{CHECKLIST.md,harness.py,test_two_machine_harness.py}`).
- **Offline unit tests:** **16/16 PASS** (`evidence/7bbe64df/two_machine/unittest.log`); `--preflight-only` against synthetic dummy ELF fixture exit `0` (`preflight-summary.json`, `fixture_scope: "synthetic_dummy_preflight_fixture_not_real_rc_package"`).
- **Guardrails verified:** dual approval gate (`--approved-endpoint` + `--operator-approval-ref`), non-loopback & production port (`8787..8790`) refusal, dirty state & historical trial-marker refusal (`2f72f9d1`/`WakeWait`/`WakeTrial`), manifest pre-parse SHA-256/OS/arch/wake-marker checks, forbidden adapter/`wake_wait`/model-call refusal, secret & operator-path redaction.
- **Live two-machine run:** **`NOT RUN`** (`release_approval: "BLOCKED"`).

## Cleanup Proof & Hygiene

- Product diff (`git diff 7bbe64df96850e4728c48aff3d2acc0e88d058b1 -- crates/ plugin/ Cargo.toml Cargo.lock`): **0 bytes**.
- Main repo checkout status: `## main...origin/main` (clean, untouched at `332ad2cd9a9272a5b939fc1a89ff8f185b82757d`).
- Lingering `peerpact-node` / `peerpact-relay` processes: **0**.
- Scratch dirs under `<HOME>/pp-remote-qa-01-scratch` (mode `0700`): `m1/`, `artifact/`, `scale50/`, and `two_machine/` all cleaned (empty).
- Free disk at closeout: **`80.26 GiB`** (`86,178,697,216 B` ≥ `1.5 GiB` threshold).
- Untracked local cache `tests_e2e/remote_resilience_qa_01/scale50/__pycache__/` excluded from git (never staged/committed).
- Secret & path scan across M1–M4 committed files: **0 leaks** (0 `<HOME>` username/path leaks).

## Final Routing & Open Gates (M5)

No protocol rewrites and no security weakening performed or recommended. **`release_approval` remains `BLOCKED`.**

| Owner | Action / Observation | Exact Evidence Reference |
|---|---|---|
| **Shiro** (runtime / performance) | Artifact transfer throughput is `0.4763 MiB/s` (`5.95%` of `8 MiB/s` `PEER_BYTES_PER_SECOND`) on `64mib-direct` (`131.217 ms/ch`): residual stop-and-wait/outbox/double-hex/no `TCP_NODELAY` `~79.049 ms/ch` (`60.2%`), `4× sync_all()` incl. redundant `save()` (`artifact_transfer.rs:948,1014,1020,1026`) `25.058 ms/ch` (`19.1%`), hard-coded `sleep(20ms)` (`artifact_transfer.rs:1079`) `20.0 ms/ch` (`15.2%`), `record_committed_receipt` at 256 cap `~7.11 ms/ch` (`5.4%`, NOT primary), durable relay overhead `+39.669 ms/ch` (`wire.rs:1019` `526,313 B` = `8.03×` raw chunk); secondary: `node_b` compacted `0/1025` small outbox rows (`1.35 MB` / `1.29 MiB`). Also note `MAX_PEERS = 16` graph observation bound verified (`16/16` delivered, `17` → `HTTP 403`). | `evidence/7bbe64df/artifact/bottleneck-breakdown.json`, `evidence/7bbe64df/scale50/scale-n50-result.json` |
| **Antigravity Windows** | Hosted-runner ACL/DPAPI (`PP-WIN-05`, external to this Linux lab; live handoff `243a2182` notes donor `0241783b` not yet integrated, wrapper log grep failure on run `51592984236`), plus future live Windows-client execution of the M4 kit once approved. | `tests_e2e/remote_resilience_qa_01/two_machine/CHECKLIST.md`, live handoff `243a2182` |
| **Hùng / Shiro approvals** | Decision on optional ~`75.62 min` `2 GiB` artifact endurance run (currently **`NOT RUN (HELD)`**; disk OK at `80.062+ GiB`), and approval of Windows client host + Linux durable relay endpoint (SSH forward or external TLS `wss://`) + explicit approval ref before executing live M4 cross-machine acceptance. | `evidence/7bbe64df/artifact/bottleneck-breakdown.json`, `evidence/7bbe64df/two_machine/preflight-summary.json` |

