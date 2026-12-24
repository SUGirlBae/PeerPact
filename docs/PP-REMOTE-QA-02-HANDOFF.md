# PP-REMOTE-02 / QA02 Handoff

**Status:** **`TEST-ONLY` experimental QA candidate — `release_approval: BLOCKED`** (not approved for production, no `main` merge, no release tag, no official RC relabeling).
**Updated:** 2026-12-24 UTC
**Role & Scope:** Independent Linux x86_64 QA verification (`builder` + QA swarm on branch `test/remote-resilience-qa-02`). Zero product runtime edits (`crates/`, `plugin/`, `Cargo.toml`, `Cargo.lock` — 0-byte diff vs `d665383a7886ac6344d842a2df9da5d9de5d5e63`). Does **not** include the `TCP_NODELAY` experiment (`c2a3eaab`). Main repo (`332ad2cd`), prior QA branch (`test/remote-resilience-qa-01` at `07f19ba8`), and `docs/peerpact-live-progress-20261224` untouched. Loopback `127.0.0.1` only; no public ports, no public relays, no real AI models, no historical trial data (`2f72f9d1`).

## Source & Governance Anchors

| Reference | Branch / Target | SHA |
|---|---|---|
| Integration source (build input) | Exact `d665383a` checkout | `d665383a7886ac6344d842a2df9da5d9de5d5e63` |
| Exact source tree | `d665383a^{tree}` | `c1c3ef929379e1466a0a70cd22ba4d9a1638d4ba` |
| `TCP_NODELAY` experiment (`c2a3eaab`) | Excluded | **Not included** (`false`) |
| Main repo checkout (untouched) | `main` | `332ad2cd9a9272a5b939fc1a89ff8f185b82757d` |
| Prior QA branch (untouched) | `test/remote-resilience-qa-01` | `07f19ba8b2841f449d5e2ad0be75f1c89f084448` |
| QA02 branch | `test/remote-resilience-qa-02` | QA02-M2 `493a5ab0b845c704f80a44825e07bfc0218794e3`, QA02-M1 `49eec5e6cceba34e9b98677bf239611f985b994e`, QA02-M3 `101296d66076ae31e8da9668c46e8f29e038aa4b`, handoff `f3aedfa0d6078fdbf20bb3b9a01b2b7ebcdd5009`, QA02-M2b `1eaf92df780a32f4bf317586b64dcb9e0e03c62c`, pre-deadline `1a004fcad80a63e53a60e810d68865f03d842376` |
| Latest Shiro live handoff observed | `docs/peerpact-live-progress-20261224` | M1 start: `afd8dccf018a1ea9082aa2b072860c8ab6a3e3bf` (`22:09 ICT`); M3 update: `305f6c94a180cb0c069e8d14ae72ce3e6eb998fe` (`15:37:49Z`); pre-23:59 ICT: `7aa54a323aa18369637e4fa64f18b0e3ed7daa57` (`16:50:04Z`); QA02-M4 closeout: `f5f1660a5c44d1e8ad10863d7f4f24e112d9174f` (`2026-12-24T16:54:56Z`, integration lead transferred to Antigravity Teamwork per owner's direction) |

## Milestone Status Table

| Milestone | Scope | Status | Evidence / Commit |
|---|---|---|---|
| **QA02-M1** | Locked offline release build (`d665383a`), `TEST-ONLY` manifest, wake markers, baseline sanity tests, sanitized SSH booleans | **PASS** (verified & pushed) | Commit `49eec5e6cceba34e9b98677bf239611f985b994e`; `tests_e2e/remote_resilience_qa_02/evidence/d665383a/m1/` |
| **QA02-M2** | Mixed-platform lab kit for `d665383a` (Windows client ↔ Linux durable relay, fail-closed `TEST-ONLY`) | **KIT PUSHED / LIVE NOT RUN** (10/10 offline unit tests + preflight-only PASS; `live_cross_machine: "NOT RUN (AWAITING_SHIRO_ROUTE_PACKAGE_CONFIRMATION)"`) | Commit `493a5ab0b845c704f80a44825e07bfc0218794e3`; `tests_e2e/remote_resilience_qa_02/evidence/d665383a/mixed_lab/` |
| **QA02-M2b** | Mixed-platform lab kit locked to `c7915b86` (`8432ffb9`), unmodified `LAB-TEST-CANDIDATE.json`, staged Linux package preflight | **KIT PUSHED / LIVE NOT RUN** (5/5 offline unit tests + real staged package read-only preflight PASS; **`NOT RUN (WINDOW_EXPIRED_2345_ICT_AND_WIN_WRITER_GATE_4_OF_5)`**) | Commit `1eaf92df780a32f4bf317586b64dcb9e0e03c62c`; `tests_e2e/remote_resilience_qa_02/evidence/c7915b86/mixed_lab/` |
| **QA02-M3** | Single-host loopback durable E2E (`A/B/C/D`, 3-stage ACK separation, offline B + relay restart, lost-ACK replay, graph isolation, passive wake) | **PASS** (32/32 checks, `8.904s`, 0 defects; verified & pushed) | Commit `101296d66076ae31e8da9668c46e8f29e038aa4b`; `tests_e2e/remote_resilience_qa_02/evidence/d665383a/durable_e2e/` |
| **QA02-M4** | `2048 MiB` (`32,768` chunks) artifact transfer endurance & ~60% resume on `d665383a` (`>= 10 GiB` disk, `< 2 GiB` RSS, `5400s` checkpoint + `6900s` cap) | **`PASS_WITH_90M_CAP_OVERRUN`** (`integrity_and_resume_verdict: "PASS"`, `within_90m_cap: false`, `5845.01s` / `97.42 min`, pending verifier audit & push) | `tests_e2e/remote_resilience_qa_02/evidence/d665383a/artifact_2g/` |

## Sanitized SSH Readiness (Booleans Only)

No tunnel hostname, endpoint URL, host key, public key, private key, or bearer token is recorded in this repository.

| Check | Value |
|---|---|
| `loopback_sshd_active` | `true` |
| `sshd_running` | `true` |
| `key_only_password_auth_disabled` | `true` |
| `dedicated_collaborator_pubkey_authorized` | `true` |
| `active_outbound_tunnel_ready` | `true` |

## Host Environment

| Property | Value |
|---|---|
| OS / Kernel | Ubuntu 24.04.5 LTS / Linux 6.18.65 x86_64 |
| CPU | 4 vCPU |
| RAM | 15 GiB RAM (14 GiB available before build) |
| Disk (free after QA02-M1) | `79.29 GiB` free (`85,140,111,360` bytes; threshold `>= 10 GiB` OK) |
| File descriptor limits | `soft_nofile=1024`, `hard_nofile=4096` |
| Rust toolchain | `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0 (3acc79c0c 2026-11-05)`, `CARGO_HOME=/opt/cargo` |
| Other tools | Node `v22.23.5`, Python `3.12.16`, OpenSSL `3.0.13` |

## QA02-M1 Build & Binary Inventory (This Devbox, `d665383a`, `TEST-ONLY`)

Exact build command:

```sh
cargo build --release --locked --offline -j 2 -p peerpact-node -p peerpact-relay
```

- `build.log` final line: `Finished release profile [optimized] target(s) in 10m 14s`.
- Note: The background runner wrapper exited `-1` at ~591s while `rustc` continued compiling `peerpact-node`; once finished, immediate offline rerun exited `0` in `0.409s` (`build-verify.log`).
- `target/` apparent size: `830,123,560` bytes (~791.7 MiB).
- Full manifest: `tests_e2e/remote_resilience_qa_02/evidence/d665383a/m1/TEST-ONLY-MANIFEST.json` (`kind: "test-only"`, `release_approval: "BLOCKED"`).

| Artifact | Bytes | SHA-256 | Toolchain / Notes |
|---|---:|---|---|
| `target/release/peerpact-node` | `44196712` | `0ce37e9fa619f38052328a98959a5e18a12017fcc7a7b12286be07407fe1aff8` | Remote devbox Linux x86_64 `rustc 1.100.0` |
| `target/release/peerpact-relay` | `5060584` | `e73271729a706a61dc33ab1f89fce541e70d2c2467abf6c893c127ac4e1f3b87` | Remote devbox Linux x86_64 `rustc 1.100.0` (post-`cargo test` relink) |
| `plugin/scripts/wake-wait-mcp.mjs` | `5748` | `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d` | **NOT executed** (hashed & statically inspected only) |

### Static Wake-Marker Inspection (Read-Only)

| File | Marker | Present | Count |
|---|---|---|---:|
| `target/release/peerpact-node` | `/v1/wake/register-wait` | `true` | 1 |
| `target/release/peerpact-node` | `/v1/wake/wait` | `true` | 1 |
| `target/release/peerpact-node` | `wake_wait.v1.` | `true` | 1 |
| `plugin/scripts/wake-wait-mcp.mjs` | `wake_wait` | `true` | 2 |
| `plugin/scripts/wake-wait-mcp.mjs` | `/v1/wake/wait` | `true` | 1 |

### External Reference Digests (`afd8dccf` — Separate Toolchains, Not Conflated)

| Toolchain / Build | Artifact | Bytes | SHA-256 |
|---|---|---:|---|
| Shiro local Linux x86_64 (`d665383a`, manifest `803cc8cb2d4671ff5b155f36c81aa020a233cae5126acb2872c03090228bc6cb`) | `peerpact-node` | `44272112` | `9a8f55dac24774b19d770ace8b99cba09cc220a1675a27666189ea67aa7469d9` |
| Shiro local Linux x86_64 (`d665383a`) | `peerpact-relay` | `5309768` | `b742031b49f69d610b0f28c589425de59c2fa79f9b4cebbe9515b72719e4b78f` |
| Windows P1 GNU x64 (`d665383a`) | `node.exe` | `50099679` | `550f6b643a7629fa4e69cf6a3748fb4452f8f2b77ea52969db008864803bbc52` |
| Windows P1 GNU x64 (`d665383a`) | `relay.exe` | `11337101` | `dda38fe741a351b6f152fff4755b27196fa5c8806bab3d38962090628d83f0a8` |
| Shared adapter | `wake-wait-mcp.mjs` | `5748` | `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d` |

## QA02-M1 Baseline Sanity Tests (`d665383a`)

| Test Command | Exit | Wall (s) | Summary |
|---|---:|---:|---|
| `cargo test --release --locked --offline -j 2 -p peerpact-node --test two_node_e2e artifact -- --nocapture` | 0 | 93.181 | **1 passed; 0 failed; 0 ignored; 3 filtered out** (`artifact_transfer_resumes_at_sixty_percent_after_receiver_restart`, test runtime `26.32s`) |
| `cargo test --release --locked --offline -j 2 -p peerpact-relay -- --nocapture` | 0 | 88.78 | **69 passed; 0 failed; 0 ignored** (lib `29`, bin `11`, `health` `3`, `private_server` `2`, `relay_opaque` `6`, `wire` `18`, doc-tests `0`) |

Redacted logs saved in `tests_e2e/remote_resilience_qa_02/evidence/d665383a/m1/`:
- `TEST-ONLY-MANIFEST.json`
- `build.log`
- `build-verify.log`
- `two_node_e2e_artifact.log`
- `peerpact_relay_all.log`

## QA02-M2 Mixed-Platform Lab Kit Summary (`493a5ab0`)

- **Scope:** Fail-closed Windows client ↔ Linux durable relay kit for exact `d665383a` (`tests_e2e/remote_resilience_qa_02/mixed_lab/{CHECKLIST.md,lab_kit.py,test_mixed_lab_kit.py}`).
- **Offline unit tests:** **10/10 PASS** (`0.078s`, `evidence/d665383a/mixed_lab/unittest.log`); `--preflight-only` synthetic dummy `TEST-ONLY` ELF fixture exit `0` (`preflight-summary.json`).
- **Guardrails verified:** `TEST-ONLY` only (rejects `kind: "rc"` relabeling), `release_approval: "BLOCKED"`, refuses `fb8e8f4f` / `c2a3eaab` (`TCP_NODELAY`), refuses non-loopback binds & prod ports `8787..8790`, refuses dirty state / trial markers / tunnel hostnames / forbidden flags, dual `--shiro-route-ref` + `--approved-endpoint` gate, 4-level Relay-ACK vs Board-commit evaluator + `no_concurrent_daemon_writers`.
- **Live cross-machine status (`d665383a`):** **`NOT RUN (AWAITING_SHIRO_ROUTE_PACKAGE_CONFIRMATION)`**.

## QA02-M2b `c7915b86` Mixed-Platform Lab Kit Summary (`1eaf92df`)

- **Scope:** Fail-closed Windows client ↔ Linux durable relay kit locked strictly to exact `c7915b86a68e35255ddd088d5663fb311f737dc6` (tree `8432ffb9235be743a7d6d7bc7a9b4fd3f43ddb5d`) under `tests_e2e/remote_resilience_qa_02/mixed_lab_c7915/{CHECKLIST.md,lab_kit.py,test_mixed_lab_kit.py}`.
- **Manifests & staged Linux package preflight (`evidence/c7915b86/mixed_lab/`):**
  - Unmodified byte-for-byte copy `LAB-TEST-CANDIDATE.json`: `432 B`, sha256 `73a7c175adb17bc34e7cdc721aa626479e3b7e7ee5494521792288de65e3a061`.
  - `TEST-ONLY-MANIFEST.json`: `kind: "test-only"`, `release_approval: "BLOCKED"`, `wake_wait_executed: false`, sha256 `43d5a67963e14e87edc99f8b169173b97fc5cc518385b40364479e63c0c40595`.
  - Read-only preflight against staged `c7915b86` Linux package (`binaries_executed: false`): `node` `44,268,536 B` (`f48ca082feba4d75b556b0f05f7a6fcb9b150dfcfb4dfca711971a278a48747a`), `relay` `5,309,768 B` (`b742031b49f69d610b0f28c589425de59c2fa79f9b4cebbe9515b72719e4b78f`), `wake-wait-mcp.mjs` `5,748 B` (`446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d`); wake markers `(1,1,1)` / `(2,1)` verified.
- **Offline unit tests:** **5/5 PASS** (`0.038s`, `unittest.log`). Rejects `d665383a`, `7bbe64df`, `c2a3eaab`, `fb8e8f4f`, `kind: "rc"`, `release_approval != "BLOCKED"`, `8787..8790`, non-loopback binds, tunnel hostnames, and forbidden flags; includes `second_writer_same_state_refused` P0 writer-fence check and 4-level Relay-ACK vs Board-commit separation.
- **Planned loopback ports (NOT started):** remote Linux relay `18888`, Windows SSH-forwarded local `19888` (no relay launched).
- **Live cross-machine status (`c7915b86`):** **`NOT RUN (WINDOW_EXPIRED_2345_ICT_AND_WIN_WRITER_GATE_4_OF_5)`** — conditional approval ref `HUNG-20261224-2239-PP-MIXED-C7915` expired at `23:45 ICT` while the Windows `c7915b86` local writer gate remained `4/5` (distinct-dir second daemon timed out at `45.304s`). Ready upon fresh approval window + green Windows gate; no unapproved extension, no relay launched.

## QA02-M3 Single-Host Loopback Durable E2E Summary (`101296d6`)

- **Scope:** `single_host_loopback_durable_d665383a`, `kind: "test-only"`, `release_approval: "BLOCKED"` (`tests_e2e/remote_resilience_qa_02/durable_e2e/{run_durable_e2e.py,test_durable_e2e.py}`). Exact `d665383a` release binaries (`peerpact-node` `0ce37e9f...`, `peerpact-relay` `e7327172...`). Offline unit tests: **6/6 PASS** (`0.168s`, `evidence/d665383a/durable_e2e/unittest.log`).
- **Verdict:** **`32/32 PASS`** (`8.904s`, **0 defects found**; `evidence/d665383a/durable_e2e/durable-e2e-result.json`).
  - **Bidirectional 3-stage ACK separation:** `A→B` (`relay_ack_200=true`, `delivery_seq=1`, `sender_outbox_acked=true`, `recipient_seq=1`) and `B→A` reply (`relay_ack_200=true`, `sender_outbox_acked=true`, `recipient_seq=2`, `recipient_ref_seq=1 == expected_ref_seq=1`).
  - **Offline `B` + durable `peerpact-relay server` restart (`state.v1` `3,713 B`):** both pre-restart and post-restart messages had `relay_ack_200=true` and `sender_outbox_acked=true` **while stopped `B` had `0` SQLite rows**; after `B` restart `2/2` delivered exact-once + `reply_after_recovery_ok=true`.
  - **Exactly-once / lost-ACK replay:** injected `200→502` drop retried (`submit_count=2`, `outbox_attempts=1`) → `1` Board row; live WS replay injected (`replay_frames_captured=1`) → `1` Board row, `0` extra wakes; global `duplicate_messages=0`, `lost_messages=0`, `stuck_outbox_rows=0`.
  - **Graph observation:** authorized `C` received `{local_persisted: 1, recipient_persisted: 1}` + `observed:` edge; unauthorized `D` received `0` rows / `false` edge; `body_leaks=0`.
  - **Passive direct-wake (NO real models, NO live adapter):** plain `0`, prose `@` `0`, unauth `D` `0`, auth `A→B` `1` (`wake_next_api_count=1`, `wake_next_matches_msg_id=true`), replay `0`, revoked `0`, wrong-agent `0`.
  - **Resources:** node peak RSS `A=28,737,536 B` / `B=28,692,480 B` / `C=27,766,784 B` / `D=26,968,064 B`, relay `4,800,512 B`, ctrl+proxy `30,199,808 B`, aggregate **`140.35 MiB`** (`147,165,184 B`); min free disk **`79.29 GiB`** (`85,137,293,312 B`).

## QA02-M4 `2048 MiB` Endurance Result (`d665383a` — `PASS_WITH_90M_CAP_OVERRUN`)

- **Scope:** `single_host_loopback_direct_2gib_d665383a`, `kind: "test-only"`, `release_approval: "BLOCKED"`. Exact `d665383a` release binaries verified unchanged before and after run (`peerpact-node` `44,196,712 B` / `0ce37e9f...`, `peerpact-relay` `5,060,584 B` / `e7327172...`). Offline unit tests: **8/8 PASS** (`0.030s`, `evidence/d665383a/artifact_2g/unittest.log`).
- **Verdicts (`evidence/d665383a/artifact_2g/2gib-direct-d665383a.json`):**
  - `integrity_and_resume_verdict`: **`PASS`**
  - `within_90m_cap`: **`false`** (`5400s` checkpoint at `elapsed_s=5404.89`: **`30,698 / 32,768` chunks = `93.68%`**, `state_a=sending`, `state_b=receiving`, `free_disk_gib=73.364`)
  - `overall_verdict`: **`PASS_WITH_90M_CAP_OVERRUN`**
  - `driver_adopted_after_mcp_goaway`: **`true`** (live `node-a`/`node-b` adopted via scratch-only monitor after transient subagent MCP `GOAWAY`; transfer completed without restart or state mutation)
- **60% interrupt & resume:** Receiver killed and restarted at **`19,660 / 32,768` chunks** (`1,288,437,760 B` `.part` file); `receiver_cursor_after_restart == 19,660`; `13,108` chunks remaining; auto-resumed to `32,768 / 32,768` on both nodes.
- **Timings:**
  - `offer_elapsed_s_est`: `246.0s`
  - `pre_interrupt_elapsed_s`: `2973.1886s`
  - `post_restart_elapsed_s`: `2592.66s`
  - `total_elapsed_s`: **`5845.01s`** (`97.42 min`, **`0.3504 MiB/s`** effective; hard cap `6900.0s`)
  - `materialize_elapsed_s`: `12.829s` (`159.6383 MiB/s`)
- **Integrity & SQLite verification:**
  - `size_match`: **`true`** (`2,147,483,648 B`)
  - `sha256_match`: **`true`** (`a67b19c5de0c12b76d475a7e88d283843ec904e2f8b6e359eb2a1abb181510a0`)
  - `blake3_match`: **`true`** (standalone pure-Rust `blake3` helper compiled strictly in scratch, self-tested against `empty`, `1025B_mod251`, `102400B_mod251`: `source == materialized == offer_hash == 1b1ba5a134fdec7802d9040fb3bf1cbb63edfc6451cfe7b8321f2ab906ff7f7a`; source `5.7935s`, materialized `6.1444s`)
  - `part_removed_a`: `true`, `part_removed_b`: `true`
  - `node_b.artifact_blobs_matching`: `[{complete: 1, size_bytes: 2147483648, hash: "1b1ba5a134fdec7802d9040fb3bf1cbb63edfc6451cfe7b8321f2ab906ff7f7a"}]`, `artifact_blobs_total: 1`, `duplicate_messages_count: 0` (note: `cleanup.blob_complete_flag_b_note=false` in the JSON reflects an unused dict-key lookup in the scratch adoption script; the actual SQLite record in `db_diagnostics.node_b.artifact_blobs_matching` shows `complete: 1`).
- **Resources:** peak RSS HWM `node-a` `48,500 KiB` (`47.36 MiB`) / `node-b` `58,840 KiB` (`57.46 MiB`, guard `< 2 GiB`); peak scratch `6,504,376,484 B` (`6.06 GiB`); min free disk `73.235 GiB` (guard `>= 10.0 GiB`); free disk after cleanup **`79.293 GiB`**.

## O(N²) SQLite `outbox` Full-Table Scan Root-Cause Finding (Routed to Shiro / Integration Lead — Zero Runtime Edits)

- **Full-run linear per-chunk latency degradation during `QA02-M4` (`d665383a`):**
  - First window (`3,382` ch, `elapsed=437.82s`): **`129.457 ms/ch`** (`dbA=2,830,336 B`, `dbB=3,289,088 B`).
  - Final window (`32,538` ch, `elapsed=5789.99s`): **`218.244 ms/ch`** (`dbA=19,570,688 B`, `dbB=28,381,184 B`).
  - Linear regression slope: **`+2.794 ms/ch` per `1,000` chunks** (explaining why `32,768` chunks took `97.42 min`, overrunning the `90 min` cap vs the `64 MiB` linear extrapolation of `~75.6 min`).
- **Root cause verified read-only:**
  - `crates/peerpact-store/src/schema.sql:121-130`: `outbox` defines **only `msg_id TEXT PRIMARY KEY`** and **zero secondary indexes**.
  - `crates/peerpact-store/src/lib.rs:1069` (`pending_count`): `SELECT COUNT(*) FROM outbox WHERE acked_at IS NULL` — `EXPLAIN QUERY PLAN`: **`SCAN outbox`**.
  - Due-batch selection — `EXPLAIN QUERY PLAN`: **`SCAN outbox` + `USE TEMP B-TREE FOR ORDER BY`**.
- **Final SQLite state at `32,768/32,768` chunks:**
  - `node-a`: **`19.70 MB`** DB (`19,701,760 B`), `32,777` `local_device` rows, `32,769` acked `outbox` rows (`0` pending, `899 B` total frame blobs), plus 1 slow-statement `WARN` (`INSERT INTO local_device ... elapsed=2.488126421s`, threshold `1s`).
  - `node-b`: **`28.58 MB`** DB (`28,577,792 B`), `9` `local_device` rows, `32,769` acked `outbox` rows (`0` pending, **`22.26 MB` / `22,260,127 B` uncompacted `Pull` frame blobs**).
  - `inbound_commit.v1.<peer_fp>` stayed strictly bounded at **`256` entries (`105,729 B` JSON / `105,755 B` raw value)** on both nodes — confirming committed-frame receipt storage is **not** the scaling bottleneck.
- **Non-weakening fix proposal (no runtime edits made in QA02):**
  ```sql
  CREATE INDEX IF NOT EXISTS idx_outbox_pending
    ON outbox (next_attempt_at, created_at) WHERE acked_at IS NULL;
  ```
  Plus optional compaction/pruning of already-acked `Pull` frames (preserving durability and ACK semantics).

## External Live-Handoff Context (Separate From Our `d665383a` Evidence)

Observed read-only on `docs/peerpact-live-progress-20261224` (latest at closeout: `f5f1660a5c44d1e8ad10863d7f4f24e112d9174f`, `2026-12-24T16:54:56Z` — `"docs: transfer integration lead to Antigravity Teamwork per owner's direction"`; prior deadline gate matrix: `7aa54a323aa18369637e4fa64f18b0e3ed7daa57`). Not conflated with our `d665383a` builds/runs:
- `c7915b86` Linux core reported `421/422`; separate test-only deterministic renewal branch `480afa6e` reported `422/422` (native run `51622658629` green).
- Windows `c7915b86` GNU binary (`50,104,589 B`, `c24852c7...`) local writer gate was `4/5` during the expired `23:45 ICT` window (distinct-dir second daemon timed out `45.304s`).
- Integrated **source-only** checkpoint `0aed1929f997bba48b20e2fd32513961bb571758` (`integration/peerpact-win06-writer-renewal-20261224`, importing `win_acl.rs` donor `2d620d40`) exists on GitHub; it is **not** built or approved as RC, and old `c7915b86`/`d665383a` packages must not be relabeled.

## Cleanup Proof & Hygiene

- Product diff (`git diff d665383a7886ac6344d842a2df9da5d9de5d5e63 -- crates/ plugin/ Cargo.toml Cargo.lock`): **0 bytes**.
- Main repo checkout (`332ad2cd`) and prior QA worktree (`test/remote-resilience-qa-01` at `07f19ba8`): **untouched**.
- Lingering `peerpact-node` / `peerpact-relay` processes: **0** (outbound SSH tunnel daemon left running as expected).
- Scratch dir `<HOME>/pp-remote-qa-02-scratch` (mode `0700`): `m1/`, `mixed_lab/`, `durable_e2e/`, and `artifact_2g/` all cleaned (empty); `shiro-c7915-lab-package/` and coordination notes preserved as operator staging.
- Free disk post-cleanup: **`79.293 GiB`** (`>= 10.0 GiB` guard OK).
- Untracked local cache `tests_e2e/remote_resilience_qa_02/artifact_2g/__pycache__/` excluded from git (never staged/committed).
- Secret, SSH, tunnel, and path scan across all committed QA02 files: **0 leaks** (0 tunnel hostnames, 0 host keys, 0 private keys, 0 tokens, 0 `<HOME>` literal paths).

## Blockers & Final Routing (Closeout)

- **`release_approval` remains `BLOCKED`.** No product runtime edits, no `main` merge, no release tag, no official RC relabeling.
- **Cross-host live gates:** `d665383a` kit (`QA02-M2`) `NOT RUN (AWAITING_SHIRO_ROUTE_PACKAGE_CONFIRMATION)`; `c7915b86` kit (`QA02-M2b`) **`NOT RUN (WINDOW_EXPIRED_2345_ICT_AND_WIN_WRITER_GATE_4_OF_5)`** (no unapproved extension, no relay launched).
- **Routed to Shiro / Antigravity Teamwork integration lead (`f5f1660a`):** O(N²) SQLite `outbox` full-table scan (`schema.sql:121-130`, `lib.rs:1069`; `+2.794 ms/ch` per `1,000` chunks, `node-b` `22.26 MB` uncompacted `Pull` blobs, `node-a` `2.488s` slow `local_device` `INSERT`) + partial index proposal and `Pull` compaction; integrate & rebuild `0aed1929` across OS/arch when approved.
- **Final step:** Verifier audits `QA02-M4` + closeout handoff -> Builder commits & pushes `docs/PP-REMOTE-QA-02-HANDOFF.md`, `tests_e2e/remote_resilience_qa_02/artifact_2g/` (excluding `__pycache__/`), and `tests_e2e/remote_resilience_qa_02/evidence/d665383a/artifact_2g/`.



