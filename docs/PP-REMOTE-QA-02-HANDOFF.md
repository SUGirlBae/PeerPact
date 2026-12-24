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
| QA02 branch | `test/remote-resilience-qa-02` | QA02-M2 `493a5ab0b845c704f80a44825e07bfc0218794e3`, QA02-M1 `49eec5e6cceba34e9b98677bf239611f985b994e`, QA02-M3 `101296d66076ae31e8da9668c46e8f29e038aa4b` |
| Latest Shiro live handoff observed | `docs/peerpact-live-progress-20261224` | M1 start: `afd8dccf018a1ea9082aa2b072860c8ab6a3e3bf` (2026-12-24 22:09 ICT); M3 update: `305f6c94a180cb0c069e8d14ae72ce3e6eb998fe` (`2026-12-24T15:37:49Z`) |

## Milestone Status Table

| Milestone | Scope | Status | Evidence / Commit |
|---|---|---|---|
| **QA02-M1** | Locked offline release build (`d665383a`), `TEST-ONLY` manifest, wake markers, baseline sanity tests, sanitized SSH booleans | **PASS** (verified & pushed) | Commit `49eec5e6cceba34e9b98677bf239611f985b994e`; `tests_e2e/remote_resilience_qa_02/evidence/d665383a/m1/` |
| **QA02-M2** | Mixed-platform lab kit (Windows client ↔ Linux durable relay, fail-closed `TEST-ONLY`) | **KIT PUSHED / LIVE NOT RUN** (10/10 offline unit tests + preflight-only PASS; `live_cross_machine: "NOT RUN (AWAITING_SHIRO_ROUTE_PACKAGE_CONFIRMATION)"`) | Commit `493a5ab0b845c704f80a44825e07bfc0218794e3`; `tests_e2e/remote_resilience_qa_02/evidence/d665383a/mixed_lab/` |
| **QA02-M3** | Single-host loopback durable E2E (`A/B/C/D`, 3-stage ACK separation, offline B + relay restart, lost-ACK replay, graph isolation, passive wake) | **PASS** (32/32 checks, `8.904s`, 0 defects; verified & pushed) | Commit `101296d66076ae31e8da9668c46e8f29e038aa4b`; `tests_e2e/remote_resilience_qa_02/evidence/d665383a/durable_e2e/` |
| **QA02-M4** | `2048 MiB` (`32,768` chunks) artifact transfer endurance & ~60% resume (`>= 10 GiB` disk, `< 2 GiB` RSS, `<= 90 min` / `5400s`) | **IN PROGRESS** (`artifact-qa` granted exclusive CPU/disk in #49) | `tests_e2e/remote_resilience_qa_02/artifact_2g/` |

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
- **Live cross-machine status:** **`NOT RUN (AWAITING_SHIRO_ROUTE_PACKAGE_CONFIRMATION)`**.

## QA02-M3 Single-Host Loopback Durable E2E Summary (`101296d6`)

- **Scope:** `single_host_loopback_durable_d665383a`, `kind: "test-only"`, `release_approval: "BLOCKED"` (`tests_e2e/remote_resilience_qa_02/durable_e2e/{run_durable_e2e.py,test_durable_e2e.py}`). Exact `d665383a` release binaries (`peerpact-node` `0ce37e9f...`, `peerpact-relay` `e7327172...`). Offline unit tests: **6/6 PASS** (`0.168s`, `evidence/d665383a/durable_e2e/unittest.log`).
- **Verdict:** **`32/32 PASS`** (`8.904s`, **0 defects found**; `evidence/d665383a/durable_e2e/durable-e2e-result.json`).
  - **Bidirectional 3-stage ACK separation:** `A→B` (`relay_ack_200=true`, `delivery_seq=1`, `sender_outbox_acked=true`, `recipient_seq=1`) and `B→A` reply (`relay_ack_200=true`, `sender_outbox_acked=true`, `recipient_seq=2`, `recipient_ref_seq=1 == expected_ref_seq=1`).
  - **Offline `B` + durable `peerpact-relay server` restart (`state.v1` `3,713 B`):** both pre-restart and post-restart messages had `relay_ack_200=true` and `sender_outbox_acked=true` **while stopped `B` had `0` SQLite rows**; after `B` restart `2/2` delivered exact-once + `reply_after_recovery_ok=true`.
  - **Exactly-once / lost-ACK replay:** injected `200→502` drop retried (`submit_count=2`, `outbox_attempts=1`) → `1` Board row; live WS replay injected (`replay_frames_captured=1`) → `1` Board row, `0` extra wakes; global `duplicate_messages=0`, `lost_messages=0`, `stuck_outbox_rows=0`.
  - **Graph observation:** authorized `C` received `{local_persisted: 1, recipient_persisted: 1}` + `observed:` edge; unauthorized `D` received `0` rows / `false` edge; `body_leaks=0`.
  - **Passive direct-wake (NO real models, NO live adapter):** plain `0`, prose `@` `0`, unauth `D` `0`, auth `A→B` `1` (`wake_next_api_count=1`, `wake_next_matches_msg_id=true`), replay `0`, revoked `0`, wrong-agent `0`.
  - **Resources:** node peak RSS `A=28,737,536 B` / `B=28,692,480 B` / `C=27,766,784 B` / `D=26,968,064 B`, relay `4,800,512 B`, ctrl+proxy `30,199,808 B`, aggregate **`140.35 MiB`** (`147,165,184 B`); min free disk **`79.29 GiB`** (`85,137,293,312 B`).

## Cleanup Proof & Hygiene

- Product diff (`git diff d665383a7886ac6344d842a2df9da5d9de5d5e63 -- crates/ plugin/ Cargo.toml Cargo.lock`): **0 bytes**.
- Main repo checkout (`332ad2cd`) and prior QA worktree (`test/remote-resilience-qa-01` at `07f19ba8`): **untouched**.
- Lingering `peerpact-node` / `peerpact-relay` processes after QA02-M1/M2/M3: **0** (SSH outbound tunnel daemon left running as expected).
- Scratch dir `<HOME>/pp-remote-qa-02-scratch` (mode `0700`): `m1/`, `mixed_lab/`, and `durable_e2e/` cleaned (empty).
- Secret, SSH, tunnel, and path scan across QA02-M1, QA02-M2, and QA02-M3 committed files: **0 leaks** (0 tunnel hostnames, 0 host keys, 0 private keys, 0 tokens, 0 `<HOME>` literal paths).

## Blockers & Next Steps

- **No QA02-M1 or QA02-M3 blockers.**
- **Open live gate (QA02-M2):** Cross-machine Windows client ↔ Linux durable relay remains **`NOT RUN (AWAITING_SHIRO_ROUTE_PACKAGE_CONFIRMATION)`** pending Shiro route and package confirmation.
- **Next:** Verifier audits this handoff update -> Builder commits & pushes `docs/PP-REMOTE-QA-02-HANDOFF.md` -> `artifact-qa` completes **QA02-M4** (already granted & running: `2048 MiB` endurance, `>= 10 GiB` disk, `< 2 GiB` RSS, `<= 90 min` / `5400s`) -> final QA02-M4 verification & handoff closeout.

