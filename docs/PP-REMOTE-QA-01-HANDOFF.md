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
| QA branch | `test/remote-resilience-qa-01` | M4 pushed at `4d6638711b002a73ea7a697608e0c9dff1ca149b` |
| Live handoff observed (at M1 start) | `docs/peerpact-live-progress-20261224` | `34dec8154c5b166dd2225472f9ff0c280524f29b` |
| Master plan observed (at M1 start) | `docs/peerpact-team-rc-plan-20261224` | `c0a14069b5252058cb7afbcdf4d13bbc3e8a4dc7` |

Confirmed `docs/PEERPACT_LIVE_HANDOFF.md` on `34dec8154c5b166dd2225472f9ff0c280524f29b` still points to `7bbe64df96850e4728c48aff3d2acc0e88d058b1` (`8b24fad9d71d55f146d0e34dc251883385fbd264`) as the current integration source target.

## Milestone Status Table

| Milestone | Scope | Status | Evidence / Commit |
|---|---|---|---|
| **M1** | Locked release build (`peerpact-node`, `peerpact-relay`), binary manifest, static wake markers, baseline sanity tests | **PASS** (pending verifier audit & commit) | `tests_e2e/remote_resilience_qa_01/evidence/7bbe64df/m1/` |
| **M2** | Direct artifact transfer resume/integrity & committed-frame receipt benchmarks (8 MiB, 64 MiB, conditional 2 GiB) | **NOT RUN** (harness ready; waiting for exclusive CPU/disk after M1 push) | `tests_e2e/remote_resilience_qa_01/artifact/` |
| **M3** | Synthetic 50-node single-host loopback WSS resilience/scale lab (NOT 50 real machines, NOT WAN) | **NOT RUN** (harness ready; waiting for exclusive CPU/RAM after M2) | `tests_e2e/remote_resilience_qa_01/scale50/` |
| **M4** | Two-machine independent acceptance kit (Windows client ↔ Linux durable relay) | **KIT PUSHED / LIVE NOT RUN** (16/16 offline unit tests + preflight-only PASS; live run blocked awaiting approved hosts & sign-off) | Commit `4d6638711b002a73ea7a697608e0c9dff1ca149b` |
| **M5** | Final consolidated audit, routing of defects/follow-ups, and handoff closeout | **NOT RUN** | Pending M2 & M3 |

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

## Cleanup Proof & Hygiene

- Product diff (`git diff 7bbe64df96850e4728c48aff3d2acc0e88d058b1 -- crates/ plugin/ Cargo.toml Cargo.lock`): **0 bytes**.
- Main repo checkout status: `## main...origin/main` (clean, untouched at `332ad2cd9a9272a5b939fc1a89ff8f185b82757d`).
- Lingering `peerpact-node` / `peerpact-relay` processes: **0**.
- Scratch dir `<HOME>/pp-remote-qa-01-scratch` (mode `0700`): `m1/` cleaned (empty).
- Secret scan on M1 evidence logs: **0 matches** (`BEGIN .*PRIVATE KEY`, `ghp_`, `github_pat_`, `GH_TOKEN=`, non-redacted `Authorization: Bearer`); home directory prefix replaced with `<HOME>`.

## Blockers & Next Steps

- **No M1 blockers.** Release binaries are built and verified for M2 and M3.
- **Open live blockers (M4):** Real Windows Client ↔ Linux Durable Relay run remains `NOT RUN` awaiting approved Windows client host, approved Linux durable relay endpoint (SSH forward or external TLS `wss://`), and explicit Hùng/Shiro sign-off.
- **Next:** Verifier audits M1 -> Builder commits & pushes M1 (`docs/PP-REMOTE-QA-01-HANDOFF.md` + `evidence/7bbe64df/m1/`) -> Coordinator grants M2 (`artifact-qa`) exclusive CPU/disk to run live 8 MiB / 64 MiB / conditional 2 GiB artifact transfer benchmarks -> M3 (`scale-qa`) runs N=2, N=8, N=50 synthetic loopback WSS lab -> M5 final closeout.
