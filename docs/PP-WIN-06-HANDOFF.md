# PP-WIN-06 Handoff — Windows Reliability & Cross-host Acceptance

**Status:** IN PROGRESS (NOT an approved release / NOT an approved RC manifest)  
**Branch:** `fix/windows-reliability-06`  
**Base commit:** `d665383a7886ac6344d842a2df9da5d9de5d5e63` (`tree c1c3ef929379e1466a0a70cd22ba4d9a1638d4ba`)  
**Shared live handoff (read-only anchor):** `docs/peerpact-live-progress-20261224` @ `33951b11a4a195368a49beb05739501793bc580b`  
**Shiro single-writer lock branch (read-only verification target):** `fix/replica-exclusive-writer-20261224` @ `c7915b86a68e35255ddd088d5663fb311f737dc6` (`tree 8432ffb9235be743a7d6d7bc7a9b4fd3f43ddb5d`)  
**Prior handoff:** `docs/PP-WIN-05-HANDOFF.md` (`fix/windows-ci-acl-05` @ `91c8e4af89832bb49d5385fd5c8b1051fd993be6`)

> Security & Hygiene: No credentials, tokens, private keys, raw SIDs, private usernames/paths, or chat payloads appear in this handoff. Production node, `D:\AI-Community`, `D:\PeerPact-WakeWait-1224-trial` (`2f72f9d1`), `main`, and prior milestone branches are untouched.

## Milestone Summary

| Milestone | Scope | Status | Source Commit | Notes |
| --- | --- | --- | --- | --- |
| M0 | Bootstrap isolated worktrees & preserve original `159508430563` failure evidence | DONE | `d665383a7886ac6344d842a2df9da5d9de5d5e63` | Branch `fix/windows-reliability-06` created |
| M1 | Standalone Windows writer-lock suite + baseline (`d665383a`) + Shiro lock (`c7915b86`) verification | IN_PROGRESS | `c7915b86a68e35255ddd088d5663fb311f737dc6` | No edits to `main.rs` or `bound_auth_cli.rs` |
| M2 | Hosted `windows-latest` redacted diagnostic for QA03 `A init failed` | IN_PROGRESS | `d665383a7886ac6344d842a2df9da5d9de5d5e63` | Separate workflow-only branch `experiment/windows-reliability-06-diag` |
| M3 | Minimal root-cause fix + regression + review + local & hosted QA03 | PENDING | TBD | Wait for M2 verified root cause; no timeout masking or ACL weakening |
| M4 | Cross-host Windows client <-> Linux durable relay prep kit | DONE (OFFLINE PREP) | `d665383a7886ac6344d842a2df9da5d9de5d5e63` | `tests_e2e/windows_crosshost_prep/` (`35/35` self-test PASS); live `NOT_RUN` until Shiro locks source/endpoint/scope |

## Preserved Original Failure Evidence (Priority 1)

- **GitHub Actions Run:** `51606676272` (`experiment/rc-win05-qa03-packages-20261224` @ `336ad27a18a44af5141288d1dca55a32d081cddd`, parent `d665383a7886ac6344d842a2df9da5d9de5d5e63`)
- **Failed Job:** `159508430563` (`lab package windows-latest`, `windows-2025-vs2026`, `10.0.26100`, `x86_64-pc-windows-msvc`, `rustc 1.100.1`)
- **Passed Steps:** Checkout, Python 3.12 setup, source/harness check, `cargo build --locked --release`, manifest generation, offline harness unit tests (`18/18 OK`, `0.196s`)
- **Failed Step:** Step 9 (`Four fresh local QA03 pairs`), `14:48:04Z -> 14:48:16Z` (12s, exit code 1)
- **Evidence Artifact:** ID `17777032402`, ZIP `1,813` B, SHA-256 `bb3e1b2cf8d0a55f9796cb557febaef1752d882ff4dccdbbed38e47a342ea5d4`
  - `LAB-TEST-CANDIDATE.json` SHA-256: `eb819b7326db726a98a6766a3c3e5ae5c1d9d77ac4f7e858a562683a5c60db00`
  - `peerpact-node.exe` (MSVC release): `44,436,992` B, SHA-256 `7b7a3fc81e47745a152083b824b5a423432c6089ad0ed74442d4e00a19e971cd`
  - `peerpact-relay.exe` (MSVC release): `3,911,168` B, SHA-256 `34ad61fd98523a1bdd1cecf4da353f44070538458ed2a510ef0cfff0c7149731`
  - `wake-wait-mcp.mjs`: SHA-256 `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d`
  - `lost-peer-ack-warm.json`: `status: "FAIL"`, `failure: "A init failed"`, `checks: []`, `cleanup: "PASS"`, `children_stopped: true`, `first_probe_reliability: "INCOMPLETE"`, `model_invoked: false`, `relay_storage: "volatile"`
- **Known local comparison baseline (non-hosted):** Local GNU release binary `d665383a` (`50,099,679` B, SHA-256 `550f6b643a7629fa4e69cf6a3748fb4452f8f2b77ea52969db008864803bbc52`) ran `init --name LabA` under `qa03_lab.py`'s stripped `environment(root)` and succeeded (`rc=0`) in `17.51s`. Hosted `159508430563` failed in ~12s with stderr/stdout suppressed by `qa03_lab.py`; root cause NOT yet asserted pending M2 diagnostic run.

## Priority 2 — Single-Writer Per `data-dir` Verification Plan

- Shiro pushed `c7915b86a68e35255ddd088d5663fb311f737dc6` (`fix/replica-exclusive-writer-20261224`) touching `README.md`, `crates/peerpact-node/src/main.rs`, and `crates/peerpact-node/tests/bound_auth_cli.rs`.
- This branch does NOT edit `main.rs` or `bound_auth_cli.rs`.
- We are building `tests_e2e/windows_writer_lock/test_writer_lock.py` and executing it separately against:
  1. Baseline `d665383a` local GNU binary (`550f6b64...`) — expected C6b reproduction.
  2. Exact `c7915b86` checkout (both Shiro's Rust tests and release binary E2E).

## Priority 3 — Cross-Host Two-Machine Acceptance

- **Status:** `OFFLINE PREP DONE` / live two-host `NOT_RUN` — waiting for Shiro's lock validation and explicit source commit, verified private endpoint, scope approval ref, and operator OK before executing live Windows client <-> Linux durable relay acceptance.
- **Prepared kit:** `tests_e2e/windows_crosshost_prep/prepare_win_client.py` (`48,834` B, SHA-256 `70e7ae74222b65224f2ee91090c6d30d1c36cbba0a3c9b970683046f0f7f7473`) and `tests_e2e/windows_crosshost_prep/README.md` (`6,913` B, SHA-256 `23dc43d65dfd0a70380a76801fbe55c05fbcc72e5f751ec2eeaf7c4399daf375`).
- **Offline self-test:** `python -B tests_e2e/windows_crosshost_prep/prepare_win_client.py --mode self-test` -> **`35/35 PASS`** (exit `0`, zero network sockets, zero node spawns, zero AI model calls).
- **Note for Shiro / Remote:** `origin/test/remote-resilience-qa-01` was not yet fetched locally during offline prep; cross-checking Remote's `tests_e2e/remote_resilience_qa_01/` manifest/report field names is queued for final reconciliation once fetched.

## Next Steps

1. Run M2 redacted hosted Windows diagnostic on `experiment/windows-reliability-06-diag` (exact `d665383a` parent).
2. Complete M1 standalone Windows writer-lock suite and test exact `d665383a` + `c7915b86`.
3. Update and push this handoff immediately after each milestone completes.
