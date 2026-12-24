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
| M2 | Hosted `windows-latest` redacted diagnostic for QA03 `A init failed` | DONE | `83685c98fa4ab4bd772e532a48777736b5b18e3c` | Run `51614788691` + Run `51616971506`: single culprit **`PSMODULEANALYSISCACHEPATH`** missing under stripped env triggers `22.1s–23.1s` PS 5.1 module-analysis scan (hitting `ACL_TIMEOUT = 10s`); `PSModulePath=""` drops it to **`298.0 ms`** |
| M3 | Minimal root-cause fix + regression + review + local & hosted QA03 | IN_PROGRESS | TBD | Applying `PSModulePath=""` + direct .NET ACL calls in `win_acl.rs` (`#![forbid(unsafe_code)]`, zero timeout inflation, zero ACL weakening) |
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

## M2 Verified Root Cause — Hosted `windows-latest` `A init failed`

- **Diagnostic branch / run:** `experiment/windows-reliability-06-diag` @ `8323f2e3061b4c9501c192236081cce4b1fe5a40` (parent `d665383a7886ac6344d842a2df9da5d9de5d5e63`, workflow-only `.github/workflows/windows-reliability-06-diag.yml`)
- **Run / Job:** Run `51614788691` / Job `159535692727` (`win25-vs2026` `20261213.340.1`, `x86_64-pc-windows-msvc`, `rustc 1.100.1`, `Python 3.12.10`, `conclusion: success`)
- **MSVC release binary rebuilt:** `peerpact-node.exe` `44,436,992` B (exact size match to `159508430563`), SHA-256 `14e3fe7ced33efa6e391648896a7e7809ef661f820af5b6843dfa61ee0613390`
- **Reproduced `init` outcomes:**
  - `state-A` (cold PS 5.1, stripped `qa03_lab.py` env): `rc=1`, `10,105.6 ms`, `{"error":{"code":"cli_error","message":"helper process timed out"},"ok":false}`, `files=[]`
  - `state-B` (warm PS 5.1, stripped `qa03_lab.py` env): `rc=1`, `10,081.6 ms`, `"helper process timed out"`, `files=[]`
  - `state-C` (full runner env): `rc=0`, **`4,037.1 ms`**, `O:LAD:PAI(A;OICI;FA;;;LA)`
  - Isolation probes `D` (resolved root), `E` (keep profile), `F` (keep temp), `G` (add `SystemDrive`/`COMPUTERNAME`/`USERDOMAIN`/`ALLUSERSPROFILE`/`ProgramData`/`PUBLIC`): all `rc=1` at `~10.08s` (`"helper process timed out"`)
- **Sub-tool timing comparison (stripped env vs full env, both with isolated `PSModulePath`):**
  - **`ACL_QUERY_SCRIPT` (`powershell.exe` `Get-Acl`):** stripped **`22,641.5 ms`** vs full **`493.8 ms`** (**`45.9x` slower**, identical output `D:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;OW)`)
  - `whoami.exe`: stripped `19.0 ms`, full `18.0 ms`
  - `fsutil.exe hardlink list`: stripped `16.6 ms`, full `17.4 ms`
  - `icacls.exe`: `14.8–16.0 ms`
- **Ruled out:** Cold PS 5.1 startup, 8.3 short paths, reparse points (0 found on all ancestors/tools), owner/ACL mismatch, `SystemRoot`, `whoami`, `fsutil`, `icacls`, `profile`, `temp`, and `probe_G` vars.
- **Proven failure mechanism:** Under `qa03_lab.py`'s stripped env (26 of 163 keys), PowerShell 5.1 `ACL_QUERY_SCRIPT` (`Get-Acl`) slows down `45.9x` (`22.6s` vs `0.49s`), exceeding `win_acl.rs`'s hardcoded `ACL_TIMEOUT = 10s` on `harden_private_dir(&data_dir)`.
- **M2b bisection & API parity run (no cargo build):** `experiment/windows-reliability-06-diag` @ `83685c98fa4ab4bd772e532a48777736b5b18e3c`, Run `51616971506` / Job `159543006116` (`win25-vs2026`, `conclusion: success`):
  - **Single culprit env key (11 binary-search probes over 145 stripped keys):** **`PSMODULEANALYSISCACHEPATH`**.
  - **Forward proof (add ONLY `PSMODULEANALYSISCACHEPATH` to stripped env):** `V0_exit0 = 173.3 ms`, `V1_get_acl_dir = 371.8 ms` (down from `23,111.0 ms`, `62.2x` faster), `V2_dotnet_static_dir = 330.7 ms` (down from `21,875.3 ms`, `66.1x` faster), `V3_dotnet_dirinfo = 334.6 ms` (down from `21,970.0 ms`, `65.7x` faster).
  - **Reverse proof (remove ONLY `PSMODULEANALYSISCACHEPATH` from full runner env):** `V2_dotnet_static_dir = 22,118.3 ms` (reproduces the exact ~22s slowdown).
  - **`PSModulePath` mode matrix (stripped env, without `PSMODULEANALYSISCACHEPATH`):**
    - `PSModulePath=""` (explicit empty string): `V0 = 170.4 ms`, `V1_get_acl_dir = 921.6 ms`, **`V2_dotnet_static_dir = 298.0 ms`** (`rc=0`).
    - `PSModulePath` absent (removed): `V1` timeout `10,024.5 ms`, `V2` timeout `10,022.6 ms`.
    - `PSModulePath` full inherited: `V1` timeout `10,027.0 ms`, `V2` timeout `10,015.1 ms`.
  - **Planned fix (no `unsafe`, no timeout inflation, no trusting caller `PSMODULEANALYSISCACHEPATH`):** In `crates/peerpact-node/src/win_acl.rs`, set `PSModulePath=""` explicitly (never remove it!) and switch `ACL_QUERY_SCRIPT` / `ACL_HARDEN_SCRIPT` from `Get-Acl` to direct .NET `[System.IO.Directory]::GetAccessControl` / `[System.IO.File]::GetAccessControl` (+ `SetAccessControl`), plus stripped-env regression tests. Verify DPAPI scripts (`Add-Type` / `System.Security`) and full SDDL parity under `PSModulePath=""`.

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
