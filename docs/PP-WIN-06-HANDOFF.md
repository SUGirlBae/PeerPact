# PP-WIN-06 Handoff — Windows Reliability & Cross-host Acceptance

**Status:** HANDOFF READY (NOT an approved release / NOT an approved RC manifest; live two-host acceptance `NOT_RUN` pending renewed integrated candidate & operator window)
**Branch:** `fix/windows-reliability-06`
**Base commit:** `d665383a7886ac6344d842a2df9da5d9de5d5e63` (`tree c1c3ef929379e1466a0a70cd22ba4d9a1638d4ba`)
**M3 source fix commit:** `2d620d40b474293ca70042841b92b1ea2662ccee` (`tree 5877ea849a03e751b716a933cb3df03c14fc9850`)
**Shared live handoff (read-only anchor):** `docs/peerpact-live-progress-20261224` @ `0496ec9a0912c2f3a73540106bfe5b737b1ba4a4`
**Shiro single-writer lock branch (read-only verification target):** `fix/replica-exclusive-writer-20261224` @ `c7915b86a68e35255ddd088d5663fb311f737dc6` (`tree 8432ffb9235be743a7d6d7bc7a9b4fd3f43ddb5d`)
**Prior handoff:** `docs/PP-WIN-05-HANDOFF.md` (`fix/windows-ci-acl-05` @ `91c8e4af89832bb49d5385fd5c8b1051fd993be6`)

> Security & Hygiene: No credentials, tokens, private keys, raw SIDs, private usernames/paths, or chat payloads appear in this handoff. Production node, external local workspaces, historical trial state (`2f72f9d1`), `main`, and prior milestone branches are untouched.

## Milestone Summary

| Milestone | Scope | Status | Source Commit | Notes |
| --- | --- | --- | --- | --- |
| M0 | Bootstrap isolated worktrees & preserve original `159508430563` failure evidence | DONE | `d665383a7886ac6344d842a2df9da5d9de5d5e63` | Branch `fix/windows-reliability-06` created |
| M1 | Standalone Windows writer-lock suite + baseline (`d665383a`) + Shiro lock (`c7915b86`) verification | DONE | `c7915b86a68e35255ddd088d5663fb311f737dc6` | 6/6 Rust suites PASS (`32/32` tests); E2E: `d665383a` reproduces C6b (`dual_daemon: FAIL`), `c7915b86` passes 4/5 gates (45s startup timeout on `distinct_data_dirs` under unpatched `win_acl.rs`; 90s probe PASS cleanly) |
| M2 | Hosted `windows-latest` redacted diagnostic for QA03 `A init failed` | DONE | `83685c98fa4ab4bd772e532a48777736b5b18e3c` | Run `51614788691` + Run `51616971506`: single culprit **`PSMODULEANALYSISCACHEPATH`** missing under stripped env triggers `22.1s–23.1s` PS 5.1 module-analysis scan (hitting `ACL_TIMEOUT = 10s`); `PSModulePath=""` drops it to **`298.0 ms`** |
| M3 | Minimal root-cause fix + regression + review + local & hosted QA03 | DONE | `2d620d40b474293ca70042841b92b1ea2662ccee` | `REVIEW CLEAR`; hosted MSVC Run `51623302570` / Job `159564240158` (`41/41` P0 + `4/4` QA03, `0` retries) & local GNU `4/4` QA03 (`0` retries, `init` `4.06s` vs `17.51s`); `c7915b86` + `2d620d40` merge-check `5/5 PASS` (`3.61x` faster) |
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

## M3 Root-Cause Fix, Independent Review & Local/Hosted QA03 Verification

- **Source fix commit:** `2d620d40b474293ca70042841b92b1ea2662ccee` (`tree 5877ea849a03e751b716a933cb3df03c14fc9850`) — modifies **ONLY** `crates/peerpact-node/src/win_acl.rs` (`+297 / -19`):
  - `apply_powershell_env_isolation`: sets explicit `PSModulePath=""` (NOT `env_remove`) and `env_remove("PSMODULEANALYSISCACHEPATH")` so PS 5.1 never runs the 22s module-analysis scan or consults an untrusted caller cache path.
  - Prepends `$PSModuleAutoLoadingPreference='None';` and switches `ACL_QUERY_SCRIPT` / `ACL_HARDEN_SCRIPT` from `Get-Acl` / `New-Object` to direct .NET `[System.IO.Directory]`/`[System.IO.File]::GetAccessControl` + `SetAccessControl` (`exit 4` if neither exists), and switches DPAPI scripts from `Add-Type` to strong-named GAC `[System.Reflection.Assembly]::Load('System.Security, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a')` with `HOSTED_RENEWAL_DPAPI_ENTROPY` unchanged.
  - Preserves `#![forbid(unsafe_code)]`, `ACL_TIMEOUT = 10s`, `DPAPI_TIMEOUT = 15s`, exact-2 `fn no_window_command` helpers, reparse/hardlink/owner-only guards, and zero ACL weakening.
  - Adds `powershell_command_clears_module_path_and_works_on_stripped_qa03_env` regression test (dir/file SDDL parity + DPAPI roundtrip under stripped env missing `PSMODULEANALYSISCACHEPATH`, all `< 5s`).
- **Independent security review (`win06-reviewer`):** **`REVIEW CLEAR`** (checked `#![forbid(unsafe_code)]`, Alibaba AST invariants, special-char/`\\?\`/362-char long paths, IL `AccessControlSections = 14`, GAC `Assembly::Load`, zero leaks).
  - Non-blocking LOW pre-existing defense-in-depth note: `ACL_HARDEN_SCRIPT` dispatches on `$kind` without checking `Directory::Exists`/`File::Exists` (same as prior code; optional 1-line check noted for future hardening).
- **Hosted MSVC `windows-latest` (`win25-vs2026` `20261213.340.1`, `x86_64-pc-windows-msvc`, `rustc 1.100.1`):**
  - Branch: `experiment/windows-reliability-06-qa03` @ `e7d4533d5d83ad52796cf4857eede99cff644407` (parent `2d620d40b474293ca70042841b92b1ea2662ccee`, donor `453504a3e0b4056d40af6fea61311a0a3353d714`, workflow-only diff).
  - Run: <https://github.com/SUGirlBae/PeerPact/actions/runs/51623302570> / Job: <https://github.com/SUGirlBae/PeerPact/actions/runs/51623302570/job/159564240158> (**`conclusion: success`**, `16:18:55Z -> 16:39:38Z`).
  - *(Note: first workflow attempt `51621289240` passed `win_acl::` `13/13` and `hosted_renewal::` `6/6`, then tripped `tos_guard` only because `qa03-original/` was checked out nested inside the workspace before Step A; fixed in workflow YAML by moving donor checkout after Step A.)*
  - **Step A — P0 native tests (`41/41 PASS`):**
    - `win_acl::` (`--test-threads=1`): **13/13 PASS** (`24.29s`; `stripped_timings_ms`: `harden_dir=246`, `query_dir=233`, `harden_file=246`, `query_file=233`, `dpapi_protect=217`, `dpapi_unprotect=217` — down from `22,641.5 ms`!)
    - `hosted_renewal::` (`--test-threads=1`): **6/6 PASS** (`69.65s`)
    - `tos_guard`: **11/11 PASS** (`0.41s`)
    - `win_subprocess_git_cache`: **11/11 PASS** (`15.67s`)
  - **Step B — Hosted MSVC release binaries (lab test only, NOT approved RC):**
    - `peerpact-node.exe`: `44,435,456` B, SHA-256 `92e645cbcbef7577169422f9712bc2bf2f8e4b5f26c72c8844532275f634e5df`
    - `peerpact-relay.exe`: `3,911,168` B, SHA-256 `3e6514781406529c51215906f4533da16516ceec7556a6b2f1674263f1f9b25a`
    - `wake-wait-mcp.mjs`: `5,748` B, SHA-256 `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d`
    - `LAB-TEST-CANDIDATE.json` SHA-256: `f3af369abbe5a97dcd593b386c1a95853b78a526e505fa4fe843d9a302c17e75`
    - Artifacts: `QA03-EVIDENCE-2d620d40-Windows-x64` (ID `17784841122`, `9,733` B), `TEST-ONLY-2d620d40-Windows-x64` (ID `17783738146`, `17,348,345` B)
  - **Hosted QA03 (`--volatile-relay`, `0` retries):** `unittest` **18/18 OK** (`0.200s`); **`4/4 PASS`**, `52` checks (`51` PASS + `1` intentional `NOT_RUN` volatile server disk persistence), `first_probe_reliability: PASS`, `probe_anomalies: 0`, `cleanup: PASS`, `children_stopped: true`, `model_invoked: false`, `release_approval: BLOCKED`:
    - `lost-peer-ack-warm`: **PASS 8/8** (`40s`)
    - `lost-peer-ack`: **PASS 8/8** (`44s`)
    - `lost-server-ack`: **PASS 8/8** (`47s`)
    - `matrix`: **PASS 27/28** (`1` `NOT_RUN`, `93s`)
- **Local GNU `2d620d40` verification (`rustc 1.100.1` `x86_64-pc-windows-gnu`):**
  - `cargo fmt --check`: **PASS**
  - `win_acl::`: **13/13 PASS** (`24.04s`; `stripped_timings_ms`: `202–310 ms`)
  - `hosted_renewal::`: **6/6 PASS** (`96.32s`)
  - `tos_guard`: **11/11 PASS** (`0.30s`)
  - `win_subprocess_git_cache`: **11/11 PASS** (`27.46s`)
  - Local GNU release binaries (lab test only):
    - `peerpact-node.exe`: `50,097,429` B, SHA-256 `368d98de257e96bc7f8011746ae6daa283ab7caa73f6739e0631e662a42f31b6`
    - `peerpact-relay.exe`: `11,337,221` B, SHA-256 `53ad47fab93758b2e2985f8749c7a3e358a9d8b42adac54caa5c47d7ac3a5f41`
    - `wake-wait-mcp.mjs`: `5,748` B, SHA-256 `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d`
    - `LAB-TEST-CANDIDATE.json` SHA-256: `66eeafe6526ac7a28318a96d237c9f2a055c4f0021b1dbbbb16088924cea99b4`
  - **Stripped-env fresh `init --name LabA`:** **`4,058.4 ms` (`4.06s`)** vs old `17.51s` (**`4.31x` faster**).
  - **Local QA03 (`--volatile-relay`, `0` retries):** `unittest` **18/18 OK** (`0.170s`); **`4/4 PASS`**, `52` checks (`51` PASS + `1` `NOT_RUN`), `first_probe_reliability: PASS`, `cleanup: PASS`, `children_stopped: true`:
    - `lost-peer-ack-warm`: **PASS 8/8** (`45.2s`)
    - `lost-peer-ack`: **PASS 8/8** (`46.0s`)
    - `lost-server-ack`: **PASS 8/8** (`47.7s`)
    - `matrix`: **PASS 27/28** (`1` `NOT_RUN`, `93.3s`)

## Priority 2 — Single-Writer Per `data-dir` Verification Results (Exact Commit-Bound)

- **Suite:** `tests_e2e/windows_writer_lock/test_writer_lock.py` (Python 3.11+ stdlib only, zero edits to `main.rs` or `bound_auth_cli.rs`).
- **Baseline `d665383a7886ac6344d842a2df9da5d9de5d5e63`** (local GNU release `peerpact-node.exe` `50,099,679` B, SHA-256 `550f6b643a7629fa4e69cf6a3748fb4452f8f2b77ea52969db008864803bbc52`):
  - Report: `writer-lock-d665383a.json` (`9,378` B, SHA-256 `cf874a14845744e6295dfa2d0fdf01ff4fc477c310dd8dff7c32e328622a67e5`, `185,943 ms`, `25/25` reaped, `0` survivors, `temp_cleanup_ok: true`, 0 leaks):
  - `dual_daemon_same_dir_refused`: **FAIL** (expected C6b reproduction: conflicting `serve` started and listened on all 4 `ports_2`, `init` exited `0`, `mcp-stdio` exited `0`, `peerpact.replica-writer.lock` absent).
  - `distinct_data_dirs_parallel`: **PASS**
  - `stop_and_crash_reopen_same_dir`: **PASS**
  - `live_readers_and_mcp_connect_allowed`: **PASS** (`status` `63 ms`, `project-mode` show `unknown_project_not_lock_refused` `4,635 ms`, `mcp-stdio --connect` `86 ms`, `project-mode --confirm` refused `rc=1`)
  - `acl_and_dpapi_not_weakened`: **PASS** (`Everyone:R` and hardlink negatives fail closed; hardlink recovery PASS)
- **Shiro lock branch `fix/replica-exclusive-writer-20261224` @ `c7915b86a68e35255ddd088d5663fb311f737dc6`** (`tree 8432ffb9235be743a7d6d7bc7a9b4fd3f43ddb5d`, local GNU `rustc 1.100.1`):
  - Native Windows Rust tests (`--locked`, **`32/32 PASS`**):
    - `exclusive_replica_writer_preserves_readers_and_releases_on_drop`: **1/1 PASS** (`14.53s`)
    - `project_mode_cli_and_lifetime_replica_lock`: **1/1 PASS** (`10.36s`)
    - `bound_auth_cli::cli_one_writer_per_replica_even_on_different_ports`: **1/1 PASS** (`31.36s`, cleared `15s` `wait_ready()` under full env)
    - `lib win_acl::` (`--test-threads=1`): **12/12 PASS** (`26.14s`)
    - `lib hosted_renewal::` (`--test-threads=1`): **6/6 PASS** (`100.01s`)
    - `test tos_guard`: **11/11 PASS** (`0.34s`)
  - Release `peerpact-node.exe` (`c7915b86`): `50,104,589` B, SHA-256 `c24852c717ea18ed9ceaa9bf4521d142447165e71682fd4949a77cc122a6a204`
  - E2E report: `writer-lock-c7915b86.json` (`9,397` B, SHA-256 `20e10191b2865800960f03445a68d9a3ee9bfbd8397f010ff0c67284215d306a`, `282,590 ms`, `22/22` reaped, `0` survivors, `temp_cleanup_ok: true`, 0 leaks):
    - `dual_daemon_same_dir_refused`: **PASS** (`daemon1_start=33,209 ms`; conflicting `serve` `rc=1` `13,721 ms`, `init` `rc=1` `15,559 ms`, `mcp-stdio` `rc=1` `11,757 ms` — all 3 returned `"local PeerPact replica already open"`, `ports_2_listened=[]`)
    - `live_readers_and_mcp_connect_allowed`: **PASS** (`status` `72 ms`, `project-mode` show `unknown_project_not_lock_refused` `4,230 ms`, `mcp-stdio --connect` `79 ms`, `project-mode --confirm` refused `rc=1` `25,727 ms` `"local PeerPact replica is in use"`)
    - `stop_and_crash_reopen_same_dir`: **PASS** (note: on Windows, `Popen.terminate()` maps to `TerminateProcess`; both restarts preserved lock files & identical `device_fp`)
    - `acl_and_dpapi_not_weakened`: **PASS** (dir `D:PAI(A;OICI;FA;;;LA)`, both lock files `D:PAI(A;;FA;;;LA)`, single hardlink, no reparse; `Everyone:R` and hardlink negatives on `peerpact.replica-writer.lock` fail closed; hardlink `init` recovers)
    - `distinct_data_dirs_parallel`: **FAIL on 45s startup budget** (`daemon2_start` timed out at `45,304 ms`, `exited_early: false`). **Confirmed NOT a writer-lock defect:** standalone 90s probe on the same `c7915b86` binary started both daemons cleanly (`d1=40,703 ms`, `d2=44,508 ms`, `both_alive=true`, `distinct_fp=true`, `4/4` reaped).
- **Throwaway local-only merge compatibility check (`c7915b86` + `2d620d40`, NEVER pushed, worktree removed):**
  - Merge SHA (local detached): `5980266b640f698f35eb61779a4ef64fba581775` (`tree 8aec9b41957eb73847e5f4d5745d3e4c658ecd4d`), **zero conflicts**.
  - `bound_auth_cli::cli_one_writer_per_replica_even_on_different_ports`: **1/1 PASS** (`32.80s` under concurrent CPU build load).
  - Release `peerpact-node.exe` (merge-check): `50,102,207` B, SHA-256 `e650a128e0c42ce4502a353ec197406bb7befab161b7ad397e545b36f041ecea`.
  - **`test_writer_lock.py`: `5/5 PASS` (`3.61x` faster overall!)** — report `writer-lock-merge-c7915b86-2d620d40.json` (`9,523` B, SHA-256 `18afa5fc196374b770c45f0a53a6dfa114fb1a98e72556d85ed713ee0a9f3bfe`, `25/25` reaped, `0` survivors, `temp_cleanup_ok: true`, 0 leaks):
    - Total suite: `282,590 ms` (4/5) -> **`78,374 ms` (5/5)**
    - `daemon1_start`: `33,209 ms` -> **`12,877 ms`** (`2.58x` faster)
    - `daemon2_start`: `timeout 45,304 ms` -> **`10,139 ms`** (`4.4x` faster; `34.9s` headroom under 45s budget)
    - Conflicts `serve` / `init` / `mcp-stdio`: `13,721 / 15,559 / 11,757 ms` -> **`5,048 / 5,284 / 4,163 ms`** (`ports_2_listened=[]`)
    - `project_mode_show` / `project_mode_mutate_negative`: `4,230 / 25,727 ms` -> **`1,470 / 2,211 ms`** (`11.6x` faster mutate refusal)
    - Restarts (terminate / hard-kill): `28,164 / 15,745 ms` -> **`2,893 / 2,916 ms`** (`9.7x` / `5.4x` faster)
    - ACL neg (`setup` / `init` / `serve`): `21,418 / 9,889 / 8,987 ms` -> **`6,384 / 2,781 / 3,071 ms`**
    - Hardlink neg (`setup` / `init` / `serve` / `recover`): `20,921 / 7,900 / 18,042 / 10,317 ms` -> **`9,139 / 2,622 / 5,867 / 3,207 ms`**

## Priority 3 — Cross-Host Two-Machine Acceptance

- **Status:** `OFFLINE PREP DONE` / live two-host **`NOT_RUN`** (aligned with `docs/peerpact-live-progress-20261224` @ `0496ec9a`).
- **Live window note:** Operator approval `HUNG-20261224-2239-PP-MIXED-C7915` (`pp-mixed-c7915-1224`, window expiring `23:45 ICT`) remained **`NOT_RUN`** per Shiro's `23:15 ICT` hold: (1) unpatched `c7915b86` missed the `45s` distinct-dir readiness budget on `win_acl.rs` before M3 landed, and (2) Remote QA02-M4 2 GiB endurance (`d665383a`) was actively running resource-exclusively. Neither the `23:45 ICT` window nor binary provenance was bypassed.
- **Unblocked path forward:** Zero-conflict local merge check (`c7915b86` + `2d620d40`) passed **`5/5`** writer-lock gates (`daemon2_start = 10.1s`, `3.61x` faster overall), enabling Shiro to integrate `c7915b86` + `2d620d40` (and `480afa6e` deterministic renewal test if desired) into the next unified candidate for a renewed two-host acceptance window.
- **Prepared kit:** `tests_e2e/windows_crosshost_prep/prepare_win_client.py` (`48,834` B, SHA-256 `70e7ae74222b65224f2ee91090c6d30d1c36cbba0a3c9b970683046f0f7f7473`) and `tests_e2e/windows_crosshost_prep/README.md` (`6,913` B, SHA-256 `23dc43d65dfd0a70380a76801fbe55c05fbcc72e5f751ec2eeaf7c4399daf375`).
- **Offline self-test:** `python -B tests_e2e/windows_crosshost_prep/prepare_win_client.py --mode self-test` -> **`35/35 PASS`** (exit `0`, zero network sockets, zero node spawns, zero AI model calls).
- **Remote QA branch reconciliation:** `origin/test/remote-resilience-qa-01` (`07f19ba8`) and `origin/test/remote-resilience-qa-02` (`1eaf92df`) are now fetched locally for follow-up manifest-field alignment when Shiro opens the next cross-host window.

## Cleanliness, Scope Boundaries & Protected Assets

- **Diff scope (`d665383a..HEAD`):** Only `crates/peerpact-node/src/win_acl.rs`, `tests_e2e/windows_writer_lock/test_writer_lock.py`, `tests_e2e/windows_crosshost_prep/{prepare_win_client.py,README.md}`, and `docs/PP-WIN-06-HANDOFF.md`. Zero edits to `main`, `crates/peerpact-node/src/main.rs`, `crates/peerpact-node/tests/bound_auth_cli.rs`, `docs/PEERPACT_LIVE_HANDOFF.md`, `fix/replica-exclusive-writer-20261224`, or `fix/windows-ci-acl-05`.
- **Leak scan on `git diff d665383a..HEAD`:** `REAL_SID_HITS: 0`, `ADMIN_PATH_HITS: 0`, `TOKEN_HITS: 0` real tokens (1 regex pattern literal in `prepare_win_client.py` redactor).
- **Protected live assets verified untouched:**
  - Production `peerpact-node.exe` PID `34856`, `http://127.0.0.1:8790/health` = `200`, zero `peerpact-relay.exe`.
  - External reference workspace HEAD `69e0afc52f8209d6c8222a1bd915ea1372a405d4`.
  - Historical WakeTrial state `replica.db` (`2f72f9d1`) = `471,040` B (untouched).
  - Local MCP client config SHA-256 = `913d76a5f3baae7fc622cc1c4dddfcf17624481493b1e2e80b0c4e748ae02d49`.
- **Temporary merge worktree:** Temporary local merge-check worktree removed cleanly after verification.

## Next Steps (For Shiro & Remote)

1. Integrate `2d620d40b474293ca70042841b92b1ea2662ccee` (`win_acl.rs` only) together with `c7915b86a68e35255ddd088d5663fb311f737dc6` (and optionally `480afa6e` deterministic `hosted_renewal` test) on Shiro's next integration branch.
2. Optionally add the 1-line pre-existing defense-in-depth `$kind` vs `Exists` check noted by `win06-reviewer` inside `ACL_HARDEN_SCRIPT`.
3. Once Remote QA02-M4 finishes and Shiro publishes the renewed unified source commit, private endpoint, and operator approval window, execute live cross-host Windows client <-> Linux durable relay acceptance using `tests_e2e/windows_crosshost_prep/prepare_win_client.py` (keeping Linux durable vs Windows volatile strictly distinct).
