# PP-WIN-05 Handoff — Windows CI ACL Fix, Hosted Green Gate & P1 Windows x64 Acceptance

> **Status:** Experimental local lab candidate — **NOT approved RC, NOT merged to `main`, NOT released.**
> Shared handoff (`docs/PEERPACT_LIVE_HANDOFF.md`) was NOT edited.

## Branch & Commits

- Base commit (read-only anchor): `7bbe64df96850e4728c48aff3d2acc0e88d058b1` (`experiment/rc-win04-integration-20261224`)
- Branch URL: https://github.com/SUGirlBae/PeerPact/tree/fix/windows-ci-acl-05
- Fix commit (code): `0241783b67be1cf20adb406d4fd21ced5aeb0a34` (`crates/peerpact-node/src/win_acl.rs` only, `266 insertions(+), 17 deletions(-)`)
- Test helper stdout commit: `d665383a7886ac6344d842a2df9da5d9de5d5e63` (`crates/peerpact-node/src/hosted_renewal.rs` `#[cfg(test)]` only, `6 insertions(+), 4 deletions(-)`)
- P0 green docs checkpoint: `c19a92738a71515657a407704d010fb9ad235785`
- Diagnostic CI branch (workflow-only): `experiment/windows-ci-acl-05-gate` @ `542ce54ce8b851f5869f524484e0e26b183e51ec` ([run 51588983215](https://github.com/SUGirlBae/PeerPact/actions/runs/51588983215) / job `159449345631`)
- Verification CI branch (workflow-only, `0241783b`): `experiment/windows-ci-acl-05-verify` @ `8e12520c9113bc801a2b3bead0b146a712edf204` ([run 51592984236](https://github.com/SUGirlBae/PeerPact/actions/runs/51592984236) / job `159462651637` — 94/94 tests PASS, Step 9 `grep -F` line-split badge failure)
- Green CI branch (workflow-only, `d665383a`): `experiment/windows-ci-acl-05-green` @ `80306802345b00fd9927a9e8b8dc2818b1842be3` ([run 51596765043](https://github.com/SUGirlBae/PeerPact/actions/runs/51596765043) / job `159475318797` — **100% GREEN `conclusion: success`, 94/94 tests PASS**)

## P0 Root Cause (Confirmed on Hosted `windows-2025-vs2026`)

Source failure: GitHub Actions [run 51584704045](https://github.com/SUGirlBae/PeerPact/actions/runs/51584704045), job `159435113087` (`windows-2025-vs2026`, `c0f2e26e`). Eleven tests failed inside `win_acl::apply()` (`harden_private_dir`) on fresh temp directories under `<USER_SHORT>\AppData\Local\Temp\.tmp...`: 1 `two_node_e2e` artifact resume test, 6 `hosted_renewal` tests, 1 `repair_journal` test, and 3 `win_acl` tests. Only `win_acl::tests::harden_strips_inherited_admin_system_aces_before_setowner_and_rejects_explicit_everyone` passed because it created a child dir and ran `icacls child /reset` (yielding `D:AI(...)`) before calling `harden_private_dir`.

Isolated diagnostic: GitHub Actions [run 51588983215](https://github.com/SUGirlBae/PeerPact/actions/runs/51588983215), job `159449345631` (commit `542ce54ce8b851f5869f524484e0e26b183e51ec`, strictly workflow-only on `7bbe64df`, redacted SIDs/paths):

- `USERPROFILE` (`OWNER=S-1-5-18`): `SDDL=D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;LA)(A;;0x100020;;;S-1-15-3-...)` (no `AI` flag).
- `LOCALAPPDATA`, `ENV_TEMP`, `ENV_TEMP_FULL` (`OWNER=S-1-5-32-544`): `SDDL=D:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;LA)` (all inherited, no `AI`).
- Fresh `D1_TEMP_FRESH` (and nested `D2A_TEMP_NESTED`) in `<TEMP>`:
  - BEFORE: `OWNER=S-1-5-21-<DOM>-500`, `SDDL=D:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;LA)` (3 strictly `INHERITED` ACEs, 0 explicit ACEs, no `AI`).
  - `icacls /inheritance:r /grant:r "*<sid>:(OI)(CI)F"` exited `0`.
  - AFTER_GRANT (`OWNER_EQ_SID_AFTER_GRANT=True`; `/setowner` was NOT invoked): **`SDDL=D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;LA)`** — all 3 inherited ACEs were materialized into explicit ACEs instead of stripped.
- Contrasts: `D3_RUNNER_TEMP_FRESH` (no `AI`, `LA` lacked `OICI`) and `D4C_SIM_PASSING_TEST` (`D:AI` after `icacls /reset`) stripped cleanly to `D:PAI(A;OICI;FA;;;LA)`.
- Ruled out: `RUNNER~1` 8.3 short paths, reparse ancestors (`REPARSE_SCAN_DONE`), `LA` alias matching, `/setowner`, and `fsutil` (`exit=0, lines=1`).

## Local Lab Matrix (L1–L7, Redacted, Cleaned Up)

| Scenario | Key Observation |
| --- | --- |
| L1 local `<TEMP>` (`D:AI`) | Dir and file strip cleanly to `D:PAI(A;OICI;FA;;;LA)` / `D:PAI(A;;FA;;;LA)` |
| L2 local `D:\` (no `AI`, no inherited `LA`) | Strips cleanly to `D:PAI(A;OICI;FA;;;LA)` |
| L3 `CREATOR OWNER` parent | `c`, `c\a`, `c\f3.txt`, `c-owner-ba` all strip cleanly to `D:PAI` |
| L4 no-inheritance parent (`TokenDefaultDacl`) | Children get `D:AI` + 3 **explicit** ACEs (`SY`, `BA`, `S-1-5-5-<LOGON>`); `apply()` refuses explicit non-owner ACEs (fail-closed) |
| L5 .NET `SetAccessRuleProtection($true,$false)` | Always emits `D:PAI` (including from `D:P(...)`) |
| L6 path forms | 8.3/tilde and `\\?\` <260 pass `Get-Acl`, `icacls`, `fsutil`; >260 chars pass `Get-Acl` & `icacls`, while `fsutil hardlink list` returns `exit=1` (Error 3) |
| L7 negative controls | Explicit `Everyone` (`WD`) fails closed without mutation; wrong owner repaired by `/setowner`; hardlink count=2 shares SD; junction keeps `isReparse=True` and leaves target untouched |

## Minimal Fix (`0241783b` + `d665383a`)

Zero weakening of `verify_sddl_owner_only`, `verify_owner_and_sddl`, `verify_private_dir`, `verify_private_file`, `verify_single_hardlink`, `reject_reparse_point`, `verify_no_reparse_ancestors`, DPAPI, or `no_window_command`.

1. `win_acl.rs`: Added `dacl_allows_harden(dacl_sddl, expected_sid)` (strict `D:` + valid DACL flag allowlist + exact `(...)` 6-field parsing + exact 2-byte `b"ID"` flag chunk match for inherited ACEs; explicit ACEs must be `A` with empty GUIDs and exact owner SID or `alias_matches`). Empty/NULL/malformed/explicit non-owner/explicit Deny/conditional ACEs fail closed before any mutation.
2. `win_acl.rs`: Added pure-ASCII `ACL_HARDEN_SCRIPT` run via `powershell_command()` + `run_bounded_process`: validates UTF-8 hex path, SID, and kind; re-checks existing non-inherited rules (`exit 3` without mutation if non-Allow or non-`$sid`, TOCTOU defense); applies fresh `DirectorySecurity`/`FileSecurity` with `SetAccessRuleProtection($true,$false)` and a single owner `FullControl` rule via `SetAccessControl` (atomic `D:PAI`, avoids non-`AI` `icacls /inheritance:r /grant:r` bug and avoids an empty-DACL window).
3. `win_acl.rs`: Updated `apply()` to normalize `absolute` path once (keeping `path` in `remediation_error`), gate with `dacl_allows_harden`, run `ACL_HARDEN_SCRIPT` before optional `icacls.exe /setowner`, and re-verify via `verify_owner_and_sddl`.
4. `win_acl.rs`: Added `dacl_allows_harden_accepts_inherited_and_rejects_explicit_non_owner` and `harden_rejects_explicit_everyone_and_admin_without_mutating_acl`.
5. `hosted_renewal.rs` (`d665383a`, `#[cfg(test)]` only): Changed `icacls_grant_everyone_read` and `icacls_remove_everyone` from `.status()` to `.output().unwrap().status` so `icacls` stdout no longer splits libtest's `... ok` line.
6. Independent read-only security review verdict: **REVIEW CLEAR** (0 blocking issues; PS 5.1 empirically verified empty `D:PAI`, NULL DACL, unresolvable SID, conditional `XA` ACE, junction/symlink target isolation, 385-char `\\?\`, 8.3 paths, and special chars).

## Hosted GitHub Actions `windows-latest` Verification (100% GREEN `d665383a`, MSVC)

- **Final P0 Green Run:** [51596765043](https://github.com/SUGirlBae/PeerPact/actions/runs/51596765043) / job `159475318797` (`windows-2025-vs2026`, `x86_64-pc-windows-msvc`, `2026-12-24T13:40:25Z`–`13:49:05Z`, **`conclusion: success`**).
- **Prior Run (`0241783b`):** [51592984236](https://github.com/SUGirlBae/PeerPact/actions/runs/51592984236) / job `159462651637` (`94/94` tests passed; Step 9 badge was `failure` solely due to `icacls` stdout splitting libtest's `... ok` line before `d665383a`).

| Step | Check | Run `51596765043` (`d665383a`) | GitHub Step Status |
| --- | --- | --- | --- |
| 5 | `cargo build --locked -p peerpact-node -p peerpact-relay --bins` | built | PASS (`success`) |
| 6 | Explicit modes + signed WebSocket overlap | **2/2 PASS** (`2.89s`, `0.35s`) | PASS (`success`) |
| 7 | `bound_auth` (12/12, `8.96s`) + `two_node_e2e` (4/4, `64.94s`, incl. artifact 60% resume) | **16/16 PASS** | PASS (`success`) |
| 8 | `direct_wake` synthetic two-node mock (`PEERPACT_TRUSTED_WAKE_MOCK_TEST=1`) | **1/1 PASS** (`2.30s`) | PASS (`success`) |
| 9 | `hosted_renewal::tests::` (unmodified `grep -F "test ... ... ok"`) | **6/6 PASS** (`87.56s`) | PASS (`success`) |
| 10 | `inbound_receipt`, `repair_journal`, `board_receipt`, `graph_observation` | **35/35 PASS** (`25.67s`) | PASS (`success`) |
| 11 | `win_acl::` (incl. 2 new regression tests) | **12/12 PASS** (`24.45s`) | PASS (`success`) |
| 12 | `win_subprocess_git_cache` (11/11, `17.38s`) + `tos_guard` (11/11, `0.47s`) | **22/22 PASS** | PASS (`success`) |
| **Total** | **All targeted suites** | **94/94 PASS (0 failures)** | **100% GREEN (`success`)** |

## P1 Local Candidate Package (NOT Approved RC)

Local host toolchain: `rustc 1.100.1 (20ddd0171 2026-11-25)` (`host: x86_64-pc-windows-gnu`, LLVM 23.1.5; MSVC linker/VS BuildTools absent locally), `cargo 1.100.1 (3acc79c0c 2026-11-05)`, `node v24.22.3`. Release build `cargo build --locked --release -p peerpact-node -p peerpact-relay --bins` exited `0` (13m50s, `CARGO_TARGET_DIR=D:\PeerPact-Win05-1224-trial\target`). Hosted CI covered `x86_64-pc-windows-msvc` (`51596765043`).

Package directory: `D:\PeerPact-Win05-1224-trial\candidate-win-x64\` (`approved_rc: false`, `status: "experimental-local-lab-candidate-not-approved-rc"`):

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `peerpact-node.exe` | 50099679 | `550f6b643a7629fa4e69cf6a3748fb4452f8f2b77ea52969db008864803bbc52` |
| `peerpact-relay.exe` | 11337101 | `dda38fe741a351b6f152fff4755b27196fa5c8806bab3d38962090628d83f0a8` |
| `wake-wait-mcp.mjs` | 5748 | `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d` |
| `LAB-TEST-CANDIDATE.json` | 954 | `598c7e78314e0a4770a1825db03a40f474eca640cb2cc8435b67fa7190f833d6` |
| `SHA256SUMS.txt` | 343 | `ddc0cd8691a1ccea42a1cc8a74b54d4c429fbf99a60215622a611be4fbdc62fd` |
| `E2E-EVIDENCE.json` | 17410 | `f51ff7ac5cb02b4b1660941debc5e239f4a61d5ad5eba1a53b174b83fa86154c` |

## P1 Complete Gate Matrix (`d665383a`, `c19a9273` source-identical)

| Gate | Result | Exact Evidence |
| --- | --- | --- |
| Release `--locked` build (`node` + `relay`, GNU) | **PASS** | exit `0` (`13m50s`), hashes re-verified before & after E2E |
| `peerpact-node --lib` targeted (Suite 4a) | **PASS (55/55)** | `291.24s`: `board_receipt::persistence` 6, `board_receipt::tests` 8, `repair_journal` 10, `graph_observation` 2, `hosted_renewal` 6, `inbound_receipt` 5, `peer::server` 2, `tools` (`inbound_receipt`) 4, `win_acl` 12 |
| `direct_wake::tests::` mock (Suite 4b, `PEERPACT_TRUSTED_WAKE_MOCK_TEST=1`) | **PASS (4/4)** | `4.92s`, zero wrong-session wakes, zero duplicates |
| `peerpact-node` integration (Suite 4c) | **PASS (54/54)** | `bound_auth` 12/12 (`12.52s`), `member_tags_and_graph` 16/16 (`56.38s`), `tos_guard` 11/11 (`0.93s`), `two_node_e2e` 4/4 (`76.65s`, incl. artifact 60% resume), `win_subprocess_git_cache` 11/11 (`50.63s`) |
| `peerpact-relay` (Suite 4d) | **PASS (58/58)** | `lib.rs` 22, `main.rs` 10, `health` 3, `private_server` 0, `relay_opaque` 6, `wire` 17 |
| Plugin `node --test plugin/scripts/*.test.mjs` (22 files) | **PASS (with 1 parallel timing flake)** | Full parallel run: `575/576` (`hook-lifecycle.test.mjs:354` shared-deadline contention under 22-file load); solo rerun `hook-lifecycle.test.mjs`: **25/25 PASS** (`3.55s`) |
| Codex QA03 `live_acceptance_03` (`453504a3`, 7/7 SHA-256 unmodified) | **PASS (18/18 unit; 4/4 live, 51/52 checks)** | `lost-peer-ack-warm` 8/8, `lost-peer-ack` 8/8, `lost-server-ack` 8/8, `matrix` 27/28 (**1 `NOT_RUN`**: `server disk persistence`, Windows durable relay `Unsupported` -> `--volatile-relay` per README). All 5 static `wake_wait` markers `true`, `0` duplicates, `0` pending, `cleanup=PASS`. Initial volatile run hit 1 transient `PermissionError` + 1 `35s` `init` timeout under load; clean retries passed 8/8 each |
| **C1** Fresh `init` auto-harden + V2 bound pair + `@mention` | **PASS** | `O:LAD:PAI(A;OICI;FA;;;LA)` both nodes without manual `icacls` (`18.4s`/`15.5s`), V2 pair `471ms`, `1/1` both ways, `0` dupes |
| **C2** Explicit `P2P-only` | **PASS** | `direct_connections_delta=1`, `relay_connections_delta=0`, `relay_bytes_up_delta=0` |
| **C3** Explicit `Server-only` outage + recovery | **PASS** | `direct_tcp_attempts=0`, `recipient_rows_during_outage=0`, ro-SQLite `outbox_pending_during_outage=1`, post-relay-restart `1`, `0` dupes |
| **C4** Explicit `Hybrid` | **PASS** | Healthy preferred direct; direct drop fell back to approved relay (`relay_bytes_delta=4065`, `unapproved_endpoints_used=0`) |
| **C5** Restart persistence | **PASS** | Same IDs/pins, `7 -> 7 -> 8` IDs, `0` dupes (`8.4s`/`7.5s`) |
| **C6** Lock contention | **PASS (`C6a`), nuance (`C6b`)** | `C6a`: exclusive `project-mode --confirm` fails closed (`exit=1`, ACL intact, daemon healthy). `C6b` observation: second `serve` on distinct ports runs because `main.rs:1171` uses `try_lock_shared` (only `project-mode --confirm` at `main.rs:927` takes exclusive `fs4` lock) |
| **C7** `wake-wait-mcp.mjs` stdio mock | **PASS** | Exposes `["wake_wait"]`; wrong session denied (`isError=true`); non-target `@mention` timed out; signed `wake_target` woke once (`projectionSeq=1`); duplicate replay timed out |
| Clean-lab UX walkthrough | **PASS** | Fresh init `37.4s` (2 nodes), start both `35.8s`, V2 pair `282ms`, stop+switch+start+deliver (`p2p-only` `38.9s`, `server-only` `33.5s`, `hybrid` `39.8s`), reconnect `18ms`, `/health` `200`, `/v1/deck` `200`, `/v1/graph` `200` (`nodes=2, edges=7`) |
| Real WAN / live AI model wake / Windows durable relay | **NOT RUN** | Out of scope / platform `Unsupported` |

## Observed Windows UX Friction (Reported Only — No Scope Creep)

1. Fresh `init` takes ~15–20s per node due to PowerShell 5.1 ACL hardening subprocesses.
2. `project-mode` requires stopping/restarting the daemon per route switch.
3. `peerpact-relay.exe server --state-dir` reports `Unsupported` on Windows (volatile `serve` only).
4. `/health` listens on the metrics port while `/v1/deck` and `/v1/graph` listen on the authenticated MCP port.

## Deferred Secondary Audit Findings (Out of PP-WIN-05 Scope)

- `fsutil hardlink list` fails with `exit=1` (Error 3) on >260-char paths even with `\\?\` when `LongPathsEnabled=1` (replace with Win32 `nNumberOfLinks` handle check later).
- `fsutil` stdout uses `String::from_utf8` (OEM codepage risk on non-ASCII paths).
- Drive-relative paths (`C:foo`) bypass `current_dir().join(...)` in `verify_no_reparse_ancestors` / `owner_and_dacl_sddl` / `verify_single_hardlink`.
- `identity.rs:269-279` writes `identity.key` before calling `harden_private_file`.
- `run_bounded_process` discards stderr on non-zero exit and `remediation_error` omits redacted owner/SDDL summary.
- Optional non-blocking nits from `win05-acl-review`: `ace_flags.is_ascii()` guard before `chunks_exact(2)` and extra `dacl_allows_harden` test strings (`D:(A;OICIID;FA;;;WD)`, `D:(D;ID;FA;;;WD)`, `D:NO_ACCESS_CONTROL`, `XA`).
- `hook-lifecycle.test.mjs:354` parallel deadline flake under 22-file concurrent Node test load (passes 25/25 solo).

## Cleanup & Preservation Verification

- Temporary lab directories `qa03`, `e2e-c1-c7`, `ux-lab`, and `acl-lab` deleted cleanly; `candidate-win-x64\` retained with `E2E-EVIDENCE.json` and `LAB-TEST-CANDIDATE.json` (`approved_rc: false`).
- Process hygiene: ONLY production `peerpact-node.exe` (`PID 34856`, `http://127.0.0.1:8790/health` = `200`) running; zero `peerpact-relay.exe`.
- Preserved untouched: `origin/main` (`332ad2cd9a9272a5b939fc1a89ff8f185b82757d`), `origin/experiment/rc-win04-integration-20261224` (`7bbe64df96850e4728c48aff3d2acc0e88d058b1`), `D:\AI-Community` (`69e0afc52f8209d6c8222a1bd915ea1372a405d4`), `D:\PeerPact-WakeWait-1224-trial\state\replica.db` (`471,040` B), `mcp_config.json` SHA-256 (`913d76a5f3baae7fc622cc1c4dddfcf17624481493b1e2e80b0c4e748ae02d49`). Note: `origin/docs/peerpact-live-progress-20261224` was observed at `c0cc3bca0d3e87a01e09277d05e9cb0261440b74` (updated externally by Shiro; never edited by this task).
- Zero real AI model calls, zero Auth Cards created, zero queue replay/reset, zero `main` merge, zero release.
