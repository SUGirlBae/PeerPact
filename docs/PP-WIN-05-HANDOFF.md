# PP-WIN-05 Handoff — Windows CI ACL Root Cause & Minimal Fix Checkpoint

> **Status:** Experimental candidate — **NOT approved RC, NOT merged to `main`, NOT released.**
> Shared handoff (`docs/PEERPACT_LIVE_HANDOFF.md`) was NOT edited.

## Branch & Commits

- Base commit (read-only anchor): `7bbe64df96850e4728c48aff3d2acc0e88d058b1` (`experiment/rc-win04-integration-20261224`)
- Fix branch: `fix/windows-ci-acl-05`
- Fix commit (code): `0241783b67be1cf20adb406d4fd21ced5aeb0a34` (`crates/peerpact-node/src/win_acl.rs` only, `266 insertions(+), 17 deletions(-)`)
- Test helper stdout commit: `d665383a7886ac6344d842a2df9da5d9de5d5e63` (`crates/peerpact-node/src/hosted_renewal.rs` `#[cfg(test)]` only, `6 insertions(+), 4 deletions(-)`)
- Diagnostic CI branch (workflow-only): `experiment/windows-ci-acl-05-gate` @ `542ce54ce8b851f5869f524484e0e26b183e51ec`
- Verification CI branch (workflow-only, `0241783b`): `experiment/windows-ci-acl-05-verify` @ `8e12520c9113bc801a2b3bead0b146a712edf204` (run `51592984236` / job `159462651637` — 94/94 tests PASS, Step 9 `grep -F` line-split badge failure)
- Green CI branch (workflow-only, `d665383a`): `experiment/windows-ci-acl-05-green` @ `80306802345b00fd9927a9e8b8dc2818b1842be3` (run `51596765043` / job `159475318797` — **100% GREEN `conclusion: success`, 94/94 tests PASS**)

## P0 Root Cause (Confirmed on Hosted `windows-2025-vs2026`)

Source failure: GitHub Actions run `51584704045`, job `159435113087` (`windows-2025-vs2026`, `c0f2e26e`). Eleven tests failed inside `win_acl::apply()` (`harden_private_dir`) on fresh temp directories under `<USER_SHORT>\AppData\Local\Temp\.tmp...`: 1 `two_node_e2e` artifact resume test, 6 `hosted_renewal` tests, 1 `repair_journal` test, and 3 `win_acl` tests. Only `win_acl::tests::harden_strips_inherited_admin_system_aces_before_setowner_and_rejects_explicit_everyone` passed because it created a child dir and ran `icacls child /reset` (yielding `D:AI(...)`) before calling `harden_private_dir`.

Isolated diagnostic: GitHub Actions run `51588983215`, job `159449345631` (commit `542ce54ce8b851f5869f524484e0e26b183e51ec`, strictly workflow-only on `7bbe64df`, redacted SIDs/paths):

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

## Minimal Fix (`0241783b`, `crates/peerpact-node/src/win_acl.rs` Only)

Zero weakening of `verify_sddl_owner_only`, `verify_owner_and_sddl`, `verify_private_dir`, `verify_private_file`, `verify_single_hardlink`, `reject_reparse_point`, `verify_no_reparse_ancestors`, DPAPI, or `no_window_command`.

1. Added `dacl_allows_harden(dacl_sddl, expected_sid)`: strict `D:` + valid DACL flag allowlist + exact `(...)` 6-field parsing + exact 2-byte `b"ID"` flag chunk match for inherited ACEs; explicit ACEs must be `A` with empty GUIDs and exact owner SID (or `alias_matches`). Empty/NULL/malformed/explicit non-owner/explicit Deny/conditional ACEs fail closed before any mutation.
2. Added pure-ASCII `ACL_HARDEN_SCRIPT` run via `powershell_command()` + `run_bounded_process`: validates UTF-8 hex path, SID, and kind; re-checks existing non-inherited rules (`exit 3` without mutation if non-Allow or non-`$sid`, TOCTOU defense); applies fresh `DirectorySecurity`/`FileSecurity` with `SetAccessRuleProtection($true,$false)` and a single owner `FullControl` rule via `SetAccessControl` (atomic `D:PAI`, avoids non-`AI` `icacls /inheritance:r /grant:r` bug and avoids an empty-DACL window).
3. Updated `apply()` to normalize `absolute` path once (keeping `path` in `remediation_error`), gate with `dacl_allows_harden`, run `ACL_HARDEN_SCRIPT` before optional `icacls.exe /setowner`, and re-verify via `verify_owner_and_sddl`.
4. Added unit/integration regression tests: `dacl_allows_harden_accepts_inherited_and_rejects_explicit_non_owner` and `harden_rejects_explicit_everyone_and_admin_without_mutating_acl`.
5. Independent read-only security review verdict: **REVIEW CLEAR** (0 blocking issues; PS 5.1 empirically verified empty `D:PAI`, NULL DACL, unresolvable SID, conditional `XA` ACE, junction/symlink target isolation, 385-char `\\?\`, 8.3 paths, and special chars).

## Local Windows Verification (`0241783b`, `CARGO_TARGET_DIR=D:\PeerPact-Win05-1224-trial\target`)

| Check | Result |
| --- | --- |
| `rustfmt --check crates/peerpact-node/src/win_acl.rs` | PASS (exit 0) |
| `cargo check --locked -p peerpact-node --all-targets` | PASS (exit 0, 0 new warnings in `win_acl.rs`) |
| `cargo test --locked -p peerpact-node --lib win_acl:: -- --test-threads=1` | PASS (12/12) |
| `cargo test --locked -p peerpact-node --lib hosted_renewal::tests:: -- --test-threads=1` | PASS (6/6) |
| `cargo test --locked -p peerpact-node --test two_node_e2e -- --test-threads=1` | PASS (4/4, incl. artifact 60% resume) |
| `authentic_repair_reopens_original_bound_identities_and_delivers_real_board_both_ways` | PASS (1/1) |
| `cargo test --locked -p peerpact-node --test win_subprocess_git_cache --test tos_guard` | PASS (`win_subprocess_git_cache` 11/11, `tos_guard` 11/11) |

## Hosted GitHub Actions `windows-latest` Verification (100% GREEN `d665383a`)

- **Final P0 Green Run:** [51596765043](https://github.com/SUGirlBae/PeerPact/actions/runs/51596765043) / job `159475318797` (`experiment/windows-ci-acl-05-green` @ `80306802345b00fd9927a9e8b8dc2818b1842be3`, strictly `.github/workflows/windows-ci-acl-05-verify.yml` on exact `d665383a`, `windows-2025-vs2026`, `2026-12-24T13:40:25Z`–`13:49:05Z`, **`conclusion: success`**).
- **Prior Run (`0241783b`):** [51592984236](https://github.com/SUGirlBae/PeerPact/actions/runs/51592984236) / job `159462651637` (`94/94` tests passed; Step 9 badge was `failure` only because `hosted_renewal.rs` `#[cfg(test)]` `icacls` helpers inherited stdout and split libtest's `... ok` line, breaking `grep -F` copied from `rc-win03-native-gate.yml`). Fixed cleanly in `d665383a` by switching those 2 test helpers from `.status()` to `.output().unwrap().status`.

| Step | Check | Run `51596765043` (`d665383a`) | GitHub Step Status |
| --- | --- | --- | --- |
| 5 | `cargo build --locked -p peerpact-node -p peerpact-relay --bins` | built | PASS (`success`) |
| 6 | Explicit modes + signed WebSocket overlap | **2/2 PASS** (`2.89s`, `0.35s`) | PASS (`success`) |
| 7 | `bound_auth` (12/12, `8.96s`) + `two_node_e2e` (4/4, `64.94s`, incl. artifact 60% resume) | **16/16 PASS** | PASS (`success`) |
| 8 | `direct_wake` synthetic two-node mock (`PEERPACT_TRUSTED_WAKE_MOCK_TEST=1`) | **1/1 PASS** (`2.30s`) | PASS (`success`) |
| 9 | `hosted_renewal::tests::` (with unmodified `grep -F "test ... ... ok"`) | **6/6 PASS** (`87.56s`) | PASS (`success`) |
| 10 | `inbound_receipt`, `repair_journal`, `board_receipt`, `graph_observation` | **35/35 PASS** (`25.67s`) | PASS (`success`) |
| 11 | `win_acl::` (incl. 2 new regression tests) | **12/12 PASS** (`24.45s`) | PASS (`success`) |
| 12 | `win_subprocess_git_cache` (11/11, `17.38s`) + `tos_guard` (11/11, `0.47s`) | **22/22 PASS** | PASS (`success`) |
| **Total** | **All targeted suites** | **94/94 PASS (0 failures)** | **100% GREEN (`success`)** |

## Next Steps (P1 Gate — In Progress)

- **P0 Complete:** Root cause confirmed, minimal strictly owner-only fix (`0241783b`) + 2-line test stdout fix (`d665383a`), `REVIEW CLEAR`, local Windows PASS, hosted `windows-latest` **100% GREEN `conclusion: success` (94/94 PASS)**.
- **P1 Gate:** Release build `--locked` of `peerpact-node.exe` and `peerpact-relay.exe`, hash manifest (local lab candidate only, **not** approved RC), DPAPI/restart/rotation, 4 unmodified QA03 (`live_acceptance_03`) cases, `C1–C7`, V2, Graph, worktree, artifact resume, `wake_wait` mock, and clean-lab UX check.

## Deferred Secondary Audit Findings (Out of P0 Minimal Scope)

- `fsutil hardlink list` fails with `exit=1` (Error 3) on >260-char paths even with `\\?\` when `LongPathsEnabled=1` (replace with Win32 `nNumberOfLinks` handle check later).
- `fsutil` stdout uses `String::from_utf8` (OEM codepage risk on non-ASCII paths).
- Drive-relative paths (`C:foo`) bypass `current_dir().join(...)` in `verify_no_reparse_ancestors` / `owner_and_dacl_sddl` / `verify_single_hardlink`.
- `identity.rs:269-279` writes `identity.key` before calling `harden_private_file`.
- `run_bounded_process` discards stderr on non-zero exit and `remediation_error` omits redacted owner/SDDL summary.
- Optional non-blocking nits from `win05-acl-review`: `ace_flags.is_ascii()` guard before `chunks_exact(2)` and extra `dacl_allows_harden` test strings (`D:(A;OICIID;FA;;;WD)`, `D:(D;ID;FA;;;WD)`, `D:NO_ACCESS_CONTROL`, `XA`).

## Preservation

- Zero edits to `main`, `experiment/rc-win04-integration-20261224`, `docs/peerpact-live-progress-20261224`, prior milestone branches, `D:\AI-Community`, production node `PID 34856`, `mcp_config.json`, BYOM configs, or WakeTrial `2f72f9d1`.
- No real AI model calls, no Auth Cards created, no queue replay/reset.
