# PP-WIN-04 Handoff — Windows x64 Validation of Integrated RC Checkpoint (`13a7fb05`)

**Recipient:** Shiro / Hùng (PeerPact RC integration)  
**Date:** 2026-12-24  
**Status:** **Local Windows x64 candidate validation PASS** — ready for Shiro review (`release_approval: BLOCKED`; NOT approved for production, NOT merged to `main`)

## Branch & Commit Provenance

- Branch: [`feat/windows-rc-validation-04`](https://github.com/SUGirlBae/PeerPact/tree/feat/windows-rc-validation-04)
- Base (Shiro's integrated checkpoint, untouched): `13a7fb05de0a68be14d4c17b8e38f71402c8b7a8` (`experiment/rc-win03-ack-integration-20261224`, `docs/RC_WIN03_DIRECT_ACK_CHECKPOINT.md`)
- Tested code commit (built into the local candidate package & manifest): `4daf513b080c078e72e8e9c32b80892b1bec9179`
  - `8a53d40cf87effb57f3aa5acdafc34215bdf0106` — strip Windows `\\?\` prefix only for ASCII drive letters on `git worktree add` CLI args (`git_collab.rs::git_cli_path_str`), add missing `wake_target: None` in 2 `#[cfg(test)]` `PeerFrame::Board` helpers (`inbound_receipt.rs`, `tools.rs`), align durable `peers.role` updates in 2 donor receipt tests for `checked_durable_peer_role`, update stale committed-`S0` assertion in `member_tags_and_graph.rs` to assert both idempotent zero-write ACK and tampered `ciphertext[0] ^= 0x01` `HashMismatch`.
  - `4daf513b080c078e72e8e9c32b80892b1bec9179` — replace 2 raw `Command::new(...)` calls in `win_acl.rs` (lines 233, 397) with `crate::git_collab::no_window_command(...)` (caught by `win_subprocess_git_cache::production_command_constructors_are_no_window_helpers`).
- Code diff (`13a7fb05..4daf513b`): **5 files changed, `+69/-7`** (`git_collab.rs`, `inbound_receipt.rs`, `tools.rs`, `win_acl.rs`, `tests/member_tags_and_graph.rs`).
- Docs-only handoff commit: adds `docs/PP-WIN-04-HANDOFF.md` on top of `4daf513b` so Shiro can read this report directly on GitHub without rebuilding binaries.
- Untouched invariants: `Cargo.lock` empty diff (`--locked` green), `#![forbid(unsafe_code)]` intact, zero receipt or V2 repair protocol rewrites, zero ACL/owner/hardlink/DPAPI/replay/membership weakening, durable Windows `peerpact-relay server` remains fail-closed (`Unsupported`), zero plaintext fallback.

## Local Unapproved Candidate Package & SHA-256

**Package directory:** `D:\PeerPact-Win04-1224-trial\package\` (executables mirrored to `D:\PeerPact-Win04-1224-trial\bin\`)  
*(Local validation candidate only — NOT an officially signed/approved release manifest.)*

| File (relative to package dir) | Bytes | SHA-256 (lowercase) |
| --- | ---: | --- |
| `PEERPACT-RC-MANIFEST.json` (`schema: 1`, `kind: "rc"`, `commit: "4daf513b080c078e72e8e9c32b80892b1bec9179"`, `windows/x86_64`) | `606` | `271a4fdc087d70705dc4965801be92c10cd017b2fb83ca8005c1ed2a5fa606e9` |
| `peerpact-node.exe` | `50,104,743` | `c63d263bf99acc4d32148a7e0ada6250246033e9c2a02c1864b60b37649ca28e` |
| `peerpact-relay.exe` | `11,337,101` | `c0b968ad8e743f2eb146c1fbed3b988e68d6e10beb5566750b7df7fdd0709767` |
| `plugin/scripts/wake-wait-mcp.mjs` | `5,748` | `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d` |

- Static `wake_wait` markers verified **`true` (5/5)** on all 4 `live_acceptance_03` runs: `/v1/wake/register-wait`, `/v1/wake/wait`, `wake_wait.v1.`, `adapter_name`, `adapter_wait_route`.

## Status Matrix

| Gate / Area | Status | Evidence |
| --- | --- | --- |
| Native Windows x64 `--locked` workspace check & release build | **PASS** | `cargo check --locked --workspace` exit `0`; `cargo build --locked --release -p peerpact-node -p peerpact-relay` exit `0` (`4m 21s`) |
| Windows DPAPI, ACL/owner/hardlink, subprocess deadline, rotation after restart, plaintext rejection | **PASS** | `win_acl` `10/10`, `hosted_renewal` included in filtered `--lib` `65/65`, live `C1` (`acl_tmp_files=0`, widened/wrong-owner/hardlink fail-closed) + `C5` `5/5` (`rotation_and_restart`, `lost_ack_recovery`, `revoke_401`, `revoke_409`, `plaintext_rejected`) |
| Artifact 60% transfer resume after receiver restart (Windows) | **PASS** | `two_node_e2e`: `4 passed; 0 failed` (incl. `artifact_transfer_resumes_at_sixty_percent_after_receiver_restart ... ok`) |
| Windows subprocess `CREATE_NO_WINDOW` & verbatim path hygiene | **PASS** | `win_subprocess_git_cache`: `11 passed; 0 failed` (after `8a53d40` + `4daf513`) |
| Bound V2 auth, membership, graph, dogfood, ToS guard, relay | **PASS** | `bound_auth` `12/12`, `bound_auth_cli` `1/1`, `legacy_membership_scope` `4/4`, `project_team_scope` `5/5`, `member_tags_and_graph` `16/16`, `dogfood_two_node` `1/1`, `tos_guard` `11/11`, bin `project_mode`+`write_control_token` `3/3`, `peerpact-relay` `58/58` |
| Node plugin / PeerUI / wake tests (6 `.mjs` files) | **PASS** | `node --test`: `81 passed; 0 failed` |
| Codex `live_acceptance_03` (`453504a3`, 100% unmodified) | **PASS** | Offline unittest `18/18`; **4/4** live RC-mode runs PASS (`0` probe anomalies, `first_probe_reliability: PASS`, `children_stopped: true`, `cleanup: PASS`, 5/5 wake markers) |
| Live E2E `C1..C7` (modes, PeerUI, DPAPI, V2/membership/graph, mock `wake_wait`) | **PASS** | `e2e-results.json` (`18,914` B, `cb1bead0c070aa4074a3c7c48be0a84ea3af1e80a0981d90a115315e57e749e7`), `154/154` children reaped, `20/20` `49xxx` ports free |
| Windows real-user UX walkthrough (7 steps) | **PASS** | Zero blocking bugs; timings & minor friction recorded below |
| Independent security & scope review | **PASS** | `rc04-reviewer` `REVIEW CLEAR` (#148 on `8a53d40`, #154 on `4daf513`) |
| Durable `peerpact-relay server` on Windows | **PASS (fail-closed)** | Exited `1` with `ErrorKind::Unsupported` (`--volatile-relay` used in `live_acceptance_03`) |
| Durable relay server disk persistence on Windows | **NOT RUN** | Intentionally unsupported / fail-closed on Windows; Linux-first |
| Official RC release approval / Linux & macOS integrated re-run | **NOT RUN** | Outside Windows x64 scope (`release_approval: BLOCKED`) |
| Two-machine live network / NAT / real `wake_wait` / model invocation | **NOT RUN** | No approval / no model calls / old WakeTrial `2f72f9d1` untouched |
| Signed recipient-to-sender receipt (non-test production issuance) | **NOT RUN** | Remains test-only per `docs/RC_WIN03_DIRECT_ACK_CHECKPOINT.md` |

## Codex `live_acceptance_03` (`453504a3`, Byte-Identical Runner)

Runner directory: `D:\PeerPact-Win04-1224-trial\la03-runner\` (pre- & post-run SHA-256 verified identical to `453504a3`):
- `run.py` (`30,827` B): `4c018fccc0df7161b09971acf267976ebd4ea1e6bd3508e7bfbabe257ea710f7`
- `gates.py` (`8,887` B): `3a7bd50b8deaf4236df51096ecf4a4495223f0e7170dc933ef6ddbeae090a531`
- `lab.py` (`20,112` B): `896c54c6c5d2704167dfe60e68fb9a90843d2c095ec89a7517a40368ca17415f`
- `test_acceptance.py` (`12,420` B): `66acc22c3671fb63c652898856269da32c5e1e84a6a03a0baa30a17bc34d0735`
- Offline unittests: **`18/18` PASS** (`0.143s`)

| Case | Exit | Status | First-Probe | Checks | Anomalies | Cleanup | Evidence JSON SHA-256 (`evidence\`) |
| --- | :---: | :---: | :---: | ---: | ---: | --- | --- |
| `lost-peer-ack-warm` | `0` | **PASS** | **PASS** | `8` | `0` | **PASS** (`children_stopped=true`) | `09b600769edc3b22baefa54ae840510206380cafacbd7da56a52f51238fd1475` |
| `lost-peer-ack` | `0` | **PASS** | **PASS** | `8` | `0` | **PASS** (`children_stopped=true`) | `5c45da26fce24c57de962b4ccf5294ee5ece168038d421a6b9e12688cec5c419` |
| `lost-server-ack` | `0` | **PASS** | **PASS** | `8` | `0` | **PASS** (`children_stopped=true`) | `6b30f629eae1ca5c830230d66a05e582216f0d4409eb55d9fff564c19dccc140` |
| `matrix` | `0` | **PASS** | **PASS** | `28` | `0` | **PASS** (`children_stopped=true`) | `079efd3dfa3937496a8617323eb837c0eb3ebb10d47f3cf54bade905286efa37` |

## Integrated E2E (`C1..C7`) & Windows UX Walkthrough

Evidence: `D:\PeerPact-Win04-1224-trial\e2e\e2e-results.json` (`18,914` B, SHA-256 `cb1bead0c070aa4074a3c7c48be0a84ea3af1e80a0981d90a115315e57e749e7`).

- **`C1` ACL/owner/hardlink + durable fail-closed (`PASS`):** widened ACL, wrong owner (`S-1-5-32-544`), and 2-hardlink lock all rejected read-only (`acl_tmp_files=0`, zero mutation); fresh artifacts exact `D:PAI` + `<OWNER_SID>`; `peerpact-relay.exe server` fails closed (`Unsupported`); direct `main.mjs` hint, `8787` collision hint, and stale CAS error all verified.
- **`C2` `P2P-only` + PeerUI (`PASS`):** `direct_tcp`, zero relay fallback on outage, drained on reconnect; `/api/state` and `/api/connection/report` show `p2p_only` rev `1`.
- **`C3` `Server-only` + live PeerUI (`PASS`):** `#transport-mode` pill present, no hardcoded `8787/ui`, zero `direct_tcp` leak, outage `offline_outbox` agreement (`board deferred (transport_unavailable)`), recovered `2` messages; CLI `status` exit `0`.
- **`C4` `Hybrid` + restart + PeerUI (`PASS`):** direct preferred, approved relay fallback, unapproved relay denied, pinned after restart (`3` messages); PeerUI shows `hybrid`.
- **`C5` Windows DPAPI `5/5` (`PASS`):** `rotation_and_restart`, `lost_ack_recovery`, `revoke_401`, `revoke_409`, `plaintext_rejected` (`PEERPACT-HOSTED-RENEWAL-WIN-DPAPI-V1`, `D:PAI`, `0` plaintext leaks).
- **`C6` V2 bound pairing + membership + `/v1/graph` (`PASS`):** fresh lab nodes (`proj-v2-rc04`, `128 ms`), zero touch to `2f72f9d1`; exact repeated `bound-import` idempotent (`bound_auth.rs:401`/`tools.rs:9765`), changed-role replay rejected, wrong-project reply rejected, unpaired project `0` peers, cross-project post `ok: false` (`0` on peer); `/v1/graph` returned `nodes=2, edges=3, flows=3`.
- **`C7` Mock `wake_wait` adapter (`PASS`):** `wake-wait-mcp-runner.mjs` exit `0` against local mock `/v1/wake/wait` (`127.0.0.1:49951`): `initialize`, `tools/list` `["wake_wait"]`, 4-key safe `notice` (no `PRIVATE RAW`), 2nd call `timeout`, extra key inside `data` rejected (`isError: true`), `0` model calls.

### Real-User Windows UX Walkthrough (7 Steps, Zero Blocking Bugs)

| Step | Time | Friction | Observation |
| --- | ---: | --- | --- |
| 1. Install / init | `3719 ms` | Low | Fresh owner-only ACLs and clear remediation hints if widened |
| 2. Create project | `0 ms` | Low–Medium | No explicit `project create` CLI command (created implicitly) |
| 3. Single pairing (V2) | `109 ms` | Low–Medium | 3-step file relay; non-`8787` nodes must pass `--endpoint` / `--mcp-port` |
| 4. Route selection (`P2P`/`Server`/`Hybrid`) | `3398 ms` | Medium | Intentional stop-daemon + `--confirm` + `--expected-revision` safety gates; error text is clear |
| 5. Send / receive | `20 ms` | Low | Fast direct & relay delivery with idempotent ACK |
| 6. Reconnect | `3170 ms` | Low | Automatic drain after outage with zero duplicates |
| 7. Status / PeerUI inspection | `56 ms` | Low | Consistent `transport_policy` on `/v1/deck` (`/api/state`) & `/v1/connection/report` |

## Non-Blocking Notes & Blockers

- **Blockers in PP-WIN-04 Windows x64 scope:** None.
- **Notes for Shiro:**
  1. `GET /v1/graph` (`GraphSnapshot` at `graph.rs:572`) intentionally omits top-level `transport_policy`; `GET /v1/deck` (`/api/state`) and `GET /v1/connection/report` carry it.
  2. Minor follow-up: optional unit test for `git_cli_path_str` (`\\?\C:\...`, `\\?\UNC\...`).
  3. Test-only donor/integration fixes in `8a53d40` + `4daf513` (`+69/-7`) should be reviewed/cherry-picked into the next RC integration branch before official RC manifest freeze.
  4. `peerpact-relay` server disk durability stays Linux-first; WakeTrial `2f72f9d1` still awaits Hùng/Shiro's 5 prerequisites (documented in `PP-WIN-02-HANDOFF.md`).

## Preservation & Cleanup Proof

- Spawned E2E children remaining: **`0`** (`154` spawned/reaped); `all_49xxx_ports_free: true` (`20/20` ports outside excluded TCP ranges).
- Production `peerpact-node.exe`: PID `34856` listening on `8787..8790`, `http://127.0.0.1:8790/health` → HTTP `200`.
- Protected repos unchanged: `D:\AI-Community` (`69e0afc52f8209d6c8222a1bd915ea1372a405d4`), `TM` (`904006c37c939e7701d3e2892fc62dda0db1bd88`), `Win02` (`fb8e8f4f32b71f421406d30cdbd41e1557c50383`), `Win03` (`a22ea307efd7e5b2978574506c47284e55a1d9ba`), `DirectAck` (`fa74d10611cdd3538c608907ebf262f086d35df0`).
- WakeTrial `D:\PeerPact-WakeWait-1224-trial\state\replica.db`: `471,040` B, `mtime=2026-12-24T04:44:13.8850699Z` (unchanged).
- `C:\Users\Administrator\.gemini\config\mcp_config.json`: `2,295` B, SHA-256 `913d76a5f3baae7fc622cc1c4dddfcf17624481493b1e2e80b0c4e748ae02d49` (unchanged).

No tokens, private keys, capabilities, passwords, or bearer values are included in this report.
