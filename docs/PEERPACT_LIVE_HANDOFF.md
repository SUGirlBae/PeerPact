# PeerPact — Live milestone / team handoff

Updated 2026-12-26 03:30 ICT. **Experimental candidate: not approved for production.**
This documentation ledger tracks checkpoints for Shiro, Codex, Antigravity and other nodes. Use exact source commits, not docs-only commits, as binary build inputs. **Latest verified code & CI candidate (`M5.3`):** [`dfa941c844509f5140aab24a1f87bccb8990db6b`](https://github.com/SUGirlBae/PeerPact/commit/dfa941c844509f5140aab24a1f87bccb8990db6b) (`tree ae665af296fe97c8f73ad3a98233d4cf0c7e976c`) — see the bottom section for the authoritative M5.3 ledger, CI `51836737583` (`23/23` `success`), binary SHA-256s, Issue `#10`/`#11` status, and scope boundaries. Historical sections below remain preserved verbatim.

## Start here: current source and latest demonstrated source per platform

**Current frozen P0 lab candidate:** [c7915b86](https://github.com/SUGirlBae/PeerPact/commit/c7915b86a68e35255ddd088d5663fb311f737dc6), source tree `8432ffb9235be743a7d6d7bc7a9b4fd3f43ddb5d`, writer fence regression native Linux/Windows/macOS PASS, Linux release QA03 and V2 UI PASS. Actual two-host Linux transport and writer fence now PASS 9/9 on current source; prior d665383a retains broader native acceptance, distinct. **No release approval yet.**

| Platform | Latest demonstrated source | Evidence and remaining gate |
|---|---|---|
| Linux x86_64 | [d665383a](https://github.com/SUGirlBae/PeerPact/commit/d665383a7886ac6344d842a2df9da5d9de5d5e63) | Exact local release build + QA03 4/4, 52/52, V2 UI 1/1 PASS. Binary bytes identical to 7bbe64df tested base (1001 Rust / 74 focused UI); independent hosted release/QA03 green. |
| Windows x64 local | [d665383a](https://github.com/SUGirlBae/PeerPact/commit/d665383a7886ac6344d842a2df9da5d9de5d5e63) | Native P0 94/94 green; P1 GNU release candidate, QA03 4/4 cases after documented retries, 51/51 runnable checks PASS, Windows durable persistence deliberately NOT RUN. C1–C7 and mock wait PASS per independently verified final evidence; C6b shared daemon nuance open. Hosted MSVC release QA03 run red, investigation pending. |
| macOS ARM64 + Intel x64 | [d665383a](https://github.com/SUGirlBae/PeerPact/commit/d665383a7886ac6344d842a2df9da5d9de5d5e63) | **Native macOS 15: 82/82 each**, build and all 9 tested suites pass on both architectures. [Run 51601571984](https://github.com/SUGirlBae/PeerPact/actions/runs/51601571984); not a release package or WAN test. |

Codex is temporarily resting; do not request more work until Hùng says available. Shiro owns integration and Linux/macOS, Antigravity Windows owns PP-WIN-05 hosted-runner ACL diagnosis. Hùng opened a separate Antigravity Remote with fresh context: PP-REMOTE-QA-01, branch test/remote-resilience-qa-01, owns independent artifact resume/throughput gates (8 MiB, 64 MiB, then 2 GiB if resource-safe), 50-node lab and mixed-platform acceptance preparation. Its handoff belongs in docs/PP-REMOTE-QA-01-HANDOFF.md on its own branch. No duplicate product runtime changes. Real independent Windows-client/Linux-durable-relay WAN dogfood and verified recipient-signed proof remain OPEN. The Linux relay-only persistence result and Windows client/volatile-lab result are not a mixed-platform test. No production changes.

## Previously proven Linux source (c0f2e26e)

- [Integrated source c0f2e26e](https://github.com/SUGirlBae/PeerPact/commit/c0f2e26eab08c65a7b48355b6510e6e83fd26d6f) on `experiment/rc-win03-ack-integration-20261224`; exact source tree `c6e8597cfebf308d505c24678d4d3a1b7eac141c`.
- Integrated Windows hardening and direct lost-ACK donor `fa74d106`, repair journal, signed receipt foundation and durable project authorization. Subsequent changes `61c44116` and `c0f2e26e` correct test fixtures only.
- Linux `cargo check --locked --offline -j1 -p peerpact-node --all-targets` PASS after wake-target fixture correction; full latest node Rust unit suite **422/422 PASS**; selected repair/receipt/Graph/wake/direct ACK subset **41/41 PASS**, included in 422, not additive.
- Native Linux x86_64 locked release build of node and relay PASS (19m28s), tested using exact source. Package is a lab candidate, not approved RC.

## New live acceptance milestone: 4/4 scenarios, 52/52 individual checks

Linux x86_64, two genuine independent node processes and a durable loopback relay on one host. Codex QA03 harness at `453504a3e0b4056d40af6fea61311a0a3353d714`: all seven files verified against Git; sole harness difference is BASE commit anchor in lab.py (from fb8e8f4 to c0f2e26e). Offline harness contract tests 18/18 PASS. Four live cases:

| Case | Result | Evidence |
|---|---|---|
| Direct lost ACK warm | PASS, 8 checks | [JSON](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/tests_e2e/live_acceptance_03/evidence/c0f2e26e/linux-x86_64/lost-peer-ack-warm.json) |
| Direct lost ACK cold | PASS, 8 checks | [JSON](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/tests_e2e/live_acceptance_03/evidence/c0f2e26e/linux-x86_64/lost-peer-ack.json) |
| Server lost ACK | PASS, 8 checks | [JSON](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/tests_e2e/live_acceptance_03/evidence/c0f2e26e/linux-x86_64/lost-server-ack.json) |
| P2P / Server / Hybrid matrix, durable mailbox restart | PASS, 28 checks | [JSON](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/tests_e2e/live_acceptance_03/evidence/c0f2e26e/linux-x86_64/matrix.json) |

All four report cleanup PASS, children stopped, first probe PASS, same IDs/pins, no model calls. Matrix: 12 IDs per replica, 3 correlated replies, zero duplicates/pending; durable mailbox persists across server restart. Lost ACK cases reaccept exact frame as zero-write, no duplicate Board/mention. This is synthetic short-code pairing, **not WAN**, V2 repair in the harness, live model wake or signed recipient-to-sender proof. V2 repair and receipt were separately demonstrated in Rust lab tests.

## Exact Linux lab binaries (no release approval)

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| peerpact-node | 44253512 | `12b81bf4bd39bff755feaeea77b89156b6939e0433e7519255a6f6fc014f53aa` |
| peerpact-relay | 5309768 | `b742031b49f69d610b0f28c589425de59c2fa79f9b4cebbe9515b72719e4b78f` |
| wake-wait-mcp.mjs | 5748 | `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d` |

Lab manifest SHA256 `880ec9dc9c9193a54aa42891567cbbd3eb2cacd3d84a5d63ec1dc6627063fa55`. [Manifest](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/tests_e2e/live_acceptance_03/evidence/c0f2e26e/linux-x86_64/LAB-TEST-CANDIDATE.json), [evidence hashes](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/tests_e2e/live_acceptance_03/evidence/c0f2e26e/linux-x86_64/SHA256SUMS). The adapter is hashed but not executed by QA03. Do not relabel the lab package as official RC or upgrade an existing node on this evidence.

## Native gates in progress

[Native CI run 51584704045](https://github.com/SUGirlBae/PeerPact/actions/runs/51584704045), workflow-only commit `1e93be491dcce24c654464c4aa5ee6a6dbc46c48` with exact parent c0f2e26eab08c65a7b48355b6510e6e83fd26d6f. Windows build, explicit modes and WSS, 12/12 bound-pairing tests, 3/4 two-node tests, synthetic wait 1/1 passed. Windows remaining failures are actual ACL verification/hardening on the hosted-runner temp directories: 1 artifact test, 6 hosted-renewal tests, 1 V2 repair test, 3 ACL tests; targeted 34/35 and win_acl 7/10. Do not loosen owner-only checks to pass. Determine whether explicit non-owner ACEs are injected by fixture/runner or the verifier misreads valid ACLs; isolate with observed SDDL category and fresh test folders before fix. macOS job subsequently cancelled before steps; replacement macOS-only run linked at the top. Antigravity is responsible for Windows PP-WIN-04; Codex independent QA-04; Shiro integration, common runtime and source evidence.

## Next milestones / blockers

1. Native Windows ACL/DPAPI fix and real rerun; macOS exact gate.
2. Exact integrated Windows/Linux build and hash-pinned independent cross-machine acceptance, only approved fresh lab contexts.
3. Signed Board recipient proof egress/negotiation and protected V2 repair live authority remain incomplete; actual host mention not yet proven across real machines. Keep old pending rows HOLD/UNKNOWN. No automatic resend, re-pair, new auth card, old data or production changes; no main merge or release.
4. Re-run integrated artifact resume/throughput, 50-node and team workflow gates as appropriate. Preserve outcome evidence; do not skip stages or claim tests from older commits apply to new source.

This handoff contains only public source metadata and synthetic test evidence, no real node data, credentials, or operator-private paths. Follow the product plan branch `docs/peerpact-team-rc-plan-20261224` for longer-term scope.


## 19:38 ICT addendum — PP-WIN-04 delivered, selected changes integrated

**Latest source candidate (pending integrated tests):** [7bbe64df](https://github.com/SUGirlBae/PeerPact/commit/7bbe64df96850e4728c48aff3d2acc0e88d058b1), branch `experiment/rc-win04-integration-20261224`. Source tree `8b24fad9d71d55f146d0e34dc251883385fbd264`. Preserves c0f2e26e's stronger stale-cache membership test, selects only the 3 non-overlapping files from Antigravity's 8a53d40 and 4daf513: Windows verbatim drive path normalization for Git worktree command, CREATE_NO_WINDOW helper for validated PowerShell/system tools, and previous-session committed retransmit zero-write plus tampered-frame reject test. Linux full core/integration tests started against this exact change; no new package yet.

Antigravity [PP-WIN-04 handoff](https://github.com/SUGirlBae/PeerPact/blob/feat/windows-rc-validation-04/docs/PP-WIN-04-HANDOFF.md) reports source **4daf513b080c078e72e8e9c32b80892b1bec9179**, local native Windows x86_64 4/4 QA03, 52/52 checks, C1–C7 E2E all PASS, 65/65 filtered core, ACL 10/10, two-node artifact 4/4, Git subprocess 11/11, 81 UI tests. Shiro independently read exact supplied local handoff and recomputed file sizes/hashes of all package members and E2E JSON; all matched. This is that donor's local candidate, not the latest integration or official release.

| Windows donor artifact | Byte | SHA-256 |
|---|---:|---|
| node | 50104743 | `c63d263bf99acc4d32148a7e0ada6250246033e9c2a02c1864b60b37649ca28e` |
| relay | 11337101 | `c0b968ad8e743f2eb146c1fbed3b988e68d6e10beb5566750b7df7fdd0709767` |
| wake adapter | 5748 | `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d` |
| local candidate manifest | 606 | `271a4fdc087d70705dc4965801be92c10cd017b2fb83ca8005c1ed2a5fa606e9` |
| E2E evidence | 18914 | `cb1bead0c070aa4074a3c7c48be0a84ea3af1e80a0981d90a115315e57e749e7` |

**Open hosted-runner compatibility issue / Antigravity:** [Windows CI job](https://github.com/SUGirlBae/PeerPact/actions/runs/51584704045/job/159435113087) on c0f2e26e failed strict ACL checks across fresh tempfile roots, six hosted renewal, one artifact and one V2 repair, three ACL tests. Local Windows passed on a nearby donor tree; that does not settle hosted runner or other Windows ACL environments. Please investigate on separate branch from 7bbe64df. Reproduce in a synthetic private test directory, compare owner SID category and explicit/inherited ACE shape before/after hardening without logging private SIDs/paths, verify a deliberately widened ACL still fails closed; distinguish fixture setup from correctness of owner-only ACL. No global ACL changes, no security weakening, no existing state changes. Keep Shiro's common runtime and test changes intact. Codex owns independent regression evidence and can use 7bbe64df as a new explicit source candidate after recording previous exact results. macOS job cancelled (no steps); replacement run on current commit linked at the top. Handoff always records exact completed milestone; no need to wait for release.


## 20:09 ICT milestone — integrated PP-WIN-04 Linux gate PASS

[519/519 tests with exact commands and suite counts](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/docs/evidence/PEERPACT_7bbe64df_LINUX_TESTS.md). All selected suites passed, including Git worktree/checkpoint, previous-session replay, Board, Graph, V2, WSS, team scope, and artifact interruption/resume. No ignored tests in these suites. Locked/offline release build now running on 7bbe64df. No new binary hash yet, no release approval. Native macOS-only replacement job also cancelled before steps; older native green b1b0f456 remains distinct. Windows CI ACL investigation and Remote QA ongoing.


## 20:36 ICT milestone — exact 7bbe64df Linux release build + QA03 PASS

Locked offline release build PASS (17m20s) from exact tree `8b24fad9d71d55f146d0e34dc251883385fbd264`, clean checkout. SHA-256 verified on all three files. This is a test package, not release approval.

| File | Bytes | SHA-256 |
|---|---:|---|
| peerpact-node | 44272112 | `9a8f55dac24774b19d770ace8b99cba09cc220a1675a27666189ea67aa7469d9` |
| peerpact-relay | 5309768 | `b742031b49f69d610b0f28c589425de59c2fa79f9b4cebbe9515b72719e4b78f` |
| wake-wait-mcp.mjs | 5748 | `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d` |

[Lab manifest](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/tests_e2e/live_acceptance_03/evidence/7bbe64df/linux-x86_64/LAB-TEST-CANDIDATE.json) SHA256 `b3353c67fb9170ff1f220a709c2039699c9304f616b5e0b3f2d071b941e4f40a`; [evidence hashes](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/tests_e2e/live_acceptance_03/evidence/7bbe64df/linux-x86_64/SHA256SUMS).

- [Direct lost ACK warm](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/tests_e2e/live_acceptance_03/evidence/7bbe64df/linux-x86_64/lost-peer-ack-warm.json): 8/8.
- [Direct lost ACK cold](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/tests_e2e/live_acceptance_03/evidence/7bbe64df/linux-x86_64/lost-peer-ack.json): 8/8.
- [Server lost ACK](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/tests_e2e/live_acceptance_03/evidence/7bbe64df/linux-x86_64/lost-server-ack.json): 8/8.
- [Three route modes + durable restart](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/tests_e2e/live_acceptance_03/evidence/7bbe64df/linux-x86_64/matrix.json): 28/28.

Four actual separate process scenarios on one Linux host, **52/52 checks**, first probe PASS and cleanup PASS for every case, same IDs/pins, 12 IDs per replica in matrix, zero duplicates/pending. Synthetic short-code pairing, not WAN or V2 repair, recipient-signed proof, real AI invocation or production approval. Adapter hashed/static marker only. Earlier c0f2e26e results are retained separately.

### Parallel team status, observed on GitHub

- [PP-WIN-05 donor handoff](https://github.com/SUGirlBae/PeerPact/blob/e36901de3b65a2111a9d565439dea7ada9fd44f0/docs/PP-WIN-05-HANDOFF.md): fix `0241783b67be1cf20adb406d4fd21ced5aeb0a34`; report identifies inherited ACE materialization and reports local ACL 12/12, hosted renewal 6/6, artifact E2E 4/4, repair 1/1. Independently observed native hosted [run 51592984236](https://github.com/SUGirlBae/PeerPact/actions/runs/51592984236/job/159462651637): build, modes, pairing, synthetic wait, ACK/V2/receipt/Graph, ACL and subprocess gates PASS, **DPAPI test suite 6/6 PASS** (112.02s); CI step failed ONLY because its literal grep expected a contiguous `... ok` for `malformed_missing_lock_and_unsafe_modes_fail_closed`, which printed `icacls` subprocess lines before the final `ok`. All required tests ran and passed. Workflow exit remains red; fix the workflow evidence parser or run that case separately and validate exactly one passed result with exit status. Do not weaken the test or bypass the gate. Antigravity Windows owns this follow-up and release candidate gate.
- [Remote QA handoff](https://github.com/SUGirlBae/PeerPact/blob/0fc59bfe2da8263311202c6972b73b1cba6d3624/docs/PP-REMOTE-QA-01-HANDOFF.md): independent release build, artifact baseline resume 1/1 and relay 69/69 reported PASS on 7bbe64df; separate compiler/toolchain means different binary hashes, not a mismatch against Shiro's package. M4 offline kit 16/16, live NOT RUN. M2 benchmark and M3 scale remain in progress; no real WAN or model claim.

**CI log audit correction:** Actual native run 51592984236 had `test result: ok. 6 passed; 0 failed; 0 ignored` in hosted renewal/DPAPI, `35/35` direct/repair/receipt/Graph tests, `12/12` ACL, `11/11` subprocess and `11/11` ToS. The job's red status comes from its post-test grep guard, not a runtime DPAPI failure. The grep used a single-line exact test-name match; successful test stdout was interleaved. Treat the suite result as PASS and the overall CI workflow as FAIL pending a robust guard rerun. No production approval.


## 20:44 ICT milestone — PeerUI V2 user workflow on exact package

Reviewed focused UI tests: 73/73 plugin UI/Graph/worktree/session checks passed; combined command had one setup failure because the E2E tool could not locate its binary. Re-ran that exact `tests_e2e/bound_auth_ui.test.mjs` separately with `PEERPACT_E2E_NODE_BIN` and `PEERPACT_E2E_RELAY_BIN` pointing at the verified 7bbe64df Linux package and `PEERPACT_UPDATE_OFFLINE=1`, **1/1 PASS** (3.13s). Fresh two actual local nodes and two UI instances: V2 card opening/reply/pin, idempotent import, refusal of role replacement and legacy overwrite, and both directions of Board messages through UI. No model, WAN, old identity or user data. Thus 74/74 distinct reviewed UI and live V2 checks across two invocations. Supports user-level communication gate, not production approval.

The broader all-plugin JS run was interrupted before its final summary, with execution review flagging an unverified external HTTP destination. Do not count it as passed or bypass the restriction. One partial timeout-test result requires a standalone reviewed fixture rerun; relevant UI-only tests above use synthetic loopback. Supporting Rust suite is still running.


## 20:45 ICT milestone — supporting Rust workspace 482/482 PASS

On exact 7bbe64df tree, `cargo test --locked --offline -j1 --workspace --exclude peerpact-node` exited 0, compile 3m30s, no failed or ignored tests. Supporting suites: crypto 69, proto 48, relay 69, relay-core 2, store 63, sync 142, transport 89 = **482/482**. Combined with previously verified 519 distinct node core/selected integration tests = **1001/1001 actual Rust tests passed** for this source (not all node integration test binaries; not additive with Remote's separate rerun). 74 focused UI/live V2 and 52 QA03 acceptance checks also pass, separately counted. All test scope limits above remain. Disk budget 2.3 GiB remaining; preserve minimum 1.5 GiB, no additional heavy build before cleaning generated outputs or selecting safe resources.


## 21:07 ICT milestone — Windows P0 green and independent M2/M3 QA

### Windows candidate

Antigravity's [PP-WIN-05 handoff](https://github.com/SUGirlBae/PeerPact/blob/c19a92738a71515657a407704d010fb9ad235785/docs/PP-WIN-05-HANDOFF.md) records correction of test stdout handling in `d665383a7886ac6344d842a2df9da5d5e63`. Independent GitHub compare confirms this source is three commits ahead of 7bbe64df, zero behind, with only Windows ACL code, Windows-only test helpers, and donor docs changed. Workflow-only child `80306802345b00fd9927a9e8b8dc2818b1842be3` [run 51596765043](https://github.com/SUGirlBae/PeerPact/actions/runs/51596765043/job/159475318797) independently verified success of every required native job step: **94/94 targeted tests per donor report, actual CI conclusion success**. The DPAPI stdout guard no longer fails. This is the next candidate for integration after P1 local release/QA03 and independent source review, not a release. Linux 7bbe64df build/test hashes remain distinct.

### Remote independent QA

[PP-REMOTE-QA-01 handoff](https://github.com/SUGirlBae/PeerPact/blob/07f19ba8b2841f449d5e2ad0be75f1c89f084448/docs/PP-REMOTE-QA-01-HANDOFF.md), source 7bbe64df, independent Linux builds: 8 MiB direct, 8 MiB relay gap and 64 MiB direct resume/integrity PASS, 0 duplicates/pending. [Benchmark evidence](https://github.com/SUGirlBae/PeerPact/blob/07f19ba8b2841f449d5e2ad0be75f1c89f084448/tests_e2e/remote_resilience_qa_01/evidence/7bbe64df/artifact/bottleneck-breakdown.json) confirms 64 MiB ~0.4763 MiB/s steady; apparent bottleneck is serial chunk/round-trip overhead (60.2% residual estimate), 4 fsyncs and fixed 20 ms pacing; commit receipt update estimated only 5.4%. Do not disable durability or rewrite transport to improve a benchmark. 2 GiB NOT RUN on exact current commit: extrapolated 75.62 minutes exceeds prior 25-minute budget. Earlier source proof is distinct.

[50-node WSS evidence](https://github.com/SUGirlBae/PeerPact/blob/07f19ba8b2841f449d5e2ad0be75f1c89f084448/tests_e2e/remote_resilience_qa_01/evidence/7bbe64df/scale50/scale-n50-result.json) verified by reading JSON: 25/25 checks, all 50 nodes connected; 30s idle zero drain polling, durable relay restart 8/8 deliveries across four offline nodes, no duplicates/lost/stuck messages. Observers 16/16 both metadata phases, 17th rejected 403, no body/unauthorized metadata leak. Target mention exactly one passive wake, zero unexpected wake/replay/revoked, aggregate peak ~1.43 GiB RSS. Single-host synthetic N-process test, not 50 actual machines or real model wake. M4 live two-machine kit is ready but not executed. Source/benchmarks pushed by Remote.

### Coordination / next gates

- Antigravity Windows continue P1 on exact d665383a (release SHA manifest, QA03 4 cases, C1–C7); keep scope isolated. No main or real trial changes.
- Remote QA: if actively available, proceed with the already-authorized synthetic 2 GiB endurance test on exact 7bbe64df only, with fresh isolated loopback state, existing 10 GiB minimum free disk, measured stop at 60% + restart, verified BLAKE3 and exact integrity, hard cap 90 min including cleanup, no paid service or model, abort safely if resource threshold/remaining time insufficient. Report/push result even if incomplete; no claim for newer source. If not feasible, leave HELD as measured. M4 live must wait for matching verified Windows/Linux packages and confirmed private host route and operator approval, do not change old nodes or use public endpoint automatically.
- Shiro: inspect measured artifact bottleneck on a separate experiment without sacrificing crash durability; focus native macOS gate and exact Windows/Linux integration first. No release/RC manifest approval. Existing historical trial remains HOLD; recipient-signed proof egress and real AI wake remain open.


## 21:12 ICT checkpoints — experiment source saved and macOS pinned runner gate

- [TCP_NODELAY experiment source c2a3eaab](https://github.com/SUGirlBae/PeerPact/commit/c2a3eaab25d9bb50e2b676afb43394c198bd397e), branch `experiment/artifact-tcp-nodelay-20261224`, exact tree `28fc05baa5685acd147c9b789aea6a74c8cb163d`, base 7bbe64df, two files +17 lines only. Best effort socket option on outgoing direct TCP and accepted TCP so small prefixed frames/ACKs are not delayed by Nagle; regression assertion checks client option. No changes to frame encoding, rate, 20ms pull pacing, authentication, receipt/ACK ordering, durable writes or retry. **Source-only checkpoint, pending tests and measured A/B**; not part of current integration. Independent artifact harness exact four blobs from Remote ca43ed94 verified; its offline unit tests 13/13 PASS. Transport test + release build staged, then same-host alternating 3×8 MiB direct per variant plus 64 MiB resume on both with cap 300s/case and 1.5 GiB free / 1 GiB RSS thresholds. No benefit or failed robustness => do not integrate. Prior source 7bbe64df is control; compare same host/locked release build, not different agent's compiler/host. No durability changes.
- [Pinned macOS 15 ARM64 and Intel gate](https://github.com/SUGirlBae/PeerPact/actions/runs/51601571984) workflow-only child `e2ddd39119d35628d66a8faa2ed26c6cb19fdf6f` exact parent d665383a; queued. Earlier macos-latest jobs were cancelled before steps; alternate standard runner labels test a different image and add Intel architecture coverage rather than repeating same queued job. No cost-bearing larger runners or releases; [official GitHub runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners). Native outcome not yet known.

TCP experiment transport gate now **4/4 PASS** (client NODELAY assertion, framing-error reconnect, silent-peer timeout, stale breaker reset), `cargo test --locked --offline -j1 -p peerpact-transport --lib -- direct_tcp a_tcp_pair --test-threads=1` exit 0. Release build running. The artifact A/B and QA03 remain mandatory before deciding on integration.


## 21:39 ICT milestone — native macOS 15 ARM64 AND Intel PASS

[GitHub Actions run 51601571984](https://github.com/SUGirlBae/PeerPact/actions/runs/51601571984), workflow-only child `e2ddd39119d35628d66a8faa2ed26c6cb19fdf6f` exact parent **d665383a7886ac6344d842a2df9da5d9de5d5e63**, source tree `c1c3ef929379e1466a0a70cd22ba4d9a1638d4ba` as verified in both logs. Both native jobs overall success, all steps green, actual Rust host verified.

| Platform | Job | Actual tests |
|---|---|---:|
| Apple Silicon (aarch64-apple-darwin) | [159491379177](https://github.com/SUGirlBae/PeerPact/actions/runs/51601571984/job/159491379177) | 82/82 PASS |
| Intel (x86_64-apple-darwin) | [159491378626](https://github.com/SUGirlBae/PeerPact/actions/runs/51601571984/job/159491378626) | 82/82 PASS |

Each: exact native build, 2 modes/WSS, 12 bound pairing, 4 two-node (artifact resume), 1 synthetic wait adapter, 2 private-relay restart, 37 receipt/repair/Graph, 8 Git, 16 membership/Graph = 82 assertions/tests with zero failure/ignored. This closes native macOS source regression gate for d665383a. Older macos-latest cancellation remains accurately recorded, not a product test failure. No actual model, real cross-machine communication or release-produced binary manifest. Windows native source d665383a P0 94/94 also green; local P1 package pending. Linux exact d665383a package remains next prerequisite; previously verified 7bbe64df differs in Windows-specific runtime/tests and donor docs.

TCP_NODELAY experiment c2a3eaab locked release build PASS (15m32s); node SHA256 `fcaa6f0e053f7653a00faa4e7c2a090fa9c5dde1a12b084d9d26eec4be2eec26`, relay `b742031b49f69d610b0f28c589425de59c2fa79f9b4cebbe9515b72719e4b78f`, adapter `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d`. 6/6 alternating 8 MiB direct A/B trials PASS on same host, clean recovery and no duplicates/pending. Baseline effective median 0.2172 MiB/s; experiment 0.2392 MiB/s (~10.1% improvement); 64 MiB comparison still running. Do not integrate until larger test + safety gates pass; this is an experiment, not d665383a or release-approval evidence.


## 21:40 ICT checkpoint — same-source Windows/Linux package gate in progress

As P1 local handoff was still pending, launched independent hosted [exact d665383a lab package/QA03 run 51606676272](https://github.com/SUGirlBae/PeerPact/actions/runs/51606676272), both Windows native and Ubuntu x64 standard runners now in progress. Workflow-only child `336ad27a18a44af5141288d1dca55a32d081cddd`, verifies exact source parent/tree and original independent harness commit 453504a3, changes only baseline anchor, offline contract tests then 4 fresh local pairs each. Windows volatile relay, Linux durable; explicitly TEST-ONLY, hash-pinned baseline package, no release tag/official RC manifest. If all pass, generates short-retention GitHub Actions artifacts with only binaries, adapter, hash list and independently observed QA03 evidence; no user data or secrets. This is additional fallback evidence, not replacement for local Windows P1 or actual two-machine WAN gate.


## 21:41 ICT benchmark milestone — 8/8 paired artifact trials PASS; hold optimization

[Full sanitized A/B evidence](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/docs/evidence/PEERPACT_NODELAY_AB_7bbe64df_c2a3eaab.json) (recorded original evidence hashes). Same host, identical harness four verified blobs from ca43ed94; control 7bbe64df exact release node SHA9a8f55da, experiment c2a3eaab exact release node SHAfcaa6f0e. All eight direct trials interrupted at ~60% and restarted receiver, exact persisted cursor/resume, matching hash/materialized bytes and zero duplicate or pending rows, no lingering children; 64 MiB both 614/1024 chunks at interrupt, receiver cursor 614. 8 MiB independent Python BLAKE3 + SHA256; 64 MiB node BLAKE3 cross-check + independent SHA256. All relay/agent identity/security mechanisms unchanged.

| Metric | Control | TCP_NODELAY | Delta |
|---|---:|---:|---:|
| 8 MiB effective throughput (3-run median) | 0.2172 MiB/s | 0.2392 MiB/s | +10.13% |
| 64 MiB effective throughput (one each) | 0.3798 MiB/s | 0.3952 MiB/s | +4.05% |
| 64 MiB pre-interrupt steady rate | 0.3813 MiB/s | 0.3615 MiB/s | -5.19% |

**Decision: retain experimental branch, do not integrate in deadline RC yet.** End-to-end gain is modest, 64 MiB steady result regressed, likely measurement variation or recovery differences; no proof of substantial throughput gain. Repeat later with additional samples and profile stop-and-wait/encoding; preserve fsync/ACK/limit behavior. Experiment's independent QA03 contract tests 18/18 PASS and live 4-case safety rerun in progress, not release gate. Prior original artifact 2 GiB acceptance remains distinct; current exact 2 GiB HELD unless Remote completes bounded test. Focus matching d665383a packages, native acceptance and actual mixed-host transport first.


## 21:42 ICT Windows local P1 package observed, partial QA03 only

Read-only independent local inspection confirmed Antigravity's lab-only Windows GNU x64 package source `d665383a7886ac6344d842a2df9da5d9de5d5e63` (docs head c19a9273). Recomputed bytes/hash independently against manifest; all match:

| Artifact | Bytes | SHA256 |
|---|---:|---|
| node.exe | 50099679 | `550f6b643a7629fa4e69cf6a3748fb4452f8f2b77ea52969db008864803bbc52` |
| relay.exe | 11337101 | `dda38fe741a351b6f152fff4755b27196fa5c8806bab3d38962090628d83f0a8` |
| wake adapter | 5748 | `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d` |
| local manifest | 954 | `598c7e78314e0a4770a1825db03a40f474eca640cb2cc8435b67fa7190f833d6` |

Observed QA03 local reports: matrix 28/28 PASS (volatile relay), server lost ACK 8/8 PASS, warm lost ACK initial PermissionError before checks (cleanup unverified) then retry 8/8 PASS; cold lost ACK initial TimeoutError before checks, cleanup PASS; retry not yet recorded. All successful reports have first probe PASS, cleanup PASS, no model; do not erase initial failures or claim all 4/4. Antigravity is actively working on this, no local files modified by Shiro. Hosted fallback P1 still running. Local source manifest is not approved RC.


TCP experiment separate safety run finished: [QA03 evidence](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/docs/evidence/PEERPACT_NODELAY_QA03_c2a3eaab.json), 4/4 cases, 52/52 checks, all cleanup/first probe PASS, no model, exact package manifest SHA `ca748e949fede456be1614df93c9299717ca18ae299e15b3762fac875f506ce8`. Direct warm and cold ACK loss, server ACK loss and route matrix all pass. This is successful synthetic loopback robustness, not significant throughput proof; continue to hold experiment outside current RC, no further heavy rebuild solely for this optional change.


## 21:44 ICT checkpoint — exact unified d665383a Linux build started

Independently fetched and verified three changed blobs from d665383a (win_acl, test-only hosted_renewal helpers, donor handoff). Created isolated local exact source mirror; `git write-tree` matches CI-verified `c1c3ef929379e1466a0a70cd22ba4d9a1638d4ba`, clean, formatter gate started. Current matching source frozen for Linux build and QA03 + real local V2 UI fixture on the exact release binaries. No TCP experiment applied. Hosted P1 Windows/Linux run51606676272 parallel. Actual mixed Windows/Linux routing test still pending matching package evidence and verified private route; no historical trial mutation or release approval. The proposed M4 checklist explicitly expects an approved RC manifest; do not relabel lab manifests to circumvent it.


## 22:09 ICT milestone — exact Linux + Windows local package evidence reconciled

### Linux, d665383a exact local source

Locked offline release build exit 0 (14m08s), source tree `c1c3ef929379e1466a0a70cd22ba4d9a1638d4ba` matches native CI source, formatter PASS, clean before/after. Node **44272112 bytes SHA256 `9a8f55dac24774b19d770ace8b99cba09cc220a1675a27666189ea67aa7469d9`**, relay 5309768 bytes `b742031b49f69d610b0f28c589425de59c2fa79f9b4cebbe9515b72719e4b78f`, adapter5748 `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d`; identical binary bytes to prior 7bbe64df local verified build, now independently built from exact d665 source. Test-only manifest SHA `803cc8cb2d4671ff5b155f36c81aa020a233cae5126acb2872c03090228bc6cb`. [Exact local QA03 evidence](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/docs/evidence/PEERPACT_D665383A_LINUX_QA03.json): 4/4 actual local pairs, 52/52 checks, all first probe and cleanup PASS, no duplicate/pending or model. Actual V2 PeerUI two-node workflow 1/1 PASS (2.56s). Hosted [Ubuntu job159508430860](https://github.com/SUGirlBae/PeerPact/actions/runs/51606676272/job/159508430860) also independently observed overall green with 4/4,52/52; its separate toolchain lab package and evidence artifacts available on run, not official release. Source and test counts are not conflated.

### Windows local P1 final

[PP-WIN-05 final handoff](https://github.com/SUGirlBae/PeerPact/blob/91c8e4af89832bb49d5385fd5c8b1051fd993be6/docs/PP-WIN-05-HANDOFF.md) reports all 4 QA03 cases PASS after retries, 51/51 runnable checks, remaining 1 intentional Windows durable relay NOT_RUN. Independently read local E2E-EVIDENCE.json, SHA256 `f51ff7ac5cb02b4b1660941debc5e239f4a61d5ad5eba1a53b174b83fa86154c` (17410B) matches report, overall PASS, post-run binary hash match true, 0 children remaining. Initial PermissionError and TimeoutError preserved, retry results cold/warm pass. Targeted55/55, mock wait4/4, integration54/54, relay58/58 and C1–C7 reported PASS; full plugin575/576 concurrent timing flake, isolated suite25/25 passed. No WAN or real model. C6b observation second serve with same data directory on distinct ports could take shared lock; **avoid concurrent daemon writers on one state dir**, needs explicit invariant review.

[Hosted Windows release QA03 job159508430563](https://github.com/SUGirlBae/PeerPact/actions/runs/51606676272/job/159508430563) build, manifest and offline contract pass, live QA03 step fails before artifact package upload; evidence artifact exists. Do not conflate hosted failure with local GNU pass or original hosted native debug gate. Diagnose first case from sanitized evidence, preserve failures; Linux durable gate is complementary. No official RC manifest until known runtime/scope gates resolved.

### Coordination

Remote team assigned PP-REMOTE-02: separate branch, exact d665 Linux, prepare fresh two-machine Windows-client/Linux durable relay using verified private route, only synthetic new state, report/push at every milestone; 2 GiB if time/resources allow. SSH direct coordination pending verified host key and dedicated Shiro identity authorization; no credential or endpoint details in public docs. Current TCP_NODELAY experiment retained separate (8/8 resume and 52/52 QA03, inconsistent throughput). No main/release or historical trial changes.


## 22:11 ICT coordination — P0 replica writer fence and hosted init diagnosis

Hosted Windows release-QA03 evidence artifact `17777032402`, ZIP SHA256 `bb3e1b2cf8d0a55f9796cb557febaef1752d882ff4dccdbbed38e47a342ea5d4`, independently downloaded and verified. First `lost-peer-ack-warm` case failed **`A init failed`**, zero checks, cleanup PASS and children stopped, before first probe. No product root cause asserted yet; harness suppresses CLI stderr. Windows Antigravity assigned PP-WIN-06 on separate `fix/windows-reliability-06`: diagnose fresh hosted init with redacted error category, add a specific regression, rerun P1, no security relaxation; preserve original failure. Also prepare Windows writer-lock test and validate exact Shiro donor after published, not edit overlapping main.rs.

Independent source audit of local C6b found a **P0 correctness/security invariant**: mode lock is intentionally shared during ordinary node use, but replica-owned session counters, replay state and outbox synchronization are process-local; two actual Node processes on one data directory can race persisted state. Shiro owns minimal owner-only exclusive instance writer lock for actual local Node opens, preserving authenticated MCP proxy and safe read-only mode operations. Test separate directories/processes, second writer refused before state/listener, release on stop/restart, preserve ACL. Do not deploy this source without verification. Old binaries cannot be presumed to honor new lock, so upgrade requires stop old daemon first. Root/Windows/Remote work is disjoint. User instructed all nodes to commit/push each milestone immediately with exact source, test, semantic limits and evidence. No credentials, public endpoint, real model, or old queue changes.


## 22:14 ICT P0 source checkpoint — exclusive replica writer

[Source c7915b86a68e35255ddd088d5663fb311f737dc6](https://github.com/SUGirlBae/PeerPact/commit/c7915b86a68e35255ddd088d5663fb311f737dc6), branch `fix/replica-exclusive-writer-20261224`, exact tree `8432ffb9235be743a7d6d7bc7a9b4fd3f43ddb5d` based on d665383a. Three files only (`main.rs`, `bound_auth_cli.rs`, README), formatter and clean diff PASS. Every actual local Node now holds exclusive writer file lock for its lifetime in addition to shared mode fence, before opening Store/identity/session. Preserves existing mode read-only shared fence, authenticated connected MCP proxy, route-sign read-only behavior, private ACL/reparse/hardlink checks and fail-closed unsupported platforms. Offline CLI that truly constructs a Node must respect writer lock. Test cases: same state dir second actual serve/init/bare MCP on different ports refused, original live status still works, separate data dirs usable, crash/reap and restart same dir, read-only mode fence remains usable. Older binaries don't cooperate; stop old daemons before upgrading. Pending compile/actual runtime verification: **do not call it approved or deploy**. Windows PP-WIN-06 to fetch EXACT source c7915b86 for its independent prepared Windows lock tests, plus hosted init investigation on d665 if necessary. Remote to wait for lock validation before mixed-host candidate; no overlapping edits, no real model/old DB. Push every result.


## 22:22 ICT — direct team SSH and P0 writer gate PASS

Shiro connected to the authorized Remote Antigravity host via dedicated SSH identity, pinned user-supplied expected ED25519 host key and verified matching fingerprint, strict checking, no personal key or agent forwarding. Read-only access check succeeded on Linux x86_64; Remote PP-REMOTE-QA-02 exact d665 checkout and build in progress. A direct coordination note was delivered to the Remote QA scratch directory. No endpoint/key details here. Shiro will run a bounded fresh **Linux-to-Linux cross-host transport lab** using verified d665 packages and isolated loopback relay via the authorized private SSH route, not Remote's current worktree or data, not P0 candidate or Windows WAN release acceptance. Historical trial untouched/no model; ensure cleanup and publish only scope-accurate evidence.

Writer fence c7915b86 exact local tree `8432ffb9235be743a7d6d7bc7a9b4fd3f43ddb5d`: Linux **3/3** focused checks exit0: two binary unit tests for exclusive writer + shared mode fence, one actual multi-process test refused second serve/init/standalone MCP using same state and distinct ports, preserved first process status, independent dirs and kill/restart. Locked release build in progress; exact QA03 and real V2 UI remain. Native CI first workflow run51612667712 failed before jobs on YAML parser; corrected quoting (no source changes) and locally parsed workflow-only child `629cd91a7e3c5df38bf78b2afb00dc7b03c7572c`, [run 51612910150](https://github.com/SUGirlBae/PeerPact/actions/runs/51612910150) Windows native + macOS ARM/Intel in progress. No approval before all required gates and actual route evidence.


## 22:30 ICT milestone — real two-host communication + P0 native gate green

**Actual cross-host transport (d665383a, prior source):** [8/8 sanitized checks](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/docs/evidence/PEERPACT_D665383A_CROSSHOST_LINUX.json) SHA256 `91c7d1ee03ffb8f11c637fcfd83f9c48d4f87091ff0ef855c249b9ad16730f13`. Two independent Linux x64 hosts, hash-pinned identical d665 local/remote package, strict authenticated private SSH forward to Remote durable loopback relay, fresh V2 paired identities, server-only. A→B and B→A matched exact Board IDs once each, transport ACK separated from recipient persistence. B stopped, A sent, relay ACK while B row absent; A also stopped; relay restarted; B restarted alone and received exact ID once without sender alive. Final 3 IDs per replica, zero duplicate/pending, same full pins. Cleanup both lab processes/scratch, SSH forward closed; original Remote QA untouched. One transient SCP banner timeout with clean retry; all 3 package hashes verified remotely. **Actual two machines, not same-host mock; private relayed route, not direct WAN P2P or Windows interoperability. No actual model, recipient-signed proof or current P0 source claim.**

**P0 current candidate c7915b86:** exact source release Linux build exit0 (5m54s), [QA03 4/4 and V2 UI](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/docs/evidence/PEERPACT_C7915B86_LINUX_QA03.json) 52/52, all cleanup and first probe PASS, real local V2 UI 1/1 (4.69s). Node44268536 bytes `f48ca082feba4d75b556b0f05f7a6fcb9b150dfcfb4dfca711971a278a48747a`; relay5309768 `b742031b49f69d610b0f28c589425de59c2fa79f9b4cebbe9515b72719e4b78f`; adapter5748 `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d`; lab manifest `73a7c175adb17bc34e7cdc721aa626479e3b7e7ee5494521792288de65e3a061`. Scope single-host, no model or production.

**Native P0 writer regression [run51612910150](https://github.com/SUGirlBae/PeerPact/actions/runs/51612910150) all 3 jobs success**, source/tree in each log exact c7915b86 /8432ffb9. Windows [job159529360327](https://github.com/SUGirlBae/PeerPact/actions/runs/51612910150/job/159529360327) 32/32 (2 unit, 2 CLI real process,12 pairing,4 two-node,12 ACL); macOS Intel [159529360680](https://github.com/SUGirlBae/PeerPact/actions/runs/51612910150/job/159529360680) 20/20, ARM [159529360943](https://github.com/SUGirlBae/PeerPact/actions/runs/51612910150/job/159529360943) 20/20 (2+2+12+4). Actual same-state second writer refusal passes all native platforms, separate dirs and restart work. Earlier d665 broader native results are separate, no additive count implied. Current c7915 lab release still needs actual cross-host repeat and local Windows P1, hosted release init issue on prior d665 tracked separately. No release/old data/model changes.


## 22:31 ICT milestone — actual two-host current P0 candidate 9/9 PASS

[Exact c7915b86 fresh cross-host evidence](https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/docs/evidence/PEERPACT_C7915B86_CROSSHOST_LINUX.json) SHA256 `ca5f0d4b7ea58219c6512ebbd969e78a3e2e0ccbccdf7d6b4e2d9934614780ec`. Two independent Linux x64 hosts, private authenticated SSH forwarded loopback durable relay, same exact c7915 release binary checksums on both, V2 full pins and server-only policy. **New P0 writer test actually re-run on both hosts:** two same-state processes attempted distinct ports and were refused, original daemon remained healthy. A↔B exact-once Board data, transport ACK while receiver offline with no row, sender stopped and relay restarted, receiver recovered exact message alone; both restarted final three IDs, zero duplicates/pending, same pins. Setup no SCP transient, all three package hashes checked remotely. Full cleanup local and remote, zero children, SSH forward closed, remote other QA unaffected. This closes actual two-host private relayed communication on current P0 source, **not direct WAN P2P, Windows-client interoperability, real AI wake, or signed recipient-to-sender proof**. No official RC or production deployment. Antigravity Windows and Remote independent Windows/mixed-host gates continue.


22:32 ICT: exact c7915b86 Linux TEST-ONLY package and lab baseline manifest staged by strict private SSH into a separate Remote QA02 scratch package directory, all three file hashes and manifest independently verified both ends. Direct coordination note delivered to Remote. This saves recompilation for the same-source Linux relay lab; use only after exact preflight and fresh isolated state, not an approved RC. Remote's current d665 work untouched. Windows local candidate and mixed-host proof still pending; no public endpoint or secret material published.


## 22:37 ICT coordination — independent Windows/Remote mixed-host prep complete

- [PP-WIN-06 handoff](https://github.com/SUGirlBae/PeerPact/blob/d529589e239bdab9db7362eebe0dc4c3cf8bc328/docs/PP-WIN-06-HANDOFF.md): 35/35 offline Windows kit checks PASS, actual live NOT RUN, c7915 local release/writer validation running, hosted A init diagnostic separate. Preserves first failure, not claiming cause.
- [PP-REMOTE-QA-02 handoff](https://github.com/SUGirlBae/PeerPact/blob/49eec5e6cceba34e9b98677bf239611f985b994e/docs/PP-REMOTE-QA-02-HANDOFF.md): independent d665 release, artifact 1/1 and relay 69/69 PASS reported; 10/10 mixed-platform offline kit PASS, actual NOT RUN, 2GiB not yet run. Current c7915 Linux TEST-ONLY package already staged and verified by Shiro; use its source and exact hash for new mixed lab, not d665. These kits expressly require operator confirmation before live run; Hùng has been asked for specific fresh Windows↔Remote Linux authorization after c7915 Windows package hash verification. Pending response, no mixed-host test/endpoint activation. Continue offline prep and current-source tests.
- Shiro started full node library suite on c7915 exact tree, locked offline, serial, pending actual result. Prior 422/422 was 7bbe64df base, do not conflate. No additional heavy build, minimum free disk 1.5 GiB.


22:37 ICT hosted Windows root-cause diagnostic [run51614788691](https://github.com/SUGirlBae/PeerPact/actions/runs/51614788691/job/159535692727) green as diagnostic, observed reproduced `helper process timed out` on fresh init with stripped environment (cold 10.1056s, warm 10.0816s; no identity/db ever created) versus full environment 4.0371s success and hardened ACL. Standalone ACL-query subprocess stripped environment took 22.6415s, full environment 0.4938s; fsutil ~17ms both. This isolates slow PowerShell startup/module resolution due environment rather than persistent ACL opening; specific missing env cause still to minimize/verify (PSModulePath candidate). Antigravity Windows owns root fix/regression; do not inherit unrelated provider tokens or disable timeout or ACL verification, use explicit least-privilege env and verify. Original hosted failure remains recorded.


## 22:39 ICT human-approved mixed-host lab window (conditional gate)

**Operator approval ref:** `HUNG-20261224-2239-PP-MIXED-C7915`. Hùng explicitly approved fresh Windows client ↔ Linux Remote lab after exact Windows hash verification. **Shiro source lock** `c7915b86a68e35255ddd088d5663fb311f737dc6`, tree `8432ffb9235be743a7d6d7bc7a9b4fd3f43ddb5d`. Unique synthetic project `pp-mixed-c7915-1224`, one new node per machine, owner-only isolated state, no real AI model/adapter wake, no production or historical identity/queue, no public listener. Window from now until 23:45 ICT including cleanup; if prerequisites delayed or resource limits fail, stop and record NOT_RUN rather than skip. This approval is for **TEST-ONLY lab**, never release/RC deployment.

**Private route lock:** Remote dedicated verified SSH (user-provided tunnel host and verified ED25519 host key via private coordination, never publish those details). Remote Linux loopback `127.0.0.1:18888` verified free at 22:39, recheck before bind. Windows local SSH forward `127.0.0.1:19888` → Remote `127.0.0.1:18888` only if Windows port confirmed free. `http://127.0.0.1:19888` is Windows configured relay, no public relay or default port. Verify SSH host pin, key-only, ExitOnForwardFailure, no agent forwarding; if unavailable stop, do not bypass. Linux target package Shiro-staged exact c7915 node `f48ca082feba4d75b556b0f05f7a6fcb9b150dfcfb4dfca711971a278a48747a`, relay `b742031b49f69d610b0f28c589425de59c2fa79f9b4cebbe9515b72719e4b78f`, adapter `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d`, lab manifest `73a7c175adb17bc34e7cdc721aa626479e3b7e7ee5494521792288de65e3a061`, all reverified 22:39. Windows c7915 exact release bytes/hash and local writer-lock checks **must be confirmed before launching**. Do not reuse d665 P1 binary. Remote adapt QA02 manifest validator/TEST-ONLY contract with new source/tree, preserve originals, Windows verify dry-run; no relabeling as rc. Relay token fresh per lab, exchange only securely through authenticated private path, no chat/GitHub/command argv secret logging. Record transport ACK, sender outbox, recipient persisted Board and signed recipient proof as distinct (last NOT_VERIFIED); verify stop/restart, exact IDs, writer lock, Graph and mock only as applicable. No direct WAN P2P claim for an SSH-forwarded relay. Shiro coordinates via private Remote SSH. Local and Remote owners can prepare now and may start only after all above checks including Windows binary hash/route confirmed; notify Shiro before starting actual lab. User operator OK received, do not ask again for same scoped action. Push each milestone and cleanup only owned lab.

Remote QA02-M3 [independent four-node loopback evidence](https://github.com/SUGirlBae/PeerPact/blob/101296d66076ae31e8da9668c46e8f29e038aa4b/tests_e2e/remote_resilience_qa_02/evidence/d665383a/durable_e2e/durable-e2e-result.json) on prior d665: 32/32 explicit checks PASS, two-way reply, offline pre/post restart 2/2 once, lost ACK replay no extra row/wake, authorized graph C both phases, unauthorized D none, passive targeted mention once and zero wrong, cleanup verified. Distinct single-host source scope, not latest mixed or actual model.


## 22:58 ICT checkpoint — core timing assertion remains open; Windows diagnosis narrowed

Exact current c7915b86 tree 8432ffb9 full node library suite (locked offline serial) completed exit101: **421 PASS / 1 FAIL**, 165.68 s. Sole failing test `hosted_renewal::tests::open_async_and_ensure_do_not_block_tokio_runtime` at hosted_renewal.rs:1836: expected >=5 heartbeat ticks, observed4. Re-executed the exact built test executable three times independently on Linux: failed with 3, 1, 2 ticks (0.08/0.01/0.02 s). The test assumes a minimum duration, while Linux does not use Windows DPAPI. This is a reproducible assertion failure, not proof of runtime blocking; open_async/save_async use spawn_blocking. Do not count full core suite as green, remove assertions, or change source during mixed-lab gate. Investigate a deterministic synchronized blocking-work regression on a separate test-only branch. Prior c7915 writer-specific native and actual crosshost results remain valid.

Windows PP-WIN-06 handoff now records forward/reverse environment bisection [hosted run51616971506](https://github.com/SUGirlBae/PeerPact/actions/runs/51616971506): missing `PSMODULEANALYSISCACHEPATH` triggers 22.1–23.1 s PowerShell module scan, explicit empty `PSModulePath` plus direct .NET ACL API query 298 ms under stripped env. This is diagnostic proof only; separate agent's minimal fix, regressions, exact c7915 Windows release hash and live mixed-host remain in progress. No release, main merge, or old state touched.


## 22:59 ICT mixed-host gate: Windows binary confirmed, local gate not yet green

Shiro read-only independently hashed exact reported c7915b86 Windows GNU node release (`50,104,589` bytes, SHA256 `c24852c717ea18ed9ceaa9bf4521d142447165e71682fd4949a77cc122a6a204`), matches PP-WIN-06 local synthetic writer-lock report. Actual report `overall_pass=false`: **4/5 gates PASS** (same-dir serve/init/MCP refusal, live readers and connected MCP, stop/crash/reopen, ACL/DPAPI unchanged), distinct-dir parallel second daemon did not become ready within 45.304s (not early exit; terminated by test). 22/22 spawned children reaped, 0 survivors, temp cleanup true. Native hosted focused writer checks still green, but this local report is an outstanding startup/reliability issue. No assumption of product failure cause or passing mixed-host preflight; Windows agent must diagnose the distinct-dir timeout and publish exact-source successful gate before starting mixed-host. Do not substitute a different candidate without renewed source/package coordination. Remote d665 endurance still running at 22:58; do not disturb exclusive test. Approval remains conditional, until 23:45 including cleanup. Lab NOT RUN as of this checkpoint.


## 23:08 ICT deterministic renewal test checkpoint

[Test-only source branch](https://github.com/SUGirlBae/PeerPact/commit/480afa6ebcd28784f4282a657ad6261bf8247510) `test/hosted-renewal-deterministic-20261224`, remote commit 480afa6e on c7915b86; single source file blob `ee98b575a026463745ea343ebb3a1889f627c8ad` matching local tested 38e3cedc tree `3e595ddf3f2879045105488fb4e860e2ccf731ef`. Replaces minimum-duration heartbeat assumption with unit-test-only path-scoped observer at actual synchronous Manager::open and OS-specific PrivateState::save boundaries, comparing against explicit current-thread Tokio thread. Checks five real operations initialization/pending/promote/reopen off-runtime, rotated serial+token persistence, deliberate inline open/save negative control identifies both. No production behavior or timeout changes. `cargo fmt` and diff clean, exact targeted hosted renewal tests **5/5 PASS** (0.38s; build3m50s), full library serial on same binary now running; do not claim full PASS until complete. Original c7915 failure remains preserved; this branch is separate and does not change c7915 frozen mixed-host package.


## 23:10 ICT test-only deterministic core gate PASS

On exact local test-only 38e3cedc/tree3e595ddf mirrored remote [480afa6e](https://github.com/SUGirlBae/PeerPact/commit/480afa6ebcd28784f4282a657ad6261bf8247510), full Linux library **422/422 PASS, 0 failed, 0 ignored**, serial 156.18 s exit0. Same previously targeted compiled executable before/after SHA256 `2b0aa25d60f4d393f443b4d258d766dd370c4647e712309ab9f2f7846f66b80c`; no rebuild between targeted and full. Former failing test passed in full and in three more isolated reruns, each 0.01 s. Negative inline controls flag both synchronous open/save on runtime thread and real async operations remain off-thread; rotated token/serial durable on reopening. No production behavior change. Linux test-only branch now green; original c7915 source's 421/422 failure preserved for provenance. Revised test not yet run natively on Windows/macOS. Exact frozen c7915 mixed-lab package still separate; Windows startup/time/resource gate remains. No official RC or release.


## 23:15 ICT checkpoint — Windows local native confirmation and lab resource hold

[PP-WIN-06 latest handoff](https://github.com/SUGirlBae/PeerPact/blob/fix/windows-reliability-06/docs/PP-WIN-06-HANDOFF.md) reports six native suites **32/32 PASS** on exact c7915b86 local Windows GNU (independent of earlier hosted Windows 32/32). Actual old d665 C6b reproduced, current c7915 correct same-state rejection/readers/ACL/stop-restart, original 4/5 E2E due second distinct-directory daemon missing 45 s readiness budget. Standalone 90 s diagnostic probe on same binary did start both separate identities (40.703s and 44.508s, 4/4 reaped); this shows separate state directories can coexist, but does not clear the original startup acceptance budget. Unpatched ACL overhead remains; M3 product fix/regressions/local and hosted QA03 still in progress. No mixed-lab gate promoted simply by increasing timeout. Remote QA02-M4 tested exact distinct d665 source, read-only progress sampled at approximately 23:15: `11,684 / 32,768` chunks (~35.7%), interrupted=false, min free disk 74.55 GiB, node peak RSS <48 MiB each, two active node processes. Resource-exclusive endurance remains running, no churn or interference; do not label PASS prematurely. Mixed c7915 Windows↔Linux remains NOT_RUN due original Windows readiness gate and active exclusive Remote endurance. Operator approval expires23:45 ICT including cleanup; no new candidate/route or extension without user direction. Linux test-only deterministic 422/422 PASS already recorded. Native revised targeted test workflow preparation optional, no paid usage or new release.


23:15 ICT: workflow-only [native renewal QA child](https://github.com/SUGirlBae/PeerPact/commit/09f84e322f9ee2aac88116ff4207812b7f8c0a97) branch `experiment/hosted-renewal-native-gate-20261224` published from exact test-only parent 480afa6e and tree 3e595ddf. Public-repo standard hosted Windows x64, mac ARM/Intel, timeout 25 min/job, read-only token, no artifacts or release. Validates exact source parent, workflow-only diff and native architecture; runs isolated 1/1 deterministic test with inline negative controls and entire hosted renewal suite (Windows6/mac5). Workflow YAML and all bash scripts syntax checked. Pending actual CI result; do not conflate with frozen c7915 Linux or Windows package tests. No new product code or paid services.


## 23:47 ICT Windows M3 completed; combined source checkpoint (not RC)

User supplied final PP-WIN-06 handoff; read local file and cross-checked published [aef91461](https://github.com/SUGirlBae/PeerPact/blob/aef9146121de1dd574ff00707c5c597f12d39190/docs/PP-WIN-06-HANDOFF.md). Exact source donor [2d620d40](https://github.com/SUGirlBae/PeerPact/commit/2d620d40b474293ca70042841b92b1ea2662ccee), only win_acl.rs, blob `c29d8d6b8e8bba9acab0bcc1a306f4b25f2e6407`, independent review clear; explicit empty PSModulePath, cleared untrusted module-cache env, .NET ACL operations, strong-named System.Security, no timeout/ACL/DPAPI weakening. Independently checked exact parent and actual hosted logs [run51623302570 job159564240158](https://github.com/SUGirlBae/PeerPact/actions/runs/51623302570/job/159564240158): 41/41 native P0 (13 ACL, 6 renewal,11 tos,11 subprocess), stripped helper 217–246ms, 4/4 fresh QA03, 51 PASS + 1 intentional Windows durable NOT_RUN, first probe/cleanup PASS, no retries or models. Agent local GNU donor QA03 also 4/4, 0 retries, fresh init 17.51→4.06s (4.31x). Throwaway local merge c7915+2d620d40 `5980266b` reported 5/5 actual writer gates (282.6→78.4s total, second daemon 45.3s timeout→10.1s, no survivors); distinct source from final unified test-only addition. Preserve original failed gate evidence. Mixed lab was NOT_RUN; human window expired at23:45, no new launch. No production change.

**Deterministic renewal revised test native [run51622658629](https://github.com/SUGirlBae/PeerPact/actions/runs/51622658629) all jobs green**, source 480afa6e tree3e595ddf verified in actual logs: Windows job159562085019 isolated1/1 and suite6/6; mac ARM159562084465 isolated1/1 plus5/5; Intel159562084878 isolated1/1 plus5/5. These are deliberate repeat checks not additive unique counts. Linux test-only 422/422 already verified.

**NEW integrated source-only candidate [0aed1929f997bba48b20e2fd32513961bb571758](https://github.com/SUGirlBae/PeerPact/commit/0aed1929f997bba48b20e2fd32513961bb571758), branch `integration/peerpact-win06-writer-renewal-20261224`**, parent exact test-only 480afa6e (c7915+deterministic test), imported only reviewed win_acl.rs byte-for-byte from donor2d620d40. Base win_acl blob matched d665 and 480afa6e exactly before import; resulting blob independently identical to donor. No merge conflicts/no additional code changes. This is a stable source checkpoint for all nodes, **not a built or approved RC**; unified exact build/hashes, full native QA/runtime and renewed authorized mixed lab remain required. Old c7915 package cannot be relabeled. No main/release/public endpoint.


# Final 24 December deadline checkpoint — 23:49 ICT (handoff, NOT release)

**Latest integrated source-only checkpoint:** [0aed1929f997bba48b20e2fd32513961bb571758](https://github.com/SUGirlBae/PeerPact/commit/0aed1929f997bba48b20e2fd32513961bb571758), `integration/peerpact-win06-writer-renewal-20261224`. This contains the independently verified writer fence c7915b86, test-only deterministic renewal verification 480afa6e, and byte-identical ACL fix 2d620d40. Exact final combined binary/hash and rerun remain pending. Do not label LAB manifests as RC, deploy, tag, or merge main. All previous branches and reports remain published. No old trial or real model was touched. No new public listener.

**Cross-host approval closed:** HUNG-20261224-2239-PP-MIXED-C7915 expired at23:45 ICT. Exact Windows c7915 GNU binary hash matched; 4/5 startup gate and exclusive Remote endurance held the lab. Later separate Windows merge checkpoint 5/5 passed, but it is a different source and after the scoped window; actual mixed lab **NOT_RUN**. Read-only Remote check at23:49: no listener on reserved18888, zero relay processes; two node processes belong to ongoing authorized QA02-M4 endurance. Do not stop another agent's authorized endurance run or reuse its state; no new mixed test until exact unified packages, owner-confirmed route, and new user authorization. Remote handoff remains IN PROGRESS. Read-only monitor `22,949 / 32,768` chunks (~70.0%), `interrupted=true` (60% resume phase reached), min free73.8456 GiB, peak node A 48,500 KiB / B57,492 KiB. Not 2 GiB PASS; final hash, completion and cleanup pending. Earlier 2 GiB lab on a different source completed with matching BLAKE3 in 43m54s; not interchangeable.

## Master-plan gate snapshot (scope-specific evidence; none implicitly passed on 0aed1929)

| Gate | Verified scope | Remaining acceptance |
|---|---|---|
| G1 Auth + transport | Exact c7915 fresh V2, actual two independent Linux hosts 9/9, exact-once bidirectional Board + private durable relay; earlier mixed Windows↔Linux Dallas on different source. | Unified Windows↔Linux (and macOS runtime) source/hash, matching persisted recipient and correlated reply. No direct public WAN NAT P2P assertion. |
| G2 Team mesh | Earlier 3-node directed mesh 6/6; Remote d665 four-node 32/32 lab, authorized/unauthorized metadata and exact recipient Board. | Exact unified multi-host mesh and live observer GUI across machines. |
| G3 Recovery | c7915 actual Linux two-host offline recipient, sender stopped, durable relay restart, receiver recovered same ID exactly once, zero duplicates/pending; same-state writer fence on both hosts. QA03 four cases 52/52 Linux incl lost ACK/first probe. | Exact unified cross-platform restart/recovery, preferred route switch, historical uncertain backlog HOLD. |
| G4 Policy + server | Earlier Dallas P2P-only/Server-only/Hybrid actual runtime, offline strict policy and durable server restart; Linux renewal, proxy/TLS, Windows DPAPI and ACL root fix independently tested (native41/41, Windows QA03 4/4). | Project membership no-expiry and scoped kick/revoke authority; durable archive/export/restore entire project; optional production NAT/overlay; exact combined renew/mode tests. |
| G5 Wake | Signed directed mention, projected event, bounded MCP wait + negative/mock tests; Remote passive mention once, wrong/replay no events. | Actual user-authorized Antigravity/Codex host continuation/model inference, recipient-signed sender-side receipt including separation of accepted/persisted/read. No real model run. |
| G6 Hierarchy/graph | Shared conversation ID across distinct sessions, authorization/isolation, Graph metadata/repair and UI fixtures on separate sources. | Unified 3 GUI WAN real-time, opt-in signed cross-conversation visibility. |
| G7 Git/team | Scoped session/worktree ownership, distributed conflict/reassign/dirty and stale HEAD checks tested on prior sources; CI/handovers used. | Exact integrated full team workflow, coordinator/convergence and review→merge acceptance. |
| G8 Artifact + scale | Prior 2 GiB resume verified BLAKE3, 64 MiB/8 MiB resumable; separate 50-node synthetic WSS no idle poll and scope/duplicate checks. Remote independent d665 2 GiB 70% after 60% interruptions, not final. | Current combined stress/network benchmark, resource verification; current independent Remote finish/hash/cleanup. |
| G9 Platforms | c7915 actual writer native Windows32/32, mac Intel20/20/ARM20/20, Linux lab; updated deterministic test suite Windows6/6/mac5/5 each; Windows fix donor41/41 + hosted/local QA03. | Exact combined build/test packaging/runtime/UI per OS/arch, install/update/migration/rollback and actual Windows–Linux lab. |
| G10 RC | Linux test-only full 422/422, native targeted tests all three green; independent ACL fix and source integration checkpoints safely published. | Full locked fresh unified build, tests/lint/security/review, exact signed packages, RC manifest, full user dogfood and release decision. Not approved, no main merge. |

P2 auto-handoff review/quorum/canonical context and task recovery remains design work; T3/Orca/NetBird/LocalSend adoption is architectural clean-room research and implemented patterns in individual components, not proof of copied/integrated third-party code. Do not add dependency scope before P0 gates. Next team session: fetch 0aed1929, independent review and build exact source on Linux/Windows/mac; use approved isolated lab after operator rescope, correlate actual Board receipt/reply and bounded real host mention; no silent reassign or resend of the historical trial. Then project membership, backup restore, conversation/Graph/team dogfood, packaging and signed updater, only then P2. **Deadline milestone achieved as a source+evidence handoff, not all ten gates or a release.**


## 23:54 ICT owner-directed lead handoff — Antigravity Teamwork

Hùng directed transfer of integration lead to Antigravity Teamwork for the next phase: unify all relevant product branches into one authoritative integration line, reconcile configuration, fix CI/CD, sustain long-running development and publish milestone handoffs on GitHub. Shiro hands off the integration lead, retains role as independent reviewer/verification collaborator when requested, and will not edit overlapping integration branches independently. **Start from exact combined source-only `0aed1929f997bba48b20e2fd32513961bb571758`** (`integration/peerpact-win06-writer-renewal-20261224`) and the master plan/gate matrix above. Inventory all refs, identify ancestor/cherry-pick equivalence and superseded variants before merge; integrate relevant unmerged production changes and compatible tests/docs deliberately, not blind merge of stale experiments, CI diagnostics, synthetic QA/perf or secret-bearing state. Keep a disposition table for every branch (included/equivalent/superseded/held + rationale). Single shared integration ref (new lead-owned branch), worktree per task, no force push, clean-room/permission boundaries, test exact commit. Preserve current user production, historical trial, and separate worktrees. Push every milestone and interrupted checkpoint, exact source/test/hash/evidence/blockers/next task. Configuration schema, safe migrations, OS-specific ACL/DPAPI, routes/modes and user-hosted relay settings, CI native matrices/runtime tests and signed package/update policy are required. Run long tests with owner-approved resource/time budget, checkpoint/renew only legitimate sessions, no bypass or silent new model calls. Only owner-authorized live endpoints, release/merge main, or additional spending after passing gates. Existing mixed-host operator window expired23:45; fresh exact-source lab needs renewed scope. User will paste a Teamwork prompt. Remote QA02 endurance owns its active resources until bounded conclusion. Public-key coordination only through private approved channel; no SSH keys/host details/credentials in repository. This handoff is a source/lead transition, not release approval.


## M0 Integration Anchor (`0aed1929f997bba48b20e2fd32513961bb571758`)

**Authoritative integration root:** `integration/peerpact-win06-writer-renewal-20261224` at `0aed1929f997bba48b20e2fd32513961bb571758` (`tree 512bdaa47ae7176c8d247f462f4b2e75d63b6845`, commit `2026-12-24 16:47:18 +0000`). See root [HANDOFF.md](../HANDOFF.md) for the complete 93-branch disposition ledger, full Task DAG, `G1–G10` gate matrix, and fresh-agent resume protocol, and [PEERPACT_TEAM_RC_PLAN_20261224.md](PEERPACT_TEAM_RC_PLAN_20261224.md) for the product roadmap.

### M0 Baseline Verification
- **History preservation:** `refs/remotes/origin/integration/peerpact-win06-writer-renewal-20261224` matches `0aed1929f997bba48b20e2fd32513961bb571758` (zero unmerged newer commits on origin; never reset or force-push).
- **Ancestry & blob equivalence:**
  - `c7915b86a68e35255ddd088d5663fb311f737dc6` (exclusive replica writer fence): `is_ancestor = True` (**INCLUDED**).
  - `480afa6ebcd28784f4282a657ad6261bf8247510` (deterministic hosted renewal runtime check): `is_ancestor = True` (**INCLUDED**).
  - `2d620d40b474293ca70042841b92b1ea2662ccee` (`win_acl.rs` `PSModulePath`/direct .NET ACL startup fix): `is_ancestor = False` by commit hash, `crates/peerpact-node/src/win_acl.rs` blob `c29d8d6b8e8bba9acab0bcc1a306f4b25f2e6407` is byte-for-byte identical in `0aed1929` (**EQUIVALENT / INCLUDED**).
- **Historical evidence link normalization:** Broken relative links to `docs/evidence/*` and `tests_e2e/live_acceptance_03/evidence/{c0f2e26e,7bbe64df}/*` were normalized to `https://github.com/SUGirlBae/PeerPact/blob/f5f1660a5c44d1e8ad10863d7f4f24e112d9174f/...` so historical branch evidence resolves cleanly without importing stale snapshot trees.

### 93-Branch Disposition Summary (`refs/remotes/origin/*`)
All `93` unique `origin/*` branches (plus `13` matching local `refs/heads/*` mirrors) audited against `0aed1929`:
- **`INCLUDED` (`38`):** Strict ancestors of `0aed1929`; do not re-import or merge.
- **`EQUIVALENT` (`25`):** Squashed/rebased features whose equal or newer implementations already exist in `0aed1929`; do not merge.
- **`SUPERSEDED` (`21`):** Historical one-off CI workflow branches (`15`) and pre-rebrand/superseded WIP or docs (`6`); do not merge.
- **`TO_INTEGRATE` (`7`):** Selective file/commit cherry-picks only after independent Agent F review (`feat/membership-lifetime-ux`, `fix/windows-reliability-06`, `docs/peerpact-team-rc-plan-20261224`, `docs/peerpact-live-progress-20261224`, `test/peerpact-live-acceptance-03`, `test/remote-resilience-qa-02`, `experiment/artifact-2g-stress-fixture`).
- **`HOLD` (`2`):** Held outside RC (`experiment/artifact-tcp-nodelay-20261224`, `test/remote-resilience-qa-01`).

### Active Parallel Task DAG (Completed through `M4 / G10` at `c7ce2439b284983e3628510a7585ee0ea631c76f`)
`M0` (Inventory & Handoff Anchor, `2cda842b`) -> `M1.0` (Agent A: `a25bcd20`, merged `7e5b59f`) -> Parallel `M1.B` (`b474c44a`, merged `dde0415`) | `M1.C` (`d964862a`, merged `35e39c3`) | `M1.D` (`fde9a35c`, merged `3e73cc3`) | `M1.E` (`b1f8d4ce`, merged `ad4e4e7`) -> `M2` (`395a8cf8`, merged `5edd0915`) + `Gate 1` repairs (`03e5ee61`, merged `003e10ff`, docs pushed `d944bf7a`) -> `M3` (`G1–G7` + partial `G8`/`G9` local Windows verified on `003e10ff`) -> `M4 / G10` Dogfood Fixes (`bd5f5c37`, merged `c7ce2439b284983e3628510a7585ee0ea631c76f`, `tree 74c0cfd9c5352cf3bccf35cc16980da4d2ec7304`, full Gate 1 + Gate 2 Delta + 3x real 3-node Dogfood PASS) -> **Next: Await Hùng's approval for `G1-XH`, `G5-LLM`, hosted GitHub CI (`PR`/`main`/tag), or `main` merge/release**.


## M2 Integration & Gate 1/2 Checkpoint (`003e10ff73be3f5ce3124e946ba4528007a93464`)

- **Integrated Commit (`integration/peerpact-win06-writer-renewal-20261224`):** `003e10ff73be3f5ce3124e946ba4528007a93464` (`tree aa7a03a3fff8abdd9133f3b853884545f4cd86e6`, docs pushed at `d944bf7a50322945142883cf966354399464c3d6`)
  - `M0` (`feat/m0-inventory-handoff`): `2ab12268` -> `2cda842b` (Agent F `APPROVE 1b892e4c`)
  - `M1.0` (`feat/unified-config-schema-v7`): `a25bcd20` -> `7e5b59fc` (Agent F `APPROVE 1b892e4c`)
  - `M1.C` (`feat/board-graph-wake-unification`): `d964862a` -> `35e39c33` (Agent F Shard 2 `APPROVE 5d2c06a2`)
  - `M1.E` (`feat/cross-os-packaging-and-ci`): `b1f8d4ce` -> `ad4e4e7c` (Agent F `APPROVE 1b892e4c`)
  - `M1.B` (`feat/membership-and-transport-hardening`): `b474c44a` -> `dde04150` (Agent F `APPROVE 1b892e4c`)
  - `M1.D` (`feat/git-team-artifact-unification`): `fde9a35c` -> `3e73cc3c` (Agent F Shard 2 `APPROVE 5d2c06a2`)
  - `M2 Wiring` (`feat/m2-integration-wiring`): `395a8cf8` -> `5edd0915` (Agent F `APPROVE 1b892e4c`)
  - `Gate 1 Repairs` (`feat/gate1-e2e-repairs`): `03e5ee61` -> `003e10ff` (Agent F `APPROVE 1b892e4c`, Gate 1 PASS, Gate 2 delta re-check `5d2c06a2` + `40964b77` PASS)
- **M2 Baseline (`003e10ff`) Verification Summary:** `101/101` E2E (`338s`), `24/24` meta, `577/577` offline plugin tests, `1253/1253` workspace Rust tests (`--test-threads=4`), `13/13` `win_acl::` (`--test-threads=1`), `55/55` contract/guard suites, `fmt`/`clippy` clean.

## M3 (`G1–G9` on `003e10ff`) & Final M4 / G10 Checkpoint (`c7ce2439b284983e3628510a7585ee0ea631c76f`)

- **Final Verified Code Candidate (`integration/peerpact-win06-writer-renewal-20261224`):** `c7ce2439b284983e3628510a7585ee0ea631c76f` (`tree 74c0cfd9c5352cf3bccf35cc16980da4d2ec7304`) — merges `feat/m4-dogfood-fixes` (`bd5f5c375a733ff3949eca20cdd12a6f751d6de9`, Agent F `APPROVE 1b892e4c`).
- **Release Binaries Built & Verified on `c7ce2439` (`cargo build --workspace --bins --release --locked`):**
  - `target/release/peerpact-node.exe` SHA-256: `66DBF2E22CD1EA30263F2BE04281E1A067DF79DA880422F438BD4A0CE924110D`
  - `target/release/peerpact-relay.exe` SHA-256: `82A8252DF839401EDDA290E4C0B42F3837A11E9E4E09F65484007876400BBB87`
- **M4 Dogfood Defect Fixes (`bd5f5c37` -> `c7ce2439`) & Regression Tests:**
  1. Serialized live membership clock checks and deferred outbox sends on non-terminal `ClockRollback` instead of deleting outbox rows (`roster::tests::outbox_check_defers_on_clock_rollback_and_live_checks_serialize`, `timed_membership::multi_peer_flush_outbox_under_concurrent_watermark_updates_drops_zero_rows`).
  2. Synchronized `direct_wake::bound_pin` / `peers.role` on signed membership role upgrades (`"observer" -> "collaborator"/"owner"`) (`direct_wake::tests::timed_membership_role_upgrade_updates_bound_pin_and_insert_board_avoids_sqlite_busy`).
  3. Avoided `SQLITE_BUSY` inside `direct_wake::insert_board` write transaction under active timed membership (`direct_wake::tests::timed_membership_role_upgrade_updates_bound_pin_and_insert_board_avoids_sqlite_busy`).
- **Full Gate 1 + Gate 2 Delta + M4/G10 Re-Verification (Executed Directly on `c7ce2439`):**
  - `PEERPACT_UPDATE_OFFLINE=1 node tests_e2e/run_all.mjs --tier all` (`66DBF2E2...`, `82A8252D...`): **101/101 PASS** (`350.56s`, `7` files; 1 optional subtest skip in `tier1_area6` without devbox pair)
  - `node --test tests_e2e/run_all.meta.test.mjs`: **24/24 PASS** (`0.74s`)
  - `PEERPACT_UPDATE_OFFLINE=1 node --test plugin/scripts/*.test.mjs`: **577/577 PASS** (`160.57s`)
  - `cargo test --workspace --all-features --locked --no-fail-fast -- --test-threads=4`: **1246/1246 PASS** (`0` failed, `0` ignored, `520.19s`, clean full pass after 2 initial `--test-threads=4` wall-clock contention flakes in `bound_auth::established_membership_outlives_invitation_and_restart` and `realtime_control_ws::p0_ui_long_poll_next_returns_immediate_resync_required_for_stale_cursor`)
  - `cargo test -p peerpact-node --lib win_acl:: --locked -- --test-threads=1`: **13/13 PASS** (`42.29s`)
  - `cargo test -p peerpact-node --test tos_guard --test mcp_contract --test win_subprocess_git_cache --test safety_rules_r1_r8 --locked`: **55/55 PASS** (`164.02s`)
  - `cargo fmt --all -- --check`: **PASS**; `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: **PASS** (`0` warnings)
  - `git diff-tree --check 4b825dc642cb6eb9a060e54bf8d69288fbee4904 HEAD`: **PASS**; CI `secret-scan` (`0aed1929..HEAD` + `429` tracked files): **PASS** (`0` findings)
  - **Gate 2 Holistic Delta (`5d2c06a2`):** **PASS**
  - **M4 / G10 Real-User 3-Node Dogfood Re-Run (`40964b77`):** **3/3 consecutive real 3-node runs PASS** (`Owner` + `Worker` + `Observer`, PeerUI DOM V2 exchange, `"observer" -> "collaborator"/"owner"` upgrade, Board + `@mention` + `direct_wake` + Graph observation + `flush_outbox` `0` spurious deletes / `0` `hash_mismatch`, disjoint DAG + lease + git worktree + checkpoint + SHA-256 test verification + independent verify, `taskkill /F` offline catchup + `project-export`/`project-restore`, `/v1/handoff/v2/prepare` + `/receive` replay `409`).
- **M3 `G1–G9` Baseline Scope (Executed on `003e10ff` prior to `bd5f5c37` merge):**
  - `G1–G7` local real-node acceptance suites (`bound_auth_ui` + `tier2_tunnel_connect_graph_update` `9/9`, `tier2_backend_graph` `10/10`, `tier1_backend_graph` + `tier3_pairwise` + `tier4_workflows` `41/41`, `live_acceptance_03/run.py --volatile-relay` `52` checks across 4 cases, `G4` policy + timed expiry + `project-export`/`restore`, `G5` `direct_wake`, `G6` 4-node Graph + `SIGKILL` catchup, `G7` `test_writer_lock.py` `5/5` + real git worktree/checkpoint/R8 review) **PASS**.
  - `G8`: `16 MiB` 60% `taskkill /F` auto-resume (`BLAKE3` match, `0.1125 MiB/s`, `29.04/25.88 MiB` RSS), `2 GiB` file `b3check` + `offer()` (`22.78/22.14 MiB` RSS), and `8`-node (`p95=259.24ms`, `207.75 MiB` RSS) + `50`-node (`100%` WSS, `0` idle polls, `50/50` delivery, `p95=1002.3ms`, relay `15.99 MiB` RSS, aggregate `1251.11 MiB` RSS, `4/4` restart recovery) local synthetic loopback WSS scale **PASS**.
  - `G9`: Windows `v6 -> v7` SQLite migration + `get.ps1` + `install-antigravity.mjs` + `.peerpact-tx` atomic rollback + Ed25519 tamper/downgrade refusal + `128/128` installer/updater/trust tests **PASS**.
- **Explicit `BLOCKED` / `NOT_RUN` / `HELD` Ledger:**
  - `G1-XH` (`Windows↔Linux` cross-host transport): **`BLOCKED / NOT_RUN`** (awaiting authorized remote host details from Hùng).
  - `G5-LLM` (single bounded real-model wake call): **`BLOCKED / NOT_RUN`** (awaiting explicit single-call scope from Hùng).
  - `G8` full `2 GiB` (`32,768`-chunk) Windows loopback chunk loop: **`HELD`** (`~5.06h` extrapolated > `90m` gate budget; `16 MiB` 60% kill-resume, `2 GiB` BLAKE3+`offer`, and `8`/`50`-node WSS scale passed); `crates/peerpact-node/tests/artifact_stress.rs`: **`NOT_RUN`** on Windows (`#![cfg(target_os = "linux")]`).
  - `G2` / `G3` `peerpact-relay server` / `archive-export` & `run_durable_e2e.py`: **`NOT_RUN`** on Windows (Linux-only `#[cfg(unix)]` / `systemd`).
  - `G9` hosted GitHub Actions CI (`Linux / Windows x64 / macOS Intel & ARM`): **`NOT_RUN`** on branch until PR / `main` / tag trigger (with Hùng's approval).
- **Next Steps:** Present final verification & ledger to Hùng and await explicit approval before running `G1-XH`, `G5-LLM`, triggering hosted PR/CI runs, merging to `main`, or issuing a release.


## M5–M5.3 Unified Integration, 5-OS Hosted CI & Issue #10/#11 Checkpoint (`dfa941c844509f5140aab24a1f87bccb8990db6b`)

- **Verified Code Candidate SHA:** `dfa941c844509f5140aab24a1f87bccb8990db6b` (`tree ae665af296fe97c8f73ad3a98233d4cf0c7e976c`, branch `integration/peerpact-win06-writer-renewal-20261224`, base `e0072a21`). *This docs-only update sits on top of `dfa941c8` and makes zero code, workflow, or binary changes.*
- **Milestone Chain:** `e0072a21` -> `1f04238f` (M5 unified batch + live Win↔Linux XH proofs) -> `3640c016` (M5.1 `clippy 1.101`, `artifact_transfer.rs:652` lock wait, `get.ps1` `System32\tar.exe` + PS 5.1 + `.NET SHA256`, `secret-scan` 4-path pre-remediation cutoff baseline) -> `028761db` (M5.2 `artifact_stress.rs` `allow(clippy::print_stderr)` + split legacy CI baseline literals; Shiro CI `51813836010` `23/23` on rerun) -> **`dfa941c8`** (M5.3 QA05 Issue `#11` fixes: `3e08e07e` dotted/wildcard `seq.<pid>.` scope isolation, `9fb54e77` pre-write Board auth + Option A storage-only ratchet rollback, `ec9bb322` `graph_observation` `RESERVED`-first WAL tx + `SQLITE_BUSY_SNAPSHOT -> RateLimited` + non-sensitive `diag` tags, `1398c523` E2E hub fixture startup serialization & port reservation).
- **5-OS Hosted CI Run `51836737583`:** [`https://github.com/SUGirlBae/PeerPact/actions/runs/51836737583`](https://github.com/SUGirlBae/PeerPact/actions/runs/51836737583) — Attempt 1 `22/23` `success` (`1` failure: `plugin (node, windows-latest)` job `160257913745` wall-clock flake `plugin/scripts/hook-lifecycle.test.mjs:354`, `1923.9202ms`) -> Attempt 2 (`rerun-failed-jobs`, zero code/gate changes) **`23/23` `success`** (job `160266382324`, `19:52:59Z -> 19:56:05Z`). All `5/5` OS `test` suites, `5/5` `plugin-node`, `2/2` `installer-migration-rollback`, `cargo-audit`, `clippy`, `container`, `diff-check`, `e2e`, `installer syntax`, `mcp-contract`, `rustdoc`, `rustfmt`, `secret-scan`, and `tos-guard` passed.
- **Exact M5.3 Binary SHA-256s:**
  - Windows `peerpact-node.exe`: `53,932,420` B, `61acb723149ea97327ddad295df4ab700c0f324b23a94aa2c5ce2da31e0b44bd`
  - Windows `peerpact-relay.exe`: `11,337,172` B, `82a8252df839401edda290e4c0b42f3837a11e9e4e09f65484007876400bbb87`
  - Linux `peerpact-node` (CI artifact `17868761208`, `19,440,152` B): `48,003,584` B, `7bf29800f6bf7c5796763eb4661935fc44ff3af59823e4fb18040a22dad4282a`
  - Linux `peerpact-relay` (CI artifact `17868761208`): `5,311,360` B, `b953ede7791375105b40de4bd4b00d80bd05d566d0041fb1de211b4c61392e36`
- **Local Verification on `dfa941c8`:**
  - Workspace (`--all-features --locked -j 2 --no-fail-fast -- --test-threads=4`): **`77/77` suites, `1,274/1,274` passed, `0` failed, `0` ignored** (`win_acl::` `13/13`, `peerpact-store` `74/74`, `m10_restore_isolation_and_rollback` `6/6`, `project_backup_restore_security` `5/5`, `member_tags_and_graph` `17/17`, `timed_membership` `5/5`).
  - Plugin + meta (`PEERPACT_UPDATE_OFFLINE=1`): **`601/601` passed** (`0` fail/cancel/skip/todo).
  - Full E2E (`run_all.mjs --tier all` on M5.3 release binaries): **`101/101` passed** (`7/7` files).
  - Clean-room `G10` 3-node dogfood: **`3/3` consecutive PASS** (`91.35s`/`88.91s`/`117.48s`, `30/30` PIDs cleaned).
  - QA05 Issue `#11` real-process Windows verifiers (M5.3 release binaries): **`16/16` PASS** (`store_probe` `7/7`, `membership_lab` `8/8` across `p2p-only`/`server-only` x `expired`/`signed_revocation`/`left`/`clock_rollback`, `graph_lab` 4-node `PASS` with `4` phase rows, `2` observed edges, `hash_mismatch={A:0,B:0,C:0,D:0}`, `observer_board_rows=0`, `observer_wakes=0`; `109/109` total PIDs stopped).
- **Pre-Reboot Cross-Host & Scale Baselines on `1f04238f` (node Win `097f2e6d...df50` / Linux `3b2a4d32...d437`, relay Win `82a8252d...bb87` / Linux `b953ede7...2e36`, CI artifact `17842817508`):**
  - `G1-XH` Part A (Win↔`<AUTHORIZED_LINUX_LAB>` via `<LOOPBACK_SSH_TUNNEL>`): **PASS** (loopback-only, writer-lock refusal on both OSes, V2 bound pairing, 2-way E2EE exact-once, restart pin match).
  - `G3` / Modes / Archive: **PASS** (`server_only` outage `0` P2P leak, cold offline sender + durable relay restart exact-once, Linux `archive-export` `0600`, `11` opaque hex records, `0` plaintext/token hits).
  - `G2/G6/G7/G10` 4-node cross-host: **PASS** (channels, ASCII tags, `ref_seq`, VN/mid-line `[done]`=`0`, observer `403`, cross-OS `473` B inline patch worktree apply with `main` untouched, `verifier_fp != assignee_fp` task lifecycle, restart persistence).
  - `G4` 4-tier delivery: **T1** relay HTTP/WS ACK **PASS**; **T2** recipient SQLite `inbound_commit.v1` **PASS**; **T3** wire `peer.board.persisted` egress **`HELD_FEATURE_GATED_IN_PROD`** (`board_receipt/persistence.rs:389-416` returns `None` outside `#[cfg(test)]`); **T4** bounded `wake_wait` (`0` LLM) **PASS** (`8.063s`, `prose_leaked=false`, plain/replay `timeout`, revoke `200`). **`G5-LLM`:** **`HELD_BY_SCOPE`** (`external_llm_calls=0`).
  - `G8` bounded interrupt/resume + 64-hex BLAKE3 + `direct_tcp` + PK-range compaction EQP: **PASS** (Win `2x8 MiB`, Linux `4 MiB`); full `2 GiB` on M5/M5.3 NTFS/cgroup: **`NOT_RUN_CEILING_EXCEEDED`** (Win `12.0–34.9 hr`, Linux `43.3 hr`; historical QA02-M4 `d665383a` `2 GiB` = `PASS_WITH_90M_CAP_OVERRUN`, `97.42m`, `0.3504 MiB/s`, `blake3_match=true`).
  - `G8-Scale` single-host Win loopback WSS: **PASS** (`N=8` `26/26` `312.11 MiB` RSS; `N=50` `27/27` `1,632.43 MiB` RSS, `17th` observer `403`, `0` dup/lost/stuck).
  - Post-reboot live cross-host rerun on `dfa941c8`: **`NOT_RUN_POST_REBOOT_SSH_DISCONNECTED`**.
- **Open Issues & Backlog (Kept Untouched):**
  - **Issue `#10` (OPEN for Shiro):** fixes `eea56e43`, `44ff41a7`, `3e08e07e` verified (`74/74` store, `5/5` CLI, `7/7` `store_probe`); explicitly acknowledges `SHIRO_028761DB_CI_FINAL_20261226.md` boundary that scoped checksum & monotonicity checks alone do not settle higher-level import authorization/signature policy.
  - **Issue `#11` (OPEN for QA05/Shiro):** all 3 QA05 bugs resolved (`9fb54e77`, `3e08e07e`, `ec9bb322`) and `16/16` real-process Windows verifiers passed; awaiting independent re-verification.
  - **Shiro test-only backlog branch:** `origin/fix/shiro-028761db-fixture-lifecycle-20261226` tip `f26f98e100675ac5f5c29a396f36b4594681cc82` (on `5ba57448e8d18e3f7a9f4139326fbf58046d43a7`).
  - **Not approved for `main` merge or public release.**
