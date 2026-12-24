# PeerPact — Live milestone / team handoff

Updated 2026-12-24 19:35 ICT. **Experimental candidate: not approved for production.**
This documentation branch is a durable checkpoint for Shiro, Codex, Antigravity and other nodes. Use exact source commits, not this docs branch as a binary build input. Publish each completed milestone, including evidence, failures, remaining work and ownership, without waiting for a release.

## Latest tested source

- [Integrated source c0f2e26e](https://github.com/SUGirlBae/PeerPact/commit/c0f2e26eab08c65a7b48355b6510e6e83fd26d6f) on `experiment/rc-win03-ack-integration-20261224`; exact source tree `c6e8597cfebf308d505c24678d4d3a1b7eac141c`.
- Integrated Windows hardening and direct lost-ACK donor `fa74d106`, repair journal, signed receipt foundation and durable project authorization. Subsequent changes `61c44116` and `c0f2e26e` correct test fixtures only.
- Linux `cargo check --locked --offline -j1 -p peerpact-node --all-targets` PASS after wake-target fixture correction; full latest node Rust unit suite **422/422 PASS**; selected repair/receipt/Graph/wake/direct ACK subset **41/41 PASS**, included in 422, not additive.
- Native Linux x86_64 locked release build of node and relay PASS (19m28s), tested using exact source. Package is a lab candidate, not approved RC.

## New live acceptance milestone: 4/4 scenarios, 52/52 individual checks

Linux x86_64, two genuine independent node processes and a durable loopback relay on one host. Codex QA03 harness at `453504a3e0b4056d40af6fea61311a0a3353d714`: all seven files verified against Git; sole harness difference is BASE commit anchor in lab.py (from fb8e8f4 to c0f2e26e). Offline harness contract tests 18/18 PASS. Four live cases:

| Case | Result | Evidence |
|---|---|---|
| Direct lost ACK warm | PASS, 8 checks | [JSON](../tests_e2e/live_acceptance_03/evidence/c0f2e26e/linux-x86_64/lost-peer-ack-warm.json) |
| Direct lost ACK cold | PASS, 8 checks | [JSON](../tests_e2e/live_acceptance_03/evidence/c0f2e26e/linux-x86_64/lost-peer-ack.json) |
| Server lost ACK | PASS, 8 checks | [JSON](../tests_e2e/live_acceptance_03/evidence/c0f2e26e/linux-x86_64/lost-server-ack.json) |
| P2P / Server / Hybrid matrix, durable mailbox restart | PASS, 28 checks | [JSON](../tests_e2e/live_acceptance_03/evidence/c0f2e26e/linux-x86_64/matrix.json) |

All four report cleanup PASS, children stopped, first probe PASS, same IDs/pins, no model calls. Matrix: 12 IDs per replica, 3 correlated replies, zero duplicates/pending; durable mailbox persists across server restart. Lost ACK cases reaccept exact frame as zero-write, no duplicate Board/mention. This is synthetic short-code pairing, **not WAN**, V2 repair in the harness, live model wake or signed recipient-to-sender proof. V2 repair and receipt were separately demonstrated in Rust lab tests.

## Exact Linux lab binaries (no release approval)

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| peerpact-node | 44253512 | `12b81bf4bd39bff755feaeea77b89156b6939e0433e7519255a6f6fc014f53aa` |
| peerpact-relay | 5309768 | `b742031b49f69d610b0f28c589425de59c2fa79f9b4cebbe9515b72719e4b78f` |
| wake-wait-mcp.mjs | 5748 | `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d` |

Lab manifest SHA256 `880ec9dc9c9193a54aa42891567cbbd3eb2cacd3d84a5d63ec1dc6627063fa55`. [Manifest](../tests_e2e/live_acceptance_03/evidence/c0f2e26e/linux-x86_64/LAB-TEST-CANDIDATE.json), [evidence hashes](../tests_e2e/live_acceptance_03/evidence/c0f2e26e/linux-x86_64/SHA256SUMS). The adapter is hashed but not executed by QA03. Do not relabel the lab package as official RC or upgrade an existing node on this evidence.

## Native gates in progress

[Native CI run 51584704045](https://github.com/SUGirlBae/PeerPact/actions/runs/51584704045), workflow-only commit `1e93be491dcce24c654464c4aa5ee6a6dbc46c48` with exact parent c0f2e26eab08c65a7b48355b6510e6e83fd26d6f. Windows build, explicit modes and WSS, 12/12 bound-pairing tests, 3/4 two-node tests, synthetic wait 1/1 passed. Windows remaining failures are actual ACL verification/hardening on the hosted-runner temp directories: 1 artifact test, 6 hosted-renewal tests, 1 V2 repair test, 3 ACL tests; targeted 34/35 and win_acl 7/10. Do not loosen owner-only checks to pass. Determine whether explicit non-owner ACEs are injected by fixture/runner or the verifier misreads valid ACLs; isolate with observed SDDL category and fresh test folders before fix. macOS job queued at 19:35. Antigravity is responsible for Windows PP-WIN-04; Codex independent QA-04; Shiro integration, common runtime and source evidence.

## Next milestones / blockers

1. Native Windows ACL/DPAPI fix and real rerun; macOS exact gate.
2. Exact integrated Windows/Linux build and hash-pinned independent cross-machine acceptance, only approved fresh lab contexts.
3. Signed Board recipient proof egress/negotiation and protected V2 repair live authority remain incomplete; actual host mention not yet proven across real machines. Keep old pending rows HOLD/UNKNOWN. No automatic resend, re-pair, new auth card, old data or production changes; no main merge or release.
4. Re-run integrated artifact resume/throughput, 50-node and team workflow gates as appropriate. Preserve outcome evidence; do not skip stages or claim tests from older commits apply to new source.

This handoff contains only public source metadata and synthetic test evidence, no real node data, credentials, or operator-private paths. Follow the product plan branch `docs/peerpact-team-rc-plan-20261224` for longer-term scope.
