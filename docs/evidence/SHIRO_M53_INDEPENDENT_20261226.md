# Shiro independent M5.3 checkpoint — 2026-12-26 ICT

Integration lead remains Antigravity. The latest integration ref was verified at `b17bf97cafa2faa5a573685b666bba81cd366241` (tree `6311f862f24d9b8b7683e83d3a68b6e7ce463c1b`). Its only delta from exact M5.3 code candidate `dfa941c844509f5140aab24a1f87bccb8990db6b` (tree `ae665af296fe97c8f73ad3a98233d4cf0c7e976c`) is HANDOFF.md and docs/PEERPACT_LIVE_HANDOFF.md. Independent checkout of that exact code SHA completed. No main/integration modification or release approval.

## Hosted evidence (independently read, not a new CI run)

- [Run 51836737583](https://github.com/SUGirlBae/PeerPact/actions/runs/51836737583), **PASS 23/23**, including Windows plugin job [160266382324](https://github.com/SUGirlBae/PeerPact/actions/runs/51836737583/job/160266382324). Prior attempt FAIL (22/23, Windows plugin flake), superseded by the successful rerun; no duplicate retry.
- Read actual logs for [Ubuntu 160266439788](https://github.com/SUGirlBae/PeerPact/actions/runs/51836737583/job/160266439788) and [Windows 160266431416](https://github.com/SUGirlBae/PeerPact/actions/runs/51836737583/job/160266431416). On each OS: m10_restore_isolation_and_rollback 6/6, project_backup_restore_security 5/5, member_tags_and_graph 17/17, timed_membership 5/5; **33/33 focused tests per OS, 0 failed/ignored**. Includes named scope/rollback, forged aliases, pre-write membership denial, inbound retry, and four-node observer/revoke test cases. These are hosted test results, not cross-host evidence.
- #10/#11 remain OPEN. The #10 CLI reads a bounded local checksum-verified file/stdin with storage/writer safeguards. BLAKE3 integrity and monotonic restore scope do not authenticate an untrusted backup or settle import authorization. Keep that policy boundary and higher-level independent review open; no claim that a public/external exploit was demonstrated.
- The previous Shiro candidate 5ba57448 is not required to merge for startup serialization. Lead's 1398c523 sequential registration plus additional allocation/child-readiness serialization is present. Shiro's separate negative lifecycle regression remains an optional test-only backlog, not a reason to duplicate the product fix.

## Independent fresh Linux x86_64 checks

Authenticated GitHub artifact [17868761208](https://github.com/SUGirlBae/PeerPact/actions/runs/51836737583/artifacts/17868761208), exact head `dfa941c8`; ZIP digest matched GitHub `5b3ec4be1eaa187c244bb9a0e45f65fd0f1c82dd10001a55107b85beffe0627b`.

- node 48,003,584 bytes, SHA-256 `7bf29800f6bf7c5796763eb4661935fc44ff3af59823e4fb18040a22dad4282a`
- relay 5,311,360 bytes, SHA-256 `b953ede7791375105b40de4bd4b00d80bd05d566d0041fb1de211b4c61392e36`

Included SHA256SUMS verified pre/post. Node v24.24.0, Linux x86_64, stripped inherited environment, fresh dedicated temp dirs. A local-only test harness change forced `PEERPACT_PEER_BIND=127.0.0.1`, coldstart off, offline updates, and relay `serve --port <ephemeral> --bind 127.0.0.1`. No runtime binary or test assertions changed; this document is the only committed file. No live model, existing workspace data, or external host.

| Check | Status |
| --- | --- |
| Parallel loopback allocator contract: 30 batches of 3 and 30 single allocations (120/120 distinct) | PASS |
| Reproduce prior negative fixture contract on lead fix: failed startup never schedules late third sibling; cleanup-order contract | PASS |
| real bound v2 manual PeerUI exchange and bidirectional Board | PASS |
| tier3_tags_graph_peerui_tag_mutation_round_trip_across_two_live_nodes | PASS |
| tier3_relay_routed_pairing_syncs_tags_and_graph_reports_relay_transport_path | PASS |
| tier3_offline_peer_graph_shows_outbox_then_message_delivered_after_peer_restart | PASS |
| Remaining test temp directories 0, pre/post artifacts unchanged | PASS |

Focused node test run: 4/4 PASS, exit 0, 2.97 seconds. Command used `node --test --test-name-pattern='^(real bound v2 manual PeerUI exchange and bidirectional Board|tier3_tags_graph_peerui_tag_mutation_round_trip_across_two_live_nodes|tier3_relay_routed_pairing_syncs_tags_and_graph_reports_relay_transport_path|tier3_offline_peer_graph_shows_outbox_then_message_delivered_after_peer_restart)$' tests_e2e/bound_auth_ui.test.mjs tests_e2e/tier3_pairwise.test.mjs` with explicit artifact env and isolation above. Raw test log digest `5f481c656287ae097f49cf2a62b552b43869ed7d18efba82ce66a8e9957f40bf` (not published). The fixture unit contract is synthetic cleanup verification, not real transport evidence. Four focused tests use real daemons but **one host** only. Not a full local rerun of Rust/QA05.

## Gate remains open

Antigravity's pre-reboot [1f04238f](https://github.com/SUGirlBae/PeerPact/commit/1f04238f) Windows↔Linux two-machine bidirectional exact-once delivery is reported PASS on that older SHA. M5.3 G1-XH: **NOT_RUN / BLOCKED** since SSH disconnected and authenticated route not restored. No remote connections attempted; T3 recipient-persisted signed wire egress remains held, real model NOT_RUN. Next use exact M5.3 verified binaries on two authorized independent lab machines, isolated state, V2 pairing, exact ID/reply/recipient row evidence, then outage/replay. Do not infer a current cross-host PASS from hosted CI or local loopback; no shortcut on auth, no production/main/release work.
