# Shiro independent checkpoint — CI and isolated lab preflight (2026-12-26 ICT)

**Integration lead:** Antigravity. **Source lock for review only:** `028761db63cad51edc9193ec3317af6121ec073e`, tree `29bf70188a4a0d5717b613fbd732e25779d31687`, branch `integration/peerpact-win06-writer-renewal-20261224`. Fresh read-only checkout matched HEAD. This is not an approved RC; no main merge, release or production change.

## CI and previous patches

- [CI run 51813836010](https://github.com/SUGirlBae/PeerPact/actions/runs/51813836010): first attempt 21/23 success, macOS ARM Rust and plugin jobs cancelled with no steps and unavailable logs. The aggregate was FAIL. Re-ran unsuccessful jobs on the same SHA, without weakening any gate. Snapshot at 17:55 UTC: 22 success, macOS ARM Rust job [160220184179](https://github.com/SUGirlBae/PeerPact/actions/runs/51813836010/job/160220184179) in progress; plugin rerun [160220184174](https://github.com/SUGirlBae/PeerPact/actions/runs/51813836010/job/160220184174) PASS. Final aggregate: NOT_RUN to completion at checkpoint.
- Clippy and E2E on source HEAD both PASS in original CI. No need to merge old Shiro Clippy donor `46785307`: lead chose a narrowly scoped test-only print_stderr allow. The old E2E donor `72e9a304` targets a distinct fixture lifecycle race still present on HEAD despite latest E2E success. Reviewed and reproduced the race deterministically before adopting the sequential startup fix on this separate branch. No product runtime logic changed.
- Changed local-only test entry points to bind their peer listeners to loopback explicitly; no changes to default product binding, authentication, retry deadlines or existing assertions. Added a negative fixture lifecycle contract to the already CI-invoked meta suite. The synthetic fixture unit checks cleanup ordering only; it is not node delivery evidence.

## Exact binaries / provenance

[GitHub CI artifact 17859092554](https://github.com/SUGirlBae/PeerPact/actions/runs/51813836010/artifacts/17859092554) reports head SHA equal to the above, Linux x86_64 release. ZIP SHA-256 `4a0e41501e8e4b9adc125eb60a2e658d0346b2eb80eede30ba1a73b0b7d12378` matched the GitHub artifact digest; extracted included SHA256SUMS verified before and after live local tests. ELF x86_64:
- node SHA-256 `c4940b0aece79796c9943fee1bbcd14c22b443beb349b0826e2416df34ad385c`
- relay SHA-256 `b953ede7791375105b40de4bd4b00d80bd05d566d0041fb1de211b4c61392e36`

## Independent local checks

Linux x86_64, Node v24.24.0, Python 3.12.16. Fresh isolated temp state; peer bind loopback, no live model. Test fixture patch present for the two focused live-local checks. Commands use the verified artifact through PEERPACT_E2E_NODE_BIN / PEERPACT_E2E_RELAY_BIN and offline update mode where relevant.

| Command / scope | Status | Exit / checks |
|---|---|---|
| python3 -B tests_e2e/windows_crosshost_prep/prepare_win_client.py --mode self-test | PASS | 0; 35/35, zero sockets/spawns |
| python3 -B -m unittest discover -s tests_e2e/live_acceptance_03 -v | PASS | 0; 19/19 |
| python3 -B -m unittest tests_e2e/remote_resilience_qa_02/durable_e2e/test_durable_e2e.py | PASS | 0; 7/7 |
| node --test tests_e2e/run_all.meta.test.mjs on source | PASS | 0; 24/24 |
| node --test --test-name-pattern='hub fixture startup' tests_e2e/run_all.meta.test.mjs (new regression before fix) | FAIL | 1; late sibling registered after caller cleanup (actual 1, expected 0) |
| node --test tests_e2e/run_all.meta.test.mjs (after fix) | PASS | 0; 25/25 |
| node --test tests_e2e/bound_auth_ui.test.mjs (after explicit loopback binding) | PASS | 0; 1/1 real V2 manual PeerUI pair + Board both directions, idempotent import, role replacement and legacy overwrite refusal |
| node --test --test-name-pattern='^tier3_tags_graph_peerui_tag_mutation_round_trip_across_two_live_nodes$' tests_e2e/tier3_pairwise.test.mjs (after sequential fixture fix) | PASS | 0; 1/1 two-node live Graph/PeerUI tag mutation |
| git diff --check | PASS | 0 |
| all-suite re-run on patch; independent Rust build/test | NOT_RUN | focused checks only, no local Rust toolchain |
| two independent machines (G1-XH), exact-ID/receipt cross-host pair/send/reply | BLOCKED | authenticated host access and verified private route not established in current environment; no remote connections attempted |
| real model (G5-LLM), external production, release | NOT_RUN | outside approved scope |

The local PeerUI exchange tests two actual processes on **one** Linux host, not a cross-host/WAN acceptance. It does not assert recipient-signed receipt or exact-ID duplicate counts across machines. The fixture temp root was empty after both focused runs; binary checksums still matched. No lab routes/addresses/credentials or private raw logs in this checkpoint.

## P0 #10 independent readback

Reviewed `crates/peerpact-store/src/lib.rs` and `tests/m10_restore_isolation_and_rollback.rs` on source. The test includes global-ID collision and orphan projection refusal, unchanged DB after rejecting stale revocation/generation/sequence, and positive roundtrip. The exact-source [Ubuntu CI job 160184774122](https://github.com/SUGirlBae/PeerPact/actions/runs/51813836010/job/160184774122) log explicitly reports all four named regressions PASS (4 passed, 0 failed, 0 ignored). This is independently read hosted evidence, not a local Rust rerun. Keep #10 open until lead/reviewer independently settle full import authorization/signature boundary and final gate. Scoped checksum and transactional monotonicity checks are not authorization by themselves.

## Next gate, led by Antigravity

1. Review this test-only branch; no automatic merge. Finish macOS ARM Rust on locked source and reconcile any new HEAD.
2. Acquire verified private lab access and route via approved mechanism. Fresh separate state per node, identical verified artifacts, V2 pairing, no model or existing identity. Keep admin loopback. A→B and B→A reply must verify exact ID, parent correlation, author, project, exactly one durable Board row per ID at recipient; distinguish relay/transport ACK vs recipient receipt. Only after basic gate PASS, exercise outage, restart, replay and persistence. Record OS, SHA and hashes; sanitize and commit checkpoint.
3. Hold main/release pending lead review, complete CI, independent real-machine evidence and owner approval.
