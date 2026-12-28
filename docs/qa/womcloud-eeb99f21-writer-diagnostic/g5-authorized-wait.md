# G5 authorized local wake/wait control — 2026-12-28

**PASS 1/1 named opt-in test; G5 production/real-model HELD, NOT_RUN.** Isolated source build on one Linux x86_64 host; not QA05, not a release binary, not a full G5 or cross-host gate. Executed existing exact test from the design's [Acceptance section](https://github.com/SUGirlBae/PeerPact/blob/eeb99f21b6096bf98f00ba4cb87204c045728168/docs/design/authorized-wake-wait.md) while lead selection pending, not a new harness nor product change.

- Git source commit: eeb99f21b6096bf98f00ba4cb87204c045728168; tree ad44ec872d4c95d4e77125928632dd081dc88412 verified before extracting Git archive.
- Git archive SHA256: 0999b9b7ca5147a7be37ed282fff5ca9e7acf1e9bdc53840c764416d99cd1309.
- Cargo.lock SHA256: eab4143a35e1274d5616d3df9a34a196cabda2b6a6aaa723b9df029e0dd432a7.
- crates/peerpact-node/src/direct_wake.rs SHA256: 13bb614c8811f5c4eb0b8ee5ca7ce918abbd566a56009bc3d88d21a13c4754c5.
- plugin/scripts/fixtures/wake-wait-mcp-runner.mjs SHA256: fab85f4810f11377c8c2ce491a03db55d862ee52df0dfd49ddd24182c9dfed24.
- plugin/scripts/wake-wait-mcp.mjs SHA256: 446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d.
- All five input hashes matched after run, no source patch.
- Rust/Cargo 1.100.1, Node.js v24.24.0, native offline prefilled Cargo cache; fresh separate target and synthetic HOME/TMPDIR, no inherited real service credentials, no QA05 workspace modification. Build jobs 4, incremental disabled, dev/test debug level 0. Local authenticated control router on loopback only. No model, provider, production, public listener or live agent registration.

Exact selector (source from Git archive, toolchain and Cargo cache prepared):

```sh
CARGO_NET_OFFLINE=true CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
CARGO_INCREMENTAL=0 PEERPACT_UPDATE_OFFLINE=1 PEERPACT_TRUSTED_WAKE_MOCK_TEST=1 \
cargo test --offline --locked -j4 -p peerpact-node --lib \
  direct_wake::tests::actual_two_node_authorized_wait_returns_one_opaque_mcp_notice \
  -- --exact --test-threads=1
```

Retained output (path removed, exact test/result lines):

```
Finished `test` profile [unoptimized] target(s) in 6m 16s
running 1 test
test direct_wake::tests::actual_two_node_authorized_wait_returns_one_opaque_mcp_notice ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 440 filtered out; finished in 3.20s
exit=0
```

Started 2026-12-28T03:31:14Z, ended 2026-12-28T03:37:35Z. Test executable SHA256 dd8e67561aeb5a460e574980654f217899932a30aba3653fa8502c10b62f129e, 77,681,696 bytes. Local full compiler/test log SHA256 5d71212b75fb5781e24cd346496a06672d47eda75033c6aa6ee61f12accd7cd5 (not published; contains local paths). Cleanup: isolated TMPDIR empty; process argv0 and Node script argv1 scan matched 0 remaining test executable/MCP runner/MCP child. Build and source directories retained separately.

Test assertions at exact source: two fresh bound V2 Node instances with actual Store, **in-process relay transport** (not separate node/relay daemons); synthetic scoped grant; duplicate wait registration rejected, capability stored as digest not raw; wrong capability and busy wait fail closed. Actual authenticated HTTP router on 127.0.0.1 and real Node.js runner starting stdio MCP child. Normal Board post does not wake waiting child; explicit signed notice yields one accepted projection, opaque message ID matching stored row, no private body; MCP fixture checks exact response keys and second wait returns timeout (no replay). Kill switch and revoke cancel pending waits; next wait denied. Opt-in env present, so selector did not silently skip. This is evidence for local authorized waiting-tool behavior only; no real-model continuation, full wake production lifecycle, deployment, QA05 or G1-XH.

QA05 local remains NOT_RUN pending lead-approved commit/tree & harness; Hermes 149/150 FAIL retained, 429 root cause UNKNOWN. No gate or release change.
