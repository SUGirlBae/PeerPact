# #10 — timed membership recovery characterization (28 Dec 2026)

**Reproduction PASS 3/3; unpinned fresh timed recovery FAIL 3/3.** This is a recovery usability/contract failure with existing fail-closed membership enforcement, not evidence of authorization bypass or a way to grant access. #10 stays OPEN.

Exact integration `eeb99f21b6096bf98f00ba4cb87204c045728168` / tree `ad44ec872d4c95d4e77125928632dd081dc88412`; CI Linux x86_64 node SHA256 `8b9023cf51fcff28c1371c45933d85d1a2a42cd309a5e03418e634e35e760c89`; node and relay manifest checks before/after PASS. Linux, Python 3.12.16, cryptography 50.0.0; independent BLAKE3 helper from [G8 preflight](https://github.com/SUGirlBae/PeerPact/tree/e9954b0e8978e8855ef2041569e1471e482f97c5/docs/qa/shiro-g8-blake3-preflight) exact binary SHA256 `8876469166c09ece558e2ff34e511e7e2373d2a1434db8eaa91cb35dd8f28e21` (the helper is on the separate production-readiness evidence branch, [e9954b0e](https://github.com/SUGirlBae/PeerPact/commit/e9954b0e8978e8855ef2041569e1471e482f97c5)). Use it only for public synthetic authority fingerprint calculation. Canonical binary signing from `crates/peerpact-crypto/src/membership.rs:507`; fresh test-only Ed25519 and X25519 keys generated in memory by cryptography. No private PeerPact key file read, no real identity, no database mutation except product CLI/authenticated HTTP, no hosted service/model, no imported-node send. All daemons loopback and isolated.

For each fresh cycle, A and B normal bound V2 pair then explicit p2p-only. Install independent known synthetic authority using normal authenticated API on A, B and separate D **before** backup restore; fresh C has no pin. Sign and apply two legitimate one-hour collaborator grants for A and B; list active on both, A sends one authorized Board message to B, both durable row counts exactly one. Stop A/B; export A using real CLI. Source has one pin, two membership records and three watermarks (including project clock); exported payload has two signed records and three watermarks, no explicit local-authority pin field. Restore offline into A, C, D. A selected pin/record/watermark/Board tuples unchanged. C and D imported selected signed records, generation watermarks and Board row byte-equivalent to source. Start C/D only to evaluate membership list; C may attempt the same independently known pin once through normal authenticated API. Never post/send from C/D, never rewrite pin, never bypass fail-closed checks. All children stopped, ports released, lab removed.

- **Initial harness FAIL** preserved in first.json and timed_restore_control_initial.py: CLI restore exit zero but parser expected an `ok` field in raw success JSON. Corrected parser only (exit zero, project ID matches, no explicit false); unchanged product/fixture/gates.
- Corrected 3 fresh cycles **63/63 setup/record/row assertions PASS**, cleanup 3/3. Same-replica restore A 3/3 success, selected state unchanged.
- **Unpinned C acceptance observation FAIL 3/3:** CLI reports successful restore; DB has zero pins, two records, three watermarks, one Board row; membership list and normal subsequent pin attempt both return HTTP 500 `hash_mismatch`; refusal leaves counts unchanged. Reproduces the previously static orphan-risk hypothesis with a legitimate product-generated bundle. Refusal itself is correct fail-closed behavior; do not weaken it.
- **Independently pre-pinned D control PASS 3/3:** restore reports success, existing pin count remains one, imported rows exact, membership list HTTP 200 with two active records. This does not show that D personally has membership or can communicate; D was never granted access or used to send.
- Different signer/tampered archive/expected-project contract, atomic snapshot, import-time signature validation, cross-host, QA05 replay and release remain NOT_VERIFIED/NOT_RUN as applicable. No claim that checksum authenticates archive.

Reproduce in disposable scratch with exact node, helper, Python and installed cryptography:
```sh
python3 -B timed_restore_control.py --binary /path/to/peerpact-node --b3 /path/to/b3_stream --output unused.json --cycles 3
```
Report is diagnostic observations, not exit-code acceptance. Corrected only CLI success parser; initial script and output retained. No raw keys, authority fingerprints, records, signatures, endpoint strings, or raw node logs in reports.

SHA256:
- timed_restore_control.py 8de53ba5fcd21a6f8f1a4336bd49920ebbc31f1e4f40c094565a0fd08e6c5fa8
- timed_restore_control_initial.py ee8f6ef3b665a9e4c393533c8964d3242e1ddd50e70f3b42f2fe763d4e961608
- first.json ded17c0221864560918702843741d75858729810b4b93497f969df72f2e1f6f0
- final.json d7bca14e26908bea0f55575deaf27acceeda81a3c63d82e6a0b80af04b88598e

Recommendation for Antigravity: require independently trusted expected project and authority pin, verify records before mutation, reject missing pin with explicit actionable error (or stage recovery until verified); retain orphan/invalid pin rejection, existing rollback gates and prevent automatic trust of the archive. Document pre-pin workflow or separately specify signed portable backup. Do not close #10 or select release until lead decides contract and independent regression evidence is complete.
