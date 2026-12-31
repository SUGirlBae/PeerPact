# Issue #11 — W1 test-only pairing contract donor (31 Dec 2026)

Base: `eeb99f21b6096bf98f00ba4cb87204c045728168`, tree
`ad44ec872d4c95d4e77125928632dd081dc88412`. No product logic changed.
All four cases use fresh synthetic local SQLite databases and generated
identities, real SPAKE2 pairing and no GitHub account lookup or real network
relay. Test-only module in `peer/server/pairing_contract_tests.rs` reaches the
actual `host_pair_complete` and `apply_relay_inbound` paths. No added timeout,
retry, runtime flag, production seam, public endpoint, live model or release.

## Baseline result (expected RED)

Pinned offline Rust/Cargo 1.100.1, Linux x86-64:

```sh
cargo test --locked --offline -p peerpact-node --lib w1_ -- --test-threads=1
```

Compilation succeeded; **2 PASS / 2 FAIL**, exit 101, 441 tests filtered.
This is behavioral RED, not a compile/setup failure. See aggregate-only
`baseline.json` for the recorded values and file hashes.

| Named case | Baseline | Contract |
|---|---|---|
| Positive pairing control | PASS | return OK, scoped peer row 1, pair.host OK audit 1, pairing info 1 |
| Invalid/tampered relay signature | PASS | permanent rejection, hash_mismatch, no row/audit/valid receipt, no cross-project counter |
| Injected peer INSERT failure | FAIL | baseline returns OK with 0 rows, 1 pair.host OK, 1 pairing info; candidate must return error with all three counts 0 |
| Ignored envelope then valid proof | FAIL | baseline unknown count 2, no distinct valid proof count; candidate must have unknown 1 and valid proof 1 |

The SQLite trigger fails only INSERT into peers for the synthetic project.
A separate direct INSERT probe proves the expected injected error; the
positive control proves the normal fixture. The call checks durable peer
row and successful audit/telemetry independently. It does **not** prescribe
an exact new ErrorCode or claim every provisional session side effect has
been rolled back. Receiver-side counter is aggregate only; the proposed
JSON field `pairing_proof_received` means a valid (verified) proof at the
pairing stage, not merely a signature-shaped JSON object or a Board delivery
receipt. The integration lead may choose an equivalent counter name and
document the mapping before replay. The test distinguishes ignored bytes,
tampered signature, valid proof and durable peer state. It does not
require a specific valid-proof count in the storage-failure case because
verification and storage are separate stages.

Replay this same donor against the lead-selected runtime candidate, with
the same scoped injection and rejection guards. No criterion weakening,
retries or runtime implementation in this donor. Commit and retain the red
baseline. The historical official QA05 result remains **FAIL (7/8)**;
this directed injected error is not evidence that the original 35-second
timeout was caused by a SQLite error. Root cause of that timeout remains
UNKNOWN. Candidate replay, native platform CI, actual cross-host / live
relay, real model and production release have not been run here.
G1-XH BLOCKED, G8 full 2 GiB NOT_RUN.
