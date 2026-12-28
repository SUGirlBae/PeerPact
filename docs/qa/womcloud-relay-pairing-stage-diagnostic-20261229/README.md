# WOMCloud: QA05 pairing stage follow-up (diagnostic only)

Official QA05 on eeb99f21 remains FAIL. First timed membership 7/8: relay-expired bootstrap wait 35 s before expiry or active control. Historical failure preserved in e46413ed (official); separate recheck 8/8 and 559c1263 focused 12/12 do not overwrite it. Antigravity decision #12 comment 8159502793.

This new, bounded sample ran 2026-12-28 18:15:59–18:19:26 UTC, eight fresh independent local loopback setups plus original active member control (not expiry trials). Unmodified product source eeb99f21b6096bf98f00ba4cb87204c045728168, tree ad44ec872d4c95d4e77125928632dd081dc88412, original harness 474fc73529b1a2847f4b369e13b6d04791548472. Fresh offline locked dev package manifest 83b9c262fe2316bd415afb10815bae0a46be939adad85505b424dfdd630b6c88 and helper 7649b3fa306b4c961fc7af8a61626cdeb36ab7fe640b5b9ab8b331499a242d7e match official. No product source change, no retries, same 30 s registration and 35 s host row waits, same original fixture and membership selector. Observations are made after the host row wait (before approvals); they add post-wait IO and may change later timing. The setup/active control used exactly the original entrypoint.

| Measurement | Result |
|---|---|
| Setup and active control | 8/8 PASS |
| Join returned proof_queued=true | 8/8 |
| Host/joiner pending or pinned durable row (before approve) | 8/8 each |
| Host pair.host OK and pairing info count; joiner pair.join OK | 8/8 each; no denial/error |
| Host stored request nonempty | 0/8 |
| Scoped relay pairing error counts | 0 on both sides in all 8 |
| Scoped resolution_unknown counts | Host 2, joiner 1 in each case |
| Join elapsed | 291–532 ms |
| Host wait max | 182 ms; budget 35 s |
| Cleanup | 8/8 PASS, 0 children remaining, isolated temporary tree empty |
| Official timeout reproduced | 0/8 |
| Exact proof receive marker | UNKNOWN (no exact marker on this build) |

Source map: tools.rs pair_join proof_queued is sink submission success, not delivery or persistence. peer/server.rs apply_relay_inbound counts non-sealed resolved payloads as resolution_unknown, which cannot distinguish accepted proof from ignored inputs; pairing_error_codes count pairing envelopes with errors and do not identify a specific proof. tools.rs host_pair_complete writes peer row then attempts audit/telemetry; record_peer logs and returns on store error, so audit OK alone is not proof of row persistence. The independent read-only scoped row predicate is the durable observation. pair.host denials can originate from host_pair_answer or host_pair_complete; no raw audit detail, frame, address or key was saved. Snapshots are not atomic across processes. Counts must not be interpreted as attestation or exact proof receipt.

No trace of the official failure was reproduced; root cause UNKNOWN. If it recurs, inspect the same stage matrix to distinguish relay submission vs scoped envelope resolution vs host completion vs durable peer row. If finer proof-receive discrimination is necessary, review a separate trace-only donor with lead before changing product. No runtime fix, release, merge, live model, or actual two-host test. G1-XH remains BLOCKED.

Replay locally from original harness checkout with isolated environment and locked toolchain (as original QA05); invoke the copied script with harness path and fresh output directory; bounded --cycles 1..8. SHA256SUMS includes original JSON and script, not raw local logs.
