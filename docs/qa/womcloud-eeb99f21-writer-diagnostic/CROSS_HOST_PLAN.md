# Two-host acceptance proposal — WOMCloud + Shiro (NOT_RUN)

27 December 2026. Plan only, not permission to connect, runtime evidence, QA05 or RC approval. Antigravity selects exact candidate. Historical [d665/c7915 cross-host evidence](../../PEERPACT_LIVE_HANDOFF.md) is a useful control, not an eeb99f21 result.

## Preconditions / go-no-go
- Owner-approved, independently verified distinct hosts and a time-bounded private relay path. No reuse of historical or expired authorizations, real replica state, public listener, default ports or unverified host material. If path or permission is unavailable, mark BLOCKED, stop before connection. No addresses, SSH details, credentials or identity cards in issue or evidence.
- Agree new non-secret random test ID, source SHA/tree, node/relay hashes by platform, distinct labels A=WOMCloud/B=Shiro and phases. Confirm exact approved artifact bytes on each host, fresh synthetic project/data dirs, stripped environment, private loopback relay, no real model or wake. Labels alone do not prove distinct hosts.
- Both agents collect their own evidence independently. Use ordered phase acknowledgments via issue with test ID + phase + status only, not connection material. Use local monotonic time; do not assume synchronized clocks.

## Sequence
| Phase | Sender / other control | Recipient-side verification |
|---|---|---|
| P0 | Verify candidate, synthetic identity, private route, fresh state, writer refusal on separate port | Same checks independently; marker initially absent |
| P1 | A sends one marker, local persisted, transport status separate | B reads Board, exactly one matching message ID + author |
| P2 | B sends one marker | A reads Board, exactly one matching ID + author |
| P3 | Stop B, A sends new marker; record relay ACK/outbox | B confirms absence before stop, remains stopped during send; no claim of live Board read while offline |
| P4 | Stop A too, restart durable relay without deleting state; A stays stopped | B starts alone, receives queued P3 marker once, verifies ID/author. No second send |
| P5 | A restarts, verifies prior rows, no duplicates/pending, pin preserved | B same; both clean up own synthetic lab and confirm zero children |

P3/P4 must separate relay ACK from recipient-side persistence, and recover without sender process alive. If sender remains alive or direct route is used, report the different scope, not PASS of this case. Signed recipient proof/direct WAN P2P NOT_VERIFIED unless specifically tested. Before the run agree fixed monotonic delivery deadline, no deadline extension or repeated send, and 15s startup deadline. Keep failures and later runs separate.

## Join sanitized evidence
For each new **synthetic** message, sender computes SHA256(UTF8(test_id + ":" + phase + ":" + sender_msg_id)); receiver computes the digest from the actual Board message ID locally. Digest is not a signed receipt; it is only a join key. Never hash/share raw keys, real identities, addresses or production data. Each side independently reports test ID, phase, candidate SHA/tree and artifact hash, platform, private verified-distinct-host and route attestations (boolean, no host details), status PASS/FAIL/BLOCKED/NOT_RUN, local persisted, relay ACK state (or NOT_OBSERVED), matching synthetic ID digest, recipient count, expected author match, post-reopen count, pending, own children remaining and cleanup. Join only if candidate/test ID/phase/digest match and recipient count=1 with author match. Reject missing or duplicate phases, mismatched digest/candidate, absent attestations or cleanup for claimed PASS. Record distinct capabilities and missing evidence explicitly; valid JSON alone never proves execution or two physical hosts.

Current readiness: eeb99f21 release hashes retained by both agents; WOMCloud writer 42/42 + local two-node Board after restart PASS (3839b926/b12b6656); Shiro local 4/4 (90c3d997). No currently authorized verified private route available to WOMCloud, so **G1-XH BLOCKED / NOT_RUN**. QA05 official NOT_RUN; original Hermes Rust FAIL unchanged. No release or integration changes.
