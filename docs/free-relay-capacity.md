# Closed-beta capacity and optional extended WSS lease

This is an isolated experimental follow-up; no public account/worker,
production defaults, open signup, or plan change is performed.

## Proof control is not data-plane control

Hosted Free/default background proof reservations are at most one/hour/node
and one/hour/full project peer. The operator may increase the interval up to
24 hours or disable automatic proofs using `PEERPACT_HOSTED_AUTO_PROOF_INTERVAL_S`;
bad input fails closed. No Board/task/file delivery, explicit manual Probe,
or existing authorized failover is capped by this adaptive presence scheduler.

HTTP relay 429 now maps to the existing `rate_limited` ErrorCode, not
`not_paired`. Existing durable outbox and route backoff retain the same
sealed frame; a queue refusal cannot be called recipient delivery. Existing
Board delivery evidence reports deferred rate-limited sends and the pending
outbox remains visible. The same frame is retried after recovery, or sent
through another explicitly approved route, without bypassing relay quotas.

## Capacity: count all the existing quota units

Current closed beta source caps 30/minute and 600/day per node,
300/minute and 15,000/day per project. It reserves quota on authenticated
HTTP operations (including registration/upgrade/submit) and socket ACK
messages. A Probe+ProbeAck exchange often costs four project quota units
(two submits plus two socket ACKs); an ordinary directed Board delivery
typically costs two. Retries, control/registration/renewal requests, files,
bursts, cumulative acknowledgements, other account activity and relay
availability change these numbers.

For 50 always-connected nodes, a conservative upper-bound illustration:

| Component | 15-minute lease | 60-minute lease opt-in |
|---|---:|---:|
| 24 background proofs per node/day × 4 units × 50 nodes | 4,800 | 4,800 |
| 2 registration/upgrade requests × lease cycles × 50 | 9,600 | 2,400 |
| Total before messages, renewals, retries | 14,400 | 7,200 |
| Remaining against 15,000 project/day | 600 | 7,800 |

This is arithmetic using the present project policy, not measured continuous
50-node production traffic or a Free-account guarantee. Idle adaptive proof
usage is zero when no qualifying target exists. Broadcast fanout is multiple
directed deliveries; 50 busy nodes can easily exhaust these quotas. Keep
backpressure and visible pending state, do not add hidden account/key rotation
or bypass project limits.

## Optional longer socket lease: not a default change

Default remains 15 minutes. Only closed beta + explicitly enabled renewable
grant lifecycle accepts `NATIVE_RELAY_WS_LEASE_MS=900000..3600000` (up to
60 minutes). Invalid values and legacy/static grants remain 15 minutes.
Actual socket expiry is the minimum of requested lease and hard access grant
expiry; an exact existing DO alarm closes expired idle sockets (no periodic
polling). Every push/ACK revalidates full-key membership and current grant
generation. Credential rotation closes the previous generation immediately.
When a roster/credential policy/lease change is observed in the DO, a sweep
runs before early admission rejection; a newly shortened lease cannot extend
an existing longer socket. Existing prior attachments without an opened-at
field were created under the old 15-minute lease, not 60 minutes.

Operator roster/config changes must be applied and the affected project
DO explicitly woken (e.g. authenticated health request from an admitted
operator node in that project). The updated policy closes invalid sockets on
that observed event. A completely idle hibernating DO with no request/event
cannot be promised instantaneous physical closure solely because an external
configuration changed; its next event revalidates policy and the existing
hard lease alarm bounds the idle lifetime. Do not enable the longer lease
if that operator wake/revocation procedure cannot be supported.

## Local verification

- `test-ws-lease-capacity.mjs`: default, renewable-only opt-in, invalid
  config and above quota arithmetic.
- Run `PEERPACT_TEST_EXTENDED_LEASE=1` with
  `security-grant-lifecycle-local.mjs`: actual workerd SQLite lifecycle with
  explicit 60-minute renewable opt-in (default invocation remains 15 minutes). Short access grant idle socket closes
  via alarm despite longer requested lease; signed rotation closes old
  generation; lost reply/restart exact idempotent retry; operator wake with
  tombstone, stale epoch denial and bounded hard expiry.
- Existing local WSS/closed-beta/HTTP admission and quota tests exercise
  unchanged behavior when no longer lease is configured.
- `actual-free-quota-local.mjs`: two real local Rust nodes and native
  workerd WSS; inherited adaptive proof/presence test, injected synthetic
  relay 429 on one ordinary Board send, explicit local deferred rate-limit
  evidence, durable queued frame and byte-identical retry after unblock.
- Run `PEERPACT_TEST_EXTENDED_LEASE=1` with
  `actual-managed-renewal-local.mjs` for real local renewable WSS node
  restart/rotation/lost-response testing under the longer allowed lease.

No public account quota usage, WASM protocol change, or Windows/macOS runtime
support is implied.
