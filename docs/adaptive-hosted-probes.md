# Adaptive hosted WebSocket proofs and verified presence

The existing per-minute all-pinned-peer Probe sweep is unsuitable for an
always-on shared hosted relay with a team of 8–50 nodes. The hosted
`PEERPACT_RELAY_WS_ONLY=1` mode now reuses the existing node heartbeat
scheduler, without running a full all-pins network sweep even on backoff.
Explicit `PEERPACT_PROBE_INTERVAL_S=0` still disables background probes.
Direct/self-host-only modes retain their existing scheduler and explicit
manual Probe continues unchanged.

The default Free profile caps automatic proofs at one per hour. Operators can set `PEERPACT_HOSTED_AUTO_PROOF_INTERVAL_S=3600..86400` to make it more conservative, or `0` to disable; invalid configuration also disables it. The existing local timer is jittered by node identity, at least 10 seconds
between local checks. A healthy current shared WSS subscription for the exact
configured project is only a **scheduling gate** — not remote presence. At most
one automatic proof may be reserved per node per hour, and per exact
project/full signing key at most once per hour. Both timestamps are atomically
persisted before any network proof, preventing restart or clock rollback from
resetting the budget. If the local relay is not ready, no full-sweep fallback
occurs. No additional model turn or network polling loop is introduced.

A target is selected only when it is currently pinned with an exact established
full signing key/project and:

- has real pending Board/task/boost/chunk work without recent authenticated
  activity (checked by local sealed-frame header only, never plaintext);
- is newly paired and has not yet produced recent authenticated activity; or
- has signed route metadata near expiry and had authenticated activity
  recently.

A genuine old idle peer is not probed simply because the relay or another
peer is reachable. The scheduler prioritizes pending work, new pairing, then
route expiry. An explicit user-targeted Probe can always be requested.
A theoretical cap for 50 nodes is 1,200 automatic proofs/day (up to 2,400
probe/reply HTTP submissions and about 2,400 socket ACK quota units before retries or other traffic), not a promise of
Cloudflare Free capacity. Actual delivery, WSS reconnections, grants, user
probes, relay quotas and other account traffic require separate metering.

## Presence

Pinning an auth card, receiving relay queue acceptance, or opening the local
WSS does not prove that a remote peer is online. A separate exact
project/full-key authenticated inbound timestamp is recorded only after the
peer's sealed frame passes authorization, throttled in durable SQLite and
restored on daemon restart. This deliberately does not use the older
`last_seen_at` record, which can be updated by a local card import.

Peer-list, connection diagnostics and deck/graph expose `presence_mode`,
`presence_state` (recent, stale, unknown), and `last_verified_at_ms`.
Hosted display online counts require recent authenticated activity (five
minutes) and the established existing session/path condition. Unknown and
stale remain distinct in the Peer UI. Internal existing send-target/mention
behavior is unchanged, so offline work can still be queued.

## Evidence and limits

`deploy/cloudflare-native-relay/actual-adaptive-probe-local.mjs`: two actual
Rust nodes and native local workerd WSS mailbox, legacy configured interval
one second, no additional AI call. Before authenticated proof both paired
peers are unknown despite healthy local WSS. Observe bounded automatic proof,
25 seconds of healthy idle zero additional HTTP/new upgrades, explicit manual
Probe, both-way exact Board IDs, offline/restart and zero HTTP drain. The
transport uses a local test bridge, not a public WAN trial.

The 8/50 candidate/scheduler tests use synthetic real signing identities,
persisted SQLite budget, deterministic clock advancement, idle zero targets,
at most one actual automatic proof reservation per simulated hour per node,
one winner on race, store reopen and clock rollback; not 8/50 live machines.
UI diagnostics exercises recent/stale/unknown without inferring remote status
from healthy local relay, and legacy status still renders.

The same branch repeats the three-route actual HTTPS/HTTP diagnostic:
direct ACK lost after durable write, independent self-host relay committed
but its return interrupted, same ciphertext through sender's hosted alias,
each route separately withdrawn, exact-once Board IDs and offline restart.
Sanitized submit status counts classify 409 replay responses only by whether
a valid advancing `last_watermark` was returned and the same ciphertext
was subsequently accepted. Native Worker WASM renders stored decimal u64
values into exact JSON integers; current Rust client advances the scoped
sender gate and re-signs the retried identical ciphertext once. No rejection
is hidden as successful delivery, no raw credential/headers/payload logged.

No production default, public deployment, Windows/macOS runtime validation
or Free-account scaling claim. Route discovery, grant lifecycle, host wake,
and public signup policy remain separate features with their own test levels.
