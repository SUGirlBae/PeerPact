# Signed route-set lab: one identity, several explicitly approved routes

Experimental, default off. The existing strict recipient-bound v2 invitation
and reply remain unchanged. No second card, agent model, account signup,
new polling model loop, or production default is introduced.

- `PEERPACT_SIGNED_ROUTE_SET=1`: enable model-independent signed route
  metadata exchange using optional fields of existing Probe/ProbeAck. The
  opener queues one node-only capability Probe after successful bound import.
  A capable recipient checks the exact current bound session and full pinned
  signing identity for the same project, persists a signed declaration, and
  responds with its declaration. Existing ordinary Probes may refresh it.
  Legacy message schemas remain decodable; an older peer ignores the optional
  field and does not advertise this capability.
- `PEERPACT_SIGNED_ROUTE_DISPATCH=1`: additionally route through the verified,
  current scoped plan for peers with a negotiated declaration (only when
  the first flag is also enabled). Legacy peers keep existing behavior.

## Identity, local authorization and routes

`route_set.rs` signs the ordered declaration with existing Ed25519 identity,
exact project, full key, derived display fingerprint, monotonically persisted
epoch/sequence, bounded issue/expiry and at most three distinct candidates.
The receiver verifies signature and current full project pin; an atomic
compare-and-set prevents concurrent duplicate or stale updates. A declaration
is discovery, not consent. Route selection intersects independently approved
local paths, never silently creates trust or executes an agent.

The original v2 card authorizes at most one direct endpoint plus one relay.
A third path is derived only from a separately explicitly configured
HTTPS service for the **same exact project**:
developer-hosted relay aliases are derived from local and remote full keys,
not short fingerprints. A local configured hosted alias must be the sender's
own alias with its existing local credential or managed-renewal configuration;
the remote candidate must use that same service and its own full-key alias.
The sender submits through its **own** credential and alias, never the
recipient's alias. A separate independently configured self-host service is
eligible only on that same exact locally configured HTTPS URL/project.
The normal preference is direct, then self-hosted, then hosted.

The scoped direct transport and cooldown keys include project/full key.
Self-hosted relay traffic reuses existing authority/project sender gates
to prevent independent legacy/new watermark sequences. No remote-supplied
credential becomes a relay bearer. The original locally editable card route
records are checked only to withdraw the previously approved exact address;
a new global short-fingerprint address is never adopted or written by this
mode. Missing/changed consent disables that card route; local configured
service consent is independent and may also be disabled.
Expired authentic metadata can only subtract original currently approved
card routes, never grant new ones. Malformed metadata may fall back only to
those original approved routes, not the separately configured third path.
Revoked/mismatched project pin refuses all scoped routes. A fresh signed Probe
can replace stale metadata using a higher sequence; an unparseable stored
sequence is not automatically reset.

The same previously sealed durable outbox frame is tried sequentially across
at most three routes, with bounded per-route cooldown and terminal security
errors stopping fallback. Relay queue acceptance is not a recipient ACK.
No message is resealed to change its identity.

## Reproducible local actual tests

Use the pinned local test tool directory and prebuilt exact Rust binary with
generated native-relay WASM:
`PEERPACT_TEST_TOOLS=/path/pinned-tools PEERPACT_TEST_BIN_DIR=/path/debug node deploy/cloudflare-native-relay/actual-signed-dispatch-local.mjs`.

- `actual-interrupted-ack-local.mjs`: existing direct+relay composite
  baseline, proxy drops direct ACK after recipient SQLite commit; relay sees
  byte-identical sealed ciphertext and both replicas contain the exact
  message id once; return and offline/restart.
- `actual-route-negotiation-local.mjs`: real model-free Probe/ProbeAck
  metadata persisted on both sides using existing local transport.
- `actual-signed-dispatch-local.mjs`: real locally trusted HTTPS, ephemeral CA
  scoped to the two test child processes only (no host trust change, no TLS
  verification bypass), native workerd SQLite Durable Object, malformed
  declaration recovery with higher authenticated sequence, explicit direct
  route withdrawal despite old cached transport, identical ciphertext
  alternate via correct sender alias, deduplication and offline/restart.
- `actual-three-route-local.mjs`: separate real self-host relay router plus
  independent workerd hosted relay, both behind trusted local HTTPS,
  one ordinary v2 pairing and independently configured same service.
  Includes withdrawal controls for each route and direct/relay receipt loss.
  The self-host lab binary `cargo build -p peerpact-node --example isolated_route_lab_relay`
  deliberately binds only loopback. The ordinary production relay binary
  intentionally binds every interface and is not used for this test.

Rust tests cover exact pin/project scope, bounded candidates, signature/
tamper/expiration, atomic persisted sequence CAS, revocation, local policy
disallowing silent hosted routes, legacy Probe compatibility, configured
service scope, deterministic expired metadata recovery and synthetic 8/50
identity policy checks. These are not 8/50 simultaneous live WAN peers.

Still experimental: no public deployment, account enrollment, Windows/macOS
runtime validation, or new developer relay default. Current graph route hints
are still the existing legacy classification instead of a verified scoped last
successful path. New arbitrary direct addresses or self-host service URLs
are intentionally not trusted simply because a remote peer signs them; an
explicit local policy must authorize such route changes.
