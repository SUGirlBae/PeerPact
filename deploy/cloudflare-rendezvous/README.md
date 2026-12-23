# Per-node stable rendezvous (HTTP-only isolated lab implementation)

The existing one-origin relay Worker is useful for one public upstream but does
not assign unique stable links to many independent nodes. This proposal creates
an independent route per signing identity, without requiring a subdomain for
every machine or publishing its actual tunnel host. It does not run a relay,
does not store Board messages, includes a gated operator control endpoint and SQLite Durable Object wiring,
but does not install or deploy a Worker. No personal configuration is included.

## Address and compatibility

Use `https://<worker-host>/n/<node-id>` as the advertised relay base URL.
`node-id` is the complete lowercase hex SHA-256 of the UTF-8 string
`peerpact-node-route-v1:<64-lowerhex Ed25519 public signing key>`.
It is not the existing 8-character fingerprint or an OS machine ID.
It identifies the signing identity across restarts and tunnel rotations, not
the person. It is public/pseudonymous and linkable; rotating the signing
identity changes the URL. Explicit re-pair is required for identity migration.

Current client source allows a path in the validated relay URL
(`crates/peerpact-node/src/manual_auth.rs`, checked_relay_url and tests
relay_url_invalid_accepts_trycloudflare_slugs), strips trailing slash only
(`peer/server.rs::normalise_relay_url`) and appends literal /v1/relay/...
(`crates/peerpact-transport/src/wire.rs`, ws_url, register, submit, drain, ack).
This is **source evidence**, not a real cross-machine probe or assurance that
all UI helpers/probes preserve a subpath. Add Rust integration tests and verify
health, route vouchers, plugin card import and end-to-end actual WSS before
activation. Use one workers.dev hostname and paths; wildcard subdomains over
workers.dev are not supported. If an operator later controls a custom domain,
one stable domain with paths remains simpler than wildcard DNS/TLS.

## Ownership and registration

The hosted developer relay policy is an option only; explicit user-operated
relay URL and disabled/direct-only are retained. No URL or personal account
credential belongs in source. A developer default should be versioned public
release metadata with operator identity, HTTPS URL and opt-out; save the user's
explicit preference through upgrades and never silently reroute third-party
traffic.

A node signing key alone does NOT prove that the node owns an arbitrary
HTTPS endpoint. Even a trycloudflare.com suffix would allow a user to point
the service at somebody else's tunnel. A public automatic admission service
must not blindly fetch user-supplied origins or serve as an open proxy.

Require two signatures over a canonical, domain-separated UTF-8 JSON array.
The exact array contracts are implemented in policy.mjs:
- The hosted operator admission binds operator audience, full public node key,
  derived node ID, project, exact approved HTTPS origin, epoch, sequence,
  one-time nonce, grant start and expiry. The operator signs only after
  confirming the node's project eligibility and **actual ownership of the
  relay-only origin**. The signing authority is pinned locally, never provided
  by an untrusted HTTP request. Store its secret outside source and agents.
- The node signs the exact same bound identity/project/origin/epoch/sequence/
  nonce with issue timestamp and short lease expiry; this proves possession
  of the node signing key, not ownership of an arbitrary origin. The
  operator/registration service must allocate unpredictable nonces and next
  sequences, cap admission attempts and authenticate its callers.
- Require monotonic sequence across epochs, nondecreasing epoch, exact grant
  sequence and nonce, current time/expiry, node public key hash and strict
  schema; same-node route updates can be no more frequent than 30s. Reject
  unknown fields and malformed/no-public-DNS origin. Revoke and retain
  tombstones so expiry/reset cannot reactivate old signed route transitions.

No blanket suffix allowlist suffices for ownership. Initial safe lab
admission is explicit operator registration of a known relay endpoint with
controlled DNS/TLS and a verified deployment. For automatic rotation, use an
operator-managed provisioning service which confirms the new tunnel belongs to
the authorized node and routes only to that node's relay, or a dedicated
authenticated, replay-resistant relay ownership challenge that must first be
implemented at the relay. A challenge can only be fetched from a pre-admitted
operator-controlled origin, not a free-form URL. A successful health response
alone is not proof. The current relay has no such registration challenge.
An exact operator admission signed for one upstream can never authorize another.

## Persistent control plane and separate data plane

Use a SQLite-backed Cloudflare Durable Object per full node ID, with a
separate bounded operator admission service. KV is eventually consistent and
inappropriate for security-critical route/revocation. Verify signatures and
strict constraints, then within an atomic transaction compare current
epoch/sequence, nonce/lease/revocation, and admit/commit only once
(compare-and-swap if cryptographic or other asynchronous work occurs before
the commit). Never trust a state proposed by the client. State should contain
only operator-controlled metadata and public identity; store lifecycle
tombstones with high-watermarks, not keys, Board content or relay auth
secrets. Admission must explicitly create state, never auto-create records
or Durable Objects for arbitrary 64-hex IDs (bounded known IDs/tenant quotas
and admission gate). Every admitted node owns its own route independent of
other records. Unknown or expired/revoked IDs return unavailable, no fallback.

Policy prototype allows **one admission project per node identity**. Production
multi-project node support requires an explicit authorized project set with
project membership checks and a data-plane isolation mechanism. The proxy's
path is not a membership secret and source policy alone does not enforce
project isolation at the relay. Never expose a route if project controls
cannot be enforced. Do not use a node hash as authorization. Existing
relay's signed proof and any optional bearer token remain intact, with
additional operator abuse controls.

For valid admitted path, pass only exact `/health` and five existing relay
routes/methods to its committed approved origin, stripping `/n/<id>`.
Preserve signed headers, bytes, query and WSS response using the existing
facade. No redirect, cache, user-supplied origin, credential injection, logging,
or public API returning the origin. Strong consistent DO lookup for each new
request, but **do not stream WebSocket through the DO**. Have the stateless
Worker perform fetch after a short DO request. Verify origin ownership before
admission; DNS names alone cannot ensure public reachability. On expiry or
revocation refuse NEW requests; existing WS streams need bounded lifetime or
explicit close mechanism by approved relay/controller, and re-check generation
on reconnect. Never claim immediate WS revocation without testing. If this
requires extra proxy bridges, validate actual CF wall-time costs and safe
backpressure first. A route rotation should not re-route unacknowledged
messages onto an unrelated mailbox. Preserve the same relay DB/identity,
register new path, verify signed health/receipt, commit route, then have
clients reconnect using stable URL. Existing in-flight streams may use the
old origin temporarily; old upstream must be drained/closed safely.
If the origin disappears, stable URL remains known but no service, and PeerPact
outbox/reconnect should retain queued messages until the same relay returns.

## Free platform constraints

Workers 100,000 requests/day/account; DO Free additionally offers 100,000
requests/day, 13,000 GB-seconds/day active duration, 5M row reads/day,
100,000 row writes/day and 5GB total storage, resets 00:00 UTC. Limits may
cause failures; no paid upgrade or fallback. Keep DO short-lived and use
Worker for WS forwarding. 50 continuously active DOs at 128MB would be
about 552,960 GB-s/day, much greater than 13,000; therefore opening permanent
DO proxy sockets is not an acceptable free-tier architecture. 50 nodes
renewing every 10 minutes would generate 7,200 updates/day before data-plane
requests and admission service checks; this is arithmetic, not load or quota
measurement. Distinguish Worker WS accounting from DO WS accounting; do not
poll aggressively or create new DOs for unknown IDs. Enforce bounded leases,
admission, rate and tenant quotas before production.

Official sources:
- [Durable Objects overview](https://developers.cloudflare.com/durable-objects/)
- [SQLite storage consistency](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/)
- [Durable Objects pricing and Free limits](https://developers.cloudflare.com/durable-objects/platform/pricing/)
- [KV eventual consistency](https://developers.cloudflare.com/kv/concepts/how-kv-works/)
- [Workers limits](https://developers.cloudflare.com/workers/platform/limits/)
- [workers.dev routing](https://developers.cloudflare.com/workers/configuration/routing/workers-dev/)

## Acceptance before runtime use

The policy and Worker tests use ephemeral generated Ed25519 mock keys,
no external request, no account. It exercises independent identities and rotating one
origin, altered signature/host/project/audience, replay/epoch/expiry/rate/
revocation and malformed paths. A separate Worker test suite exercises actual local SQLite transactions via a
Node.js SQLite adapter, with fake Cloudflare bindings and mock upstream fetch;
not a Cloudflare runtime or a real relay message test. It proves independent
route aliases, one-winner CAS, object recreation with persistent emulator DB,
revocation and exact origin/project restrictions. The operator still must
verify ownership out of band; no multi-project identity or real WS lease close.
A generic Wrangler configuration is included for an authorized lab only.

Next verify simultaneous update CAS and restart/tombstone/revocation in actual CF runtime, cloned key
and wrong project, malformed and public non-admitted endpoints, no arbitrary
origin fetch, DO costs and explicit WS close/reconnect. Test at least two
real nodes (both directions, restart, route rotation with unchanged advertised
URL and exactly-once Board receipt), then 8/50 synthetic IDs with concurrent
rotation and bounded simulated traffic. The user must explicitly approve live
Cloudflare deployment and any release default after that evidence.

## HTTP-only lab deployment prerequisites (not yet deployed)

`worker.mjs` exports a stateless Worker and private `RouteRegistry` class.
`wrangler.toml` selects the SQLite backend, workers.dev, no preview links,
and disables observability. It is a separate Worker, not an edit to the
single-origin facade. Actual Cloudflare/Miniflare runtime is not installed or
tested here; local Node 24 tests use real SQL in-memory DB transactions behind
a tiny adapter and mock HTTPS forwarding.

Use four deployment-controlled bindings, never commit their values:
- `ROUTE_AUDIENCE`: stable operator namespace (not a peer input).
- `ROUTE_OPERATOR_KEY`: 64 lowerhex Ed25519 **public** signing key of the
  separately protected approval signer. No operator secret signing key in
  the Worker or PeerPact client. Generate/store in the operator's secure
  signing environment, not in source.
- `ROUTE_CONTROL_TOKEN`: independent strong operator-only token, 32–512
  characters. Never distribute to ordinary nodes. Use the Worker secret
  binding. Operator provisioning submits the already-dual-signed request.
- `ROUTE_ROSTER`, optionally numbered `ROUTE_ROSTER_1` through
  `ROUTE_ROSTER_16`, JSON arrays of objects with exact keys
  `nodeId,nodeKey,project,origins`. Each node must have one eligible project,
  full public signing key, correctly derived ID, and 1–8 operator-verified
  public HTTPS relay origins. Up to 50 entries across shards, each below
  5,000 UTF-8 bytes due to Cloudflare's 5 KB variable limit. This is a bounded
  lab roster, not global product capacity or a public sign-up service.

The control endpoint is POST `/control/v1/node/<node-id>/route`, header
`Authorization: Bearer <operator-control-token>`, JSON body exactly
`{"grant":<operator-signed admission>,"update":<node-signed update>}`.
Both signatures are validated using the canonical contract in policy.mjs;
the node does not obtain the control token or operator signing key. No
unadmitted node causes a DO invocation. Verify and pre-admit a new upstream
origin in the private roster before committing rotation. Endpoint
`/control/v1/node/<node-id>/revoke` accepts POST with no body and the same
operator token, retains a permanent tombstone. Revoke before deleting a
roster entry if its identity must never be reactivated. Do not reset
persistent DB/namespace to bypass tombstones. Operator revocation, key
rotation, admission renewal and emergency procedures require a separate
operator runbook and signing service before any unattended product use.

Public data-plane requests must match an admitted node path, method, project,
and full sender key in the project roster (plus upstream authentic proof and
bearer controls). POST JSON is bounded to 256 KiB and analyzed only for scope;
the original exact UTF-8 bytes are forwarded unchanged, and unexpected
compression refused. Direct upstream fetch has a 15-second or remaining
lease timeout, whichever is shorter. No cookie, arbitrary host or redirect
forwarding. Public /health can return only actual upstream health. HTTP
requests that already began before a revoke may finish within that bound;
the next request resolves fresh registry state. Do not claim instantaneous
cancellation. Roster changes can interrupt delivery; preserve origin relay
DB and verify same relay identity during rotation.

**WebSocket is deliberately disabled here** (503) pending bounded stream
lifetime and revocation design. Existing client HTTP drain fallback is
intended, but actual cross-machine compatibility, reconnect and traffic
budget must be measured. Polling may exhaust Workers Free quota especially
at 50 nodes; avoid making this HTTP-only lab the product default. No paid
services or broad public rollout. Actual free account deployment, WSS
integration, two real machines and Board acknowledgements, and an automatic
operator-controlled tunnel admission/provisioner are outstanding.

Run local regression:
```sh
node --test deploy/cloudflare-rendezvous/*.test.mjs deploy/cloudflare-relay/worker.test.mjs
```

## Local node route signing (experimental CLI)

A real initialized node can sign an operator's already-signed admission without
exporting its private identity. Obtain the full public signing key from its
existing public identity/card and derive the node ID using the policy module.
The operator must first verify actual relay origin ownership and authorize
that exact node and project, and construct/sign its canonical grant. Confirm
the operator key and audience separately through the trusted local deployment
setup, not from an unsolicited grant. Then, locally on that node:

```sh
peerpact-node --data-dir <existing-instance-dir> auth route-sign \
  --grant <operator-signed-grant.json> --operator-key <trusted-operator-public-key> \
  --audience <trusted-operator-audience> --project-id <existing-project> \
  --origin <approved-https-relay-origin> --ttl-secs 600 --confirm
```

The command emits exactly the public `{"grant":...,"update":...}` pair for the
operator's authenticated control endpoint. It reads the existing node identity,
checks an existing project using a read-only DB connection, verifies all grant
fields and exact scope, verifies the operator's Ed25519 signature, then signs
only the fixed domain-separated canonical update. No raw signing endpoint,
remote MCP tool, arbitrary-string oracle, private identity export, new
identity/project, route mutation or network call. Treat operator public key as
a local trust pin; do not automatically take it from peer content. The
operator-only control token and signing secret remain outside the node.
Duplicate signing of an otherwise valid grant is not activation: the durable
registry rejects replay/sequence/nonce and expiry; the operator may consume
the signed update exactly once. The node's advertised route is not changed
automatically and remains the local operator's explicit action.

For a two-node Board proof, initialize two **isolated** node directories and
the intended test project, obtain both public identities, admit two distinct
stable alias routes via the operator, locally sign both updates, register them
through the control endpoint, configure each node with its own stable alias,
then pair them using existing recipient-bound v2 Auth Cards. Send a unique
harmless Board marker to the other node, verify actual recipient durable Board
row and reply, signed relay drainage/ack, and that only one recipient entry
exists after restart. Ensure no direct endpoint or other relay fallback can
mask the Worker path. Keep the test bounded, since HTTP-only polling rapidly
consumes Free quotas. This is a lab procedure, not default-on behavior.

### Reproduce the local two-real-node Board test

The optional local-only harness `actual-board-local.mjs` uses Node 24+,
Miniflare 5.20261217.1 from the official Wrangler 4.177.0 package, the built
Rust node and relay, and Python SQLite for isolated test-fixture project rows
and independent read-only receipt evidence. Install the tooling into a separate
local directory; use the existing reviewed lockfile for Rust. No account login,
public Worker, VM, paid service or inference is needed.

```sh
cargo build --locked -p peerpact-node -p peerpact-relay --bins -j 2
npm install --prefix <isolated-tool-directory> wrangler@4.177.0 --no-audit --no-fund
PEERPACT_TEST_TOOLS=<isolated-tool-directory> \
PEERPACT_TEST_BIN_DIR=<absolute-cargo-target-debug-directory> \
node deploy/cloudflare-rendezvous/actual-board-local.mjs
```

The harness makes two ephemeral node directories and distinct signing
identities, signs two operator admissions locally without exporting the node
keys, runs actual workerd SQLite and an actual Rust relay, and routes each
node via its own alias. The harness supplies a loopback-only HTTP bridge to
workerd's simulated HTTPS event dispatcher; therefore it proves the
application/registry path, **not real network TLS or WebSocket**. It omits
direct peer endpoints and opts into bounded lab HTTP polling. It checks
v2 pairing, both Board directions, exact matched message ID across actual
SQLite stores, one recipient copy after restart, and real signed relay
submit/drain/ack traffic. Temporary files/processes are removed at exit.
Do not use this as a production long-running HTTP polling deployment.
