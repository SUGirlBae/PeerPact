# Native Cloudflare project relay — experimental HTTP + opt-in WSS lab

This is a **native opaque mailbox relay**, not the previous Worker proxy or
tunnel registry. No upstream origin, VM, domain purchase, tunnel, provider
account, model or arbitrary network forwarding is required by this backend.
One hosted Worker can expose stable per-node paths on a workers.dev hostname:

```
https://<worker-host>/n/<full-key-derived-node-id>
```

The existing PeerPact client adds /v1/relay/register, submit, drain, ack and ws
to its configured base. Each admitted node identity is mapped to its
authorized project. All aliases in that project route to **one project-scoped
SQLite Durable Object**; sender watermark authority and recipient delivery
and ACK state therefore stay atomic across aliases. An alias is not a secret,
and does not grant membership. This backend is optional; the native Rust
relay, direct P2P and self-hosted modes remain supported. No developer default
URL or real account configuration is included.

## Reuse and invariants

`crates/peerpact-relay-core` extracts the existing BLAKE3 eight-digit
fingerprint, Ed25519 signature verification/canonical messages, monotonic
sender watermark and recipient delivery/ACK decisions. The native relay
calls those same functions. The hosted Worker imports their WASM build; JS
implements only runtime-specific request routing, scope membership, SQLite
transactions and quotas. It does not reimplement cryptography. No private
signing material or decryption keys reside in the service.

The existing submit domain-separated signature does **not** include its
timestamp (the transport and native relay wire match); preserve compatibility
and rely on the existing monotonic sender watermark for replay protection.
Any signed timestamp protocol change needs a negotiated version, not a
hosted-only incompatible change. Hosted registration requires pre-admitted
full public keys and exact project; short fingerprints are verified against
the key, and collisions inside a project roster are refused. A different
key cannot re-register a pinned mailbox. A shared per-lab high-entropy bearer
token is also required for all signed relay paths. Keep it in local node
secret config and Worker Secrets, never source, URLs or logs. Public
/health only reports service liveness and known alias; it does not grant access.

SQLite stores exact peer public pins, sender watermarks, recipient delivery
sequence and cumulative ACK, and opaque ciphertext frames. Wire u64 values
are decoded/rendered by Rust and persisted as fixed-width decimal strings,
not JavaScript Numbers. Submit, sender advance and recipient sequence
assignment occur in one synchronous SQLite transaction. Drain is
non-destructive; ACK is bounded by assigned sequence; capacity refusal
changes neither sender watermark nor sequence. Per mailbox: 64 unacked
frames, 512 KiB ciphertext; project: 8 MiB ciphertext; request body:
256 KiB; individual frame: 128 KiB before request envelope. The hosted caps
are deliberately stricter than the standalone relay. New unregistered or
removed roster keys cannot use the hosted service. Explicit operator
membership changes remain local deployment decisions; no public enrolment or
arbitrary URL fetch. WebSocket sessions are opt-in and use the same signed peer proof as the
native Rust relay, with the full key, alias, project, mailbox pin and
operator bearer verified before the upgrade.

## Build + local validation

Use isolated official tooling and the reviewed Rust workspace lockfile:
```sh
rustup target add wasm32-unknown-unknown
cargo build --locked -p peerpact-relay-core --features wasm \
  --target wasm32-unknown-unknown --release -j 2
# Use the official wasm-bindgen CLI 0.2.130 matching Cargo.lock:
wasm-bindgen --target web --out-dir deploy/cloudflare-native-relay/generated \
  target/wasm32-unknown-unknown/release/peerpact_relay_core.wasm
cargo test --locked -p peerpact-relay-core -p peerpact-relay -j 2
cargo build --locked -p peerpact-node --bin peerpact-node -j 2
npm install --prefix <isolated-tool-dir> wrangler@4.177.0 @noble/hashes@2.0.1 --no-audit --no-fund
PEERPACT_TEST_TOOLS=<isolated-tool-dir> PEERPACT_TEST_BIN_DIR=<absolute-cargo-target-debug-dir> \
  node deploy/cloudflare-native-relay/actual-board-local.mjs
PEERPACT_TEST_TOOLS=<isolated-tool-dir> node deploy/cloudflare-native-relay/security-local.mjs
PEERPACT_TEST_TOOLS=<isolated-tool-dir> node deploy/cloudflare-native-relay/security-wss-local.mjs
PEERPACT_TEST_TOOLS=<isolated-tool-dir> PEERPACT_TEST_BIN_DIR=<absolute-cargo-target-debug-dir> \
  node deploy/cloudflare-native-relay/actual-wss-local.mjs
```

Generated WASM/JS are build artifacts ignored by Git, not executable binaries
committed to source. The security test's independent BLAKE3 package is test
instrumentation only, not a deployed crypto dependency. The actual workerd
test runs real SQLite DOs, real existing Rust PeerPact clients, v2 pairing,
both Board directions, exact durable message IDs, B offline while A sends,
then workerd and B restart with exactly-once receipt. It uses an explicitly
loopback-only HTTP event bridge into actual workerd and therefore is not
real public TLS evidence. The adversarial harness exercises a 50-entry
sharded roster, forged keys/scope/bearer, replay, future ACK, queue and byte
capacity failure/retry, exact near-max-u64 values and durable restart, with
no external calls. Native standalone relay tests verify existing behavior.

## Bounded first public HTTPS test — explicit operator approval required

Do not interpret the source as already deployed or approved for always-on
use. Confirm the intended Workers Free account, no paid services/upgrades
and exact reviewed code/tree. Generate only two new local synthetic identities
and a fresh project:
```sh
PEERPACT_TEST_BIN_DIR=<absolute-cargo-target-debug-dir> \
  node deploy/cloudflare-native-relay/public-board-lab.mjs prepare \
  <new-peerpact-native-public-lab-directory>
```

The fresh directory name must start with peerpact-native-public-lab-;
prepare refuses an existing directory and creates the private synthetic
state and mode-0600 secret file. It never reads existing peer projects or
exports private identities. Do not commit these files. Use a uniquely named
Worker **peerpact-native-relay-lab-<random>** and one SQLite DO binding,
observability and preview disabled. Use official device OAuth only when the
local account owner is ready, verify the exact Free account, then manually
deploy the reviewed generated bundle and secret bindings. Do not use a
personal domain, custom route, paid binding or public unrestricted relay.

```sh
wrangler deploy --config deploy/cloudflare-native-relay/wrangler.toml \
  --name <unique-lab-worker-name>
wrangler secret bulk <new-peerpact-native-public-lab-directory>/cloudflare-secret-bindings.json \
  --config deploy/cloudflare-native-relay/wrangler.toml --name <unique-lab-worker-name>
PEERPACT_TEST_BIN_DIR=<absolute-cargo-target-debug-dir> \
PEERPACT_PUBLIC_TEST_BASE=https://<unique-lab-worker-name>.<account-subdomain>.workers.dev \
  node deploy/cloudflare-native-relay/public-board-lab.mjs test <same-new-directory>
```

For the later separately approved WSS lab, set `PEERPACT_PUBLIC_TEST_WSS=1`
on both prepare and test to generate the explicit Worker WSS binding and
configure the scoped WS-only client. This is not a deployment command.
The harness validates the dedicated lab Worker hostname, starts only its
two synthetic nodes, uses their unique alias URLs and secret token, pairs
using v2, checks Board A→B and B→A exact durable IDs, restarts B and verifies
one copy, and stops all node processes after at most 90 seconds. No model
calls. Check actual Cloudflare metrics/CPU/response status; if the test fails,
report the exact blocker rather than weaken TLS/auth or repeatedly poll.
Delete only this temporary Worker and its DO namespace, verify absence
using the official exact Worker settings endpoint, revoke/logout the isolated
CLI and remove synthetic secrets/keys after the approved test. No account
login or deployment is performed by the harness itself. The HTTP-only public test was verified on a dedicated Free workers.dev
Worker: two new Rust v2 identities exchanged matching durable Board IDs in
both directions, plus offline A→B recovered once after B restart; 3/3 sender
outbox ACKs. The first 6-second receipt check timed out, but read-only SQL
showed the message had arrived exactly once; a bounded continuation on that
same pair verified the reverse and offline marker. Temporary Worker deletion
returned 200 and subsequent exact settings GET 404; scoped OAuth logged out
and synthetic secret/state files were removed. Public WSS subsequently verified on two independent Linux x86_64 lab hosts
with the exact reviewed Rust binary and native Worker. 25-second idle both
reports `mode=wss`, `drain_requests=0`, `failures=0`; mutual V2 pairing,
directed Board A→B and B→A each exact once in recipient SQL, then B offline
and restarted recovered the third exact once. Total 85.1s and both daemons
stopped. An earlier cloud-only attempt could not connect via the native
direct TCP WSS path; an HTTP proxy upgrade request reached the Worker and
was correctly rejected for missing proof, but was not a successful 101.
Both temporary Workers were deleted (200 + settings 404) and scoped OAuth
logged out. No claim of separate wire ACK evidence or Cloudflare billing
metrics for the independent public test.

## Free-tier sustainability and next phase

- Workers Free: 100,000 requests/day, 10 ms CPU/request. SQLite DO Free:
  100,000 requests/day, 13,000 GB-s/day active duration, 5M rows read/day,
  100,000 rows written/day and 5GB storage. Per-variable size limit 5KB;
  optional `NATIVE_RELAY_ROSTER_1` ... `NATIVE_RELAY_ROSTER_16` shards
  support up to 50 explicitly admitted nodes in this lab. One alias maps to
  exactly one project; multi-project hosted membership is a future design
  change, not inferred from shared local projects.
- Current Rust polling ranges 250ms–2s; HTTP-only would exhaust Free
  allowance for a permanent multi-node service. A 90s bounded two-node lab
  is acceptable only with explicit approval. **Do not enable as product
  default or leave experimental polling running long-term.**
- Opt-in native inbound WSS uses the Cloudflare hibernation API, not
  Worker-local WebSockets or outbound sockets. Set Worker binding
  `NATIVE_RELAY_ENABLE_WS=1` explicitly and set the **shared relay** client
  `PEERPACT_RELAY_WS_ONLY=1` with `PEERPACT_RELAY_PROJECT_ID=<admitted-project>`
  (do not also set HTTP diagnostic polling). Both are off by default.
  The client requires a full 64-hex /n/ alias, bearer, and exact project.
  It will not register the node's unrelated default/other projects or try
  to send their frames through this shared hosted relay. Same-origin aliases
  in this hosted mode use the declared shared transport rather than new
  bearerless peer-specific polling connections.
  It does not fall back to HTTP drains during connection failure; durable
  outbox and mailbox retain work, reconnect backs off 1s to 300s. Other
  origins and self-host/direct/P2P settings are not silently rewritten.
- One socket per admitted full key; persisted monotonic signed handshake
  timestamp defeats replay and supersedes the previous attachment. Lease
  lasts 15 minutes, with one earliest-expiry alarm per project, no repeated
  idle timers. The attachment includes scope, full pin, token-generation
  digest, signed-session generation and last pushed exact sequence (never
  actual bearer or private key). Revalidation on push/ACK/alarm closes
  superseded, expired, removed or mismatched generation. Configuration
  revocation is bounded by Cloudflare version adoption and lease expiry;
  do not promise instant global revocation on a deployment.
- Push is triggered only after durable ciphertext transaction commit.
  Initial socket open replays all unacknowledged frames; Rust verifies
  and parses signed request and exact uint64 ACK, and clients deduplicate
  durable message IDs. The mailbox is the authority, not a socket or
  in-memory queue. Max queued bytes/frames remain the HTTP limits.
- Local real workerd security tests cover upgrade bearer/scope, forged
  and stale proofs, duplicated query fields, unregistered peer, handshake
  replay, supersession close frame, exact max-u64 future ACK refusal,
  unknown ACK fields, durable ACK and operator roster removal. A close
  control frame was observed with local TLS; TCP teardown can be delayed
  by workerd. Final local actual Rust node test recorded 3 Board submits,
  3 pushes, 3 socket ACKs, zero HTTP drains/ACKs, 6 total HTTP attempts and
  3 upgrades across the two nodes and restart; the 25-second healthy idle
  window had zero HTTP attempts and zero reconnects. It uses a loopback
  frame bridge, not public WSS or a report of actual Cloudflare GB-s billing.
  All 40 Rust peer-server tests and 62 native relay/core tests passed.
- A Free public relay can still be exhausted by abusive external
  requests, intentionally excessive traffic or sustained client outage.
  Validate real request/CPU/row counts and introduce an explicit
  enrollment/rate/budget policy before any production default; Free
  limits are not a service-level guarantee. A 15-minute lease implies up
  to 96 renewals per node/day; register+upgrade for 50 idle nodes is about
  9,600 HTTP requests/day before useful messages, and sustained 300s retry
  backoff is about 28,800 requests/day for 50 nodes if both handshake calls
  occur. These are rough protocol budgets, not measured Cloudflare charges.
- No automatic fallback to a developer relay and no stable production
  metadata URL until user consent, real public Board/WSS evidence, abuse
  controls, measured limits and secure enrollment lifecycle. Preserve
  self-hosted and direct-only mode preferences. No SLA is promised on Free.

Official sources:
- [Workers limits](https://developers.cloudflare.com/workers/platform/limits/)
- [DO pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/)
- [DO WebSocket hibernation](https://developers.cloudflare.com/durable-objects/best-practices/websockets/)
- [Cloudflare Tunnel requires domain for public application](https://developers.cloudflare.com/tunnel/get-started/)

## Closed beta — operator-issued project/node capabilities (local verification)

The earlier global bearer/static roster is **experimental lab mode only**.
Do not put a shared developer bearer in any public installer. Closed beta
is a separate explicit mode `NATIVE_RELAY_CLOSED_BETA=1` with no external
signup endpoint, no anonymous health, no arbitrary relay forwarding and
no automatic model/control authority. Each admitted full signing key has
one exact project and its own unpredictable 32-byte/64-hex credential;
the Worker roster stores only the domain-separated SHA256 digest, unique
grant generation, expiry (1–30 days) and public identity. Distinct grant
digests may never be reused across identities. Signed requests must match
the exact credential-bound alias and full signing pin even when sending to
another member. A credential alone cannot impersonate a signed peer.
Existing scoped hosted clients already send via their own shared alias,
using `PEERPACT_RELAY_TOKEN` in protected node-local configuration; no wire
change or account-wide token needed.

The operator must verify the peer's full key and project membership by an
approved out-of-band workflow before issuing anything. The CLI below is
offline, requires explicit confirmation, refuses overwrite/duplicate
grants, performs no account calls, and never generates or exports a
PeerPact signing private key:

```sh
node deploy/cloudflare-native-relay/issue-closed-beta.mjs issue   <new-private-grant-dir> <project-id> <full-signing-public-key> <days-1-to-30> --confirm
node deploy/cloudflare-native-relay/issue-closed-beta.mjs assemble   <new-private-roster-dir> <approved-grant-dir>/operator-grant.json ... --confirm
```

The first command produces a mode-0600 `node-credential.txt` (only transfer
to its exact recipient using an encrypted out-of-band envelope) and an
`operator-grant.json` containing public metadata/digest. Never commit either
operator roster or plaintext credentials to Git, embed in the installer,
paste in messages, or export signing secrets. The second command creates
`operator-bindings.json` with **all 17 roster shards**, including explicit
empty arrays for old shards, to prevent stale entries surviving bulk secret
updates. Operator deployment is separate and not automated here. For
rotation issue a new grant for the same identity, replace its old roster
entry, distribute new credential securely, assemble the entire roster
again. For revocation omit grant from the full assembled roster, including
all old shards. A no-members emergency shutdown should disable the Worker
or deploy an all-empty roster; the Worker fails closed. WSS attachments
bind the grant ID and digest, and lease end is bounded by grant expiry.
Revalidation on push/ACK/expiry and config rollout closes old sessions;
operator deployment adoption may not be immediate. Existing encrypted
mailbox state is preserved rather than silently deleted on revocation;
operator retention/purge workflow is a future reviewed feature.

**Durable quota** before signed proof, after credential authentication:
30 events/minute and 600/day per admitted node; 300/minute and divided
share of a 15,000/day authenticated-event budget per project (15,000 for
one project, 7,500 each if two). Max two closed-beta projects and 50 total
admitted nodes. HTTP request/handshake and incoming socket ACK consume
quota; outgoing pushes and runtime protocol ping/pong do not require
application-level poll loops. SQLite per-node/project ledger reserves both
budgets atomically, refuses over-limit requests without advancing mailbox
state, handles UTC minute/day windows without timers, rejects clock rollback
and cleans old ledger subjects on next day. Do not reallocate project count
mid-day; cross-project account-level quota coordination is not implemented.
Budget is conservative planning, not actual Cloudflare billing verification.
Free account's shared limits and public unauthenticated traffic can still
exhaust the platform. No open signup, account-wide token, production
default, or unattended public exposure until operator admission/revocation
UI, service-wide abuse controls, Free usage measurement/alerts, privacy/
retention policy and public closed-beta verification are complete.
Direct/P2P and self-hosted native relay behavior remain unchanged; no
automatic third-party route fallback.

Local verification commands:

```sh
node deploy/cloudflare-native-relay/test-closed-beta-issuer.mjs
PEERPACT_TEST_TOOLS=<isolated-tool-dir> node deploy/cloudflare-native-relay/security-closed-beta-local.mjs
PEERPACT_TEST_TOOLS=<isolated-tool-dir> node deploy/cloudflare-native-relay/quota-project-local.mjs
PEERPACT_TEST_CLOSED_BETA=1 PEERPACT_TEST_TOOLS=<isolated-tool-dir>   PEERPACT_TEST_BIN_DIR=<absolute-cargo-target-debug-dir> node deploy/cloudflare-native-relay/actual-wss-local.mjs
```

Actual local workerd: distinct credentials on two real V2 native nodes,
3/3 Board submit/push/socket ACK, exact mailbox IDs both directions and
offline restart, zero HTTP drain or ACK attempts, 25-second idle no HTTP
or reconnect attempts. Independent adversarial harness 51 requests verified
credential mismatch, signed sender alias mismatch, expired grants, project
isolation, grant rotation/revocation and durable node minute cap; pure
day/minute and rollback planner validated. Aggregate project harness admitted
300 local calls across ten distinct grants, refused an unused eleventh and
preserved other project capacity and cap across actual restart. Operator
issuer test assembled and cleared stale shards for 50 grants. Legacy
HTTP/WSS security harnesses (96/14 local requests) remain green. The
subsequent bounded public integrated closed-beta trial is documented below.

### Integrated public closed-beta trial

The published integrated source combined the closed-beta Worker and explicit
HTTP CONNECT client proxy support without overlapping changes. Actual fresh
native V2 Linux nodes on two independent hosts used **different** scoped
one-day credentials. Both established public WSS; 25-second idle reports
showed mode=wss, zero drain requests and zero failures. SQL recipient rows
proved exactly one directed Board delivery each way, followed by an offline
send and recipient restart with the third message recovered exactly once.
Aggregate sender outbox was 2/2 ACKed and 1/1 ACKed with no pending rows; that
is aggregate evidence, not a claim of per-Board wire-ID correlation.
The test lasted 85.6 seconds, both daemons stopped and synthetic credential
files removed, exact temporary Worker DELETE 200 and settings GET 404,
isolated OAuth logout. An own-token public health request returned 200;
the separate wrong-node-token public request timed out twice through the
cloud proxy, so no public 401 is claimed. Actual local workerd negative
token/scope tests are verified separately. No public Worker remains and
actual platform billing metrics were not measured.

## Experimental grant lifecycle (server slice only)

Do **not** deploy this new version as a public default. It is an opt-in
extension to closed beta, `NATIVE_RELAY_LIFECYCLE=1`, requiring an explicit
stable 64-lowercase-hex relay audience identifier. The operator approves
each full key/project once with a monotonically increasing positive epoch,
short initial access expiry, and finite hard `renewableUntilMs` (max 90
days). No external project creation/signup or Cloudflare account credential
is provided to clients. The following server protocol underlies the separate opt-in native POSIX
managed-renewal client described below; no production deployment:

```sh
node deploy/cloudflare-native-relay/issue-closed-beta.mjs issue-lifecycle \
  <new-private-grant-dir> <project> <full-public-signing-key> \
  <initial-access-days-1-to-30> <hard-renewable-days-1-to-90> <operator-epoch> --confirm
node deploy/cloudflare-native-relay/issue-closed-beta.mjs assemble-lifecycle \
  <new-private-roster-dir> <stable-relay-audience-64hex> <approved-grants>... --confirm
node deploy/cloudflare-native-relay/issue-closed-beta.mjs revoke-lifecycle \
  <new-tombstone-dir> <exact-operator-grant-json> --confirm
```

Retain revocation tombstone metadata in subsequent complete operator
rosters; do not merely omit a row and later re-add stale approval. The
durable SQLite membership row binds audience, alias, project, full key,
bootstrap digest/grant, epoch, horizon, revoke marker, access credential
digest/expiry and monotonic rotation serial. Same epoch cannot change
audience, horizon or initial grant; revocation is permanent within that
epoch, even if stale nonrevoked config returns. Explicit higher operator
epoch and a distinct new credential/grant are required for re-admission;
reusing revoked bootstrap/current/prior digest is refused. Downgrading
this Worker to static closed-beta mode on a DO with lifecycle membership
returns 503; never roll back to an older binary lacking that guard against
the same durable namespace. Current implementation
imports operator-controlled roster changes as requests/active sockets
observe updated config; deployment/version adoption and socket lease
bound the timing of tombstone application. No instantaneous global
revocation guarantee. One alias remains one operator-approved project.

Authenticated, typed POST `/v1/relay/renew-challenge` issues a one-time
120-second challenge bound to epoch/current serial, with duplicate request
returning current unexpired challenge without extending it. The node
generates a fresh random 64-hex credential locally, computes the existing
domain-separated SHA256 digest, and must persist the next credential as
pending **before** POST `/v1/relay/renew-rotate`. The signed canonical JSON
arrays (ASCII audience/alias/project/peer, exact epoch/serial/ts integers)
are:

```
["peerpact-native-renew-challenge-v1",audience,node_id,project_id,peer,epoch,serial,ts_ms]
["peerpact-native-renew-rotate-v1",audience,node_id,project_id,peer,epoch,serial,ts_ms,nonce,next_digest]
```

Request object fields: audience, node_id, project_id, peer, epoch, serial,
ts_ms, pubkey_hex, sig_hex; rotate also requires nonce and next_digest.
Unknown fields and wrong signature/scope are refused by shared Rust WASM
proof verification. Node sends only next digest, never raw next secret;
current or pending bearer is sent in standard Authorization header over
verified TLS. Rotation CAS succeeds only for active membership and exact
current epoch/serial/challenge/digest; new access expiry is min(now+24h,
hard renewal horizon), a 60-second minimum interval bounds additional
rotation churn. Current digest plus one prior digest are stored (not raw
credential); exact winning signed request fingerprint and retry deadline
support idempotent lost-response recovery for up to 120 seconds. Prior
credential cannot read Board, register, open sockets, create a challenge
or authorize a different rotation; current/pending may repeat the exact
winning proof only during grace. Concurrent rotations have one winner.
Revoke/epoch/horizon wins over all retries. Successful rotation invalidates
old WSS attachment and reauthentication uses new digest generation.
Credential expired for normal data may still renew until operator-approved
hard horizon, preventing an offline node from needing daily manual work.

**Important limitations**: dynamic digest authority resides in project
DO; this prototype edge checks known alias and bounded bearer syntax
before DO authorization, not a signed short-lived edge capability. Hostile
traffic to known aliases could spend DO/Worker invocations. Before any
public lifecycle trial, add an independently verified signed edge access
grant or approved pre-Worker access gate and monitor actual Free usage.
Native POSIX managed renewal exists as a local-tested option below; Windows
ACL/DPAPI, macOS runtime validation, machine-specific operator UX, signed
edge access capability and retention policy remain unresolved. No public exposure or production default until
those gates. Direct/P2P, self-host, legacy HTTP/WSS and static closed beta
remain independently available; no silent fallback.

Local tests:
```sh
cargo test --locked -p peerpact-relay-core --features wasm
node deploy/cloudflare-native-relay/test-grant-lifecycle-clock.mjs
node deploy/cloudflare-native-relay/test-closed-beta-issuer.mjs
PEERPACT_TEST_TOOLS=<isolated-tool-dir> node deploy/cloudflare-native-relay/security-grant-lifecycle-local.mjs
```

Actual local workerd SQLite lifecycle adversarial test verifies signed
scope, one-time challenge, concurrent rotate single winner, lost-response
retry across restart with old or pending credential, stale token denial,
renewed socket push/ACK, operator tombstone revocation, stale epoch
refusal, and expired-access renewal within finite horizon; final actual 30-request
run also tested refusal of lifecycle-to-static config downgrade. Synthetic plaintext
credentials were absent from inspected persisted SQLite fixture files. Deterministic
SQLite clock tests cover exact expiry boundaries, minimum rotation
interval, in-project digest conflicts, clock rollback, and epoch/audience/horizon CAS.

## Native managed renewal (experimental POSIX client)

This option is **off by default** and requires the explicitly selected
hosted WSS-only route, exact operator-admitted project, stable alias tied
to the node's full signing key, relay audience, epoch and finite horizon.
Use secure local bootstrap injection; never paste credentials into shell
history, Board, logs or repository. The operator's lifecycle public grant
contains epoch/initial access expiry/renewable horizon; its private
recipient credential is separate. Configuration names:

```
PEERPACT_RELAY_MANAGED_RENEWAL=1
PEERPACT_RELAY_WS_ONLY=1
PEERPACT_RELAY_PROJECT_ID=<exact-approved-project>
PEERPACT_RELAY_URL=https://<approved-host>/n/<own-full-key-alias>
PEERPACT_RELAY_RENEWAL_AUDIENCE=<operator-approved-64hex-audience>
PEERPACT_RELAY_RENEWAL_EPOCH=<operator-membership-epoch>
PEERPACT_RELAY_RENEWAL_INITIAL_EXPIRES_MS=<operator-grant-expiresAtMs>
PEERPACT_RELAY_RENEWAL_UNTIL_MS=<operator-grant-renewableUntilMs>
PEERPACT_RELAY_TOKEN=<secure initial credential, first initialization only>
```

The first native initialization under the private node data directory
creates `hosted-renewal-v1/` (0700), lifetime OS-locked `credential.lock`
and checksummed `credential.v1` (0600). POSIX only: local filesystems with
atomic rename and file/parent fsync; hard links, symlinks, unsafe modes,
missing lock beside state, corruption, scope mismatch, second active
writer and unavailable state are refused, not reset. The current and
pending raw credentials must remain locally available for restart
recovery; protected file permissions are not disk encryption or
protection from a compromised OS administrator. No plaintext credentials
go to the replica DB, normal logs or relay. Once initialized, the
bootstrap environment token is not used on restart; do not reset the
state file or change the grant/epoch silently. Explicit operator
re-admission/migration UI is future work.

The receiver checks renewal at ordinary WSS reconnect/lease cadence,
not an idle HTTP poll. At about half-day before expiry it asks a signed
challenge, generates a fresh local secret, writes/fsyncs pending state
*before* the signed rotate request, pauses data auth while commit is
ambiguous, and only after verified response atomically promotes the new
credential. Existing cached outbound transports and receiver share an
expiring in-memory bearer source; project sender-watermark gate remains
intact, no static-token or anonymous fallback. If response is lost, the
native client retries the same persisted signed proof with old/pending
credential. If grace already elapsed, a signed challenge with the
pending credential and next serial proves the committed generation;
old-generation challenge with a **different server nonce** is required
before dropping an abandoned pending credential (old nonce might still
commit if an earlier request is in flight). The server challenge response
includes current access expiry for this recovery. Revoked/expired
membership, disk uncertainty or invalid config fail closed and queue
outbox locally. Existing connection backoff is bounded; no indefinite
grant issuance beyond operator-approved horizon. Kill switch stops
renewal activity. No raw account credential or model inference.

**Platform limits**: Linux POSIX build and actual local workerd test
verified; macOS uses the same POSIX implementation but runtime/ACL tests
remain unverified. Windows managed renewal explicitly fails closed and
does not fall back to a static/bootstrap token until a reviewed OS
credential storage/DPAPI or ACL implementation and crash recovery tests
are available. Normal direct/P2P, self-host and manually scoped
closed-beta modes remain supported independently. This is not a
cross-platform production default.

Local acceptance command:

```sh
PEERPACT_TEST_TOOLS=<isolated-tool-dir> PEERPACT_TEST_BIN_DIR=<native-build-dir>   node deploy/cloudflare-native-relay/actual-managed-renewal-local.mjs
```

Actual two rebuilt Rust V2 nodes through real local workerd: one successful
server CAS response deliberately lost, A daemon stopped/restarted
without bootstrap token, exact pending credential and expiry recovered,
both WSS sessions then received reciprocal Board and offline/restart
markers exactly once; 3 Board submits/pushes/socket ACKs, no HTTP drains
or HTTP ACKs, 25-second idle zero HTTP attempts/reconnects, 11 total HTTP
attempts/3 upgrades including renewal. Credentials in test output are
redacted. Actual public managed renewal, public lifecycle edge access
protections, macOS/Windows validation and provider billing/abuse proof
remain outstanding; do not publish this as developer-operated default.
