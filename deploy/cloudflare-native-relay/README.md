# Native Cloudflare project relay — experimental HTTP-only lab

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
arbitrary URL fetch. Revocation of long-lived sockets is future work; there
are no sockets accepted in this HTTP-only milestone.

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

The harness validates the dedicated lab Worker hostname, starts only its
two synthetic nodes, uses their unique alias URLs and secret token, pairs
using v2, checks Board A→B and B→A exact durable IDs, restarts B and verifies
one copy, and stops all node processes after at most 90 seconds. No model
calls. Check actual Cloudflare metrics/CPU/response status; if the test fails,
report the exact blocker rather than weaken TLS/auth or repeatedly poll.
Delete only this temporary Worker and its DO namespace, verify absence
using the official exact Worker settings endpoint, revoke/logout the isolated
CLI and remove synthetic secrets/keys after the approved test. No account
login or deployment is performed by the harness itself. This public harness
is prepared and syntax-checked; actual public Board test remains pending.

## Free-tier sustainability and next phase

- Workers Free: 100,000 requests/day, 10 ms CPU/request. SQLite DO Free:
  100,000 requests/day, 13,000 GB-s/day active duration, 5M rows read/day,
  100,000 rows written/day and 5GB storage. Per-variable size limit 5KB;
  optional `NATIVE_RELAY_ROSTER_1` ... `NATIVE_RELAY_ROSTER_16` shards
  support up to 50 explicitly admitted nodes in this lab.
- Current Rust polling ranges 250ms–2s; HTTP-only would exhaust Free
  allowance for a permanent multi-node service. A 90s bounded two-node lab
  is acceptable only with explicit approval. **Do not enable as product
  default or leave experimental polling running long-term.**
- Next implement *incoming* WSS hibernation on the native project DO. Use
  authenticated project/full-key connection attachments and tags, checks on
  resume/send/ack, persistent frame/ACK database as source of truth, close
  revoked/expired membership before any delivery; no outbound sockets or
  periodic DO polling. Use existing Rust WS wire shape and peer proof,
  bounded send/backpressure, tests for hibernation/reconnect/replay and
  exact ACK. Until then /ws 503 explicitly chooses existing HTTP fallback.
- No automatic fallback to a developer relay and no stable production
  metadata URL until user consent, real public Board/WSS evidence, abuse
  controls, measured limits and secure enrollment lifecycle. Preserve
  self-hosted and direct-only mode preferences. No SLA is promised on Free.

Official sources:
- [Workers limits](https://developers.cloudflare.com/workers/platform/limits/)
- [DO pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/)
- [DO WebSocket hibernation](https://developers.cloudflare.com/durable-objects/best-practices/websockets/)
- [Cloudflare Tunnel requires domain for public application](https://developers.cloudflare.com/tunnel/get-started/)
