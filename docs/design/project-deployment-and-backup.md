# Project deployment modes and optional central backup

**Status:** proposed product architecture plus an isolated implementation of the
local project-transport-policy record and checks, private relay server entry point,
and experimental opt-in opaque transport archive. This follow-up candidate
wires explicit project policy into the runtime on validated Unix hosts;
configuration requires stopped local node processes and a matching local
lifecycle lock. Explicit policies on other platforms fail closed until a
platform-specific lock and runtime acceptance are available. No typed project
backup/restore, centralized coordinator, installer, public endpoint or hosted
default is activated by this change.

## User-facing deployment

Keep one PeerPact identity (full signing key), project ID, pairing relationship,
conversation ID, message ID and task model regardless of deployment. A project
can explicitly select:

| Mode | Allowed actual path | When connection fails |
|---|---|---|
| P2P-only | Authenticated direct data plane; all participating machines are clients/nodes. | Keep the already sealed frame in its local durable outbox; no relay discovery/registration/egress. |
| Server-only | One operator-selected relay service, exact local client URL and project/credential. A dedicated VPS/VM or optional hosted relay is supported in principle. | Keep work pending and reconnect to that server. Do not attempt direct TCP, another public relay or an embedded/self-hosted fallback. |
| Hybrid | Existing direct-first ordered path selection, followed only by explicitly selected server(s). The first policy slice has one relay base. | Retry the same sealed message ID via allowed paths, bounded by retry budgets. No automatic enrollment, relay account or alternate URL. |

A server-only group therefore has the path A → server → B and B → server → A;
C can subscribe to separately authorized project-level progress metadata. An
explicit local project policy—not an advertisement from B, a URL inferred from
a peer card, or a provider configuration—decides whether A is allowed to use
the server. A's selected hosted alias is A's own alias (not B's); the server
still authenticates A's signed requests and exact project.

The UI should label existing projects without an explicit selection
**Legacy auto-route (unchanged)**, not "P2P-only" or "server-only". A new explicit
choice is opt-in; no silent replacement of old settings. Conflicting choices on
different participants may mean pending/offline, never opportunistically
bypassing a participant's selection.

### Roles and separate packages

- **PeerPact Client:** current `peerpact-node` plus optional agent/IDE plugin.
  Pure-P2P clients also accept authenticated direct peer connections. The client
  keeps its private identity and provider credentials; the server never needs to
  run an AI model or hold provider API keys.
- **PeerPact Server, transport only:** reuse `peerpact-relay`, a native
  executable that already exposes signed register, submit, drain, ACK and
  WebSocket endpoints. For the persistent Linux/Unix VPS profile, require a
  user-owned durable state volume and explicit authenticated access. The new
  explicit `peerpact-relay server` profile enforces these transport options:
  numeric loopback bind, dedicated absolute private state directory, mandatory
  nonempty bounded bearer and signed requests. Legacy `serve` stays unchanged.
  The native
  Cloudflare DO implementation is an *optional transport backend*, not a
  required deployment or an account bundled into the client.
- **Server with opted-in archive:** additional project-scoped encrypted backup
  journal, separate from the transport mailbox and its ACK cursor. Opt-in per
  project/audience, finite retention and quota policy, documented restore and
  operator-controlled backup destination.
- **Server with trusted coordinator:** optional additional role, separately
  admitted with a project-scoped authority grant. It consumes only authorized
  task/progress metadata and can propose/record assignments and lease decisions.
  A blind relay or backup store is not a coordinator and does not acquire this
  authority by being selected as a network endpoint. A server may have both
  archive and coordinator roles only with distinct consent. Even a trusted
  coordinator cannot run tools, merge, approve, restore or mutate a client
  repository merely by sending a message; local capability/consent and the
  codebase/task ownership fence still rule.

There is no need to duplicate the native relay or invent a second protocol.
The existing container build has separate `node` and `relay` targets and
entrypoint roles. Installer currently installs both executables and the
plugin; a server-only installation/service profile is still a packaging task.
Do not launch a plugin sidecar or expose the node's MCP/control/metrics ports
on a server. Public relay traffic requires HTTPS; this policy accepts HTTP
only for a numeric loopback address (e.g. an explicitly operator-owned SSH
forward), not a plaintext remote host. Never auto-enable an IDE public
management link as a relay or advertise management URLs.

### Private transport-only server entry point

Run the reviewed native relay binary in a dedicated non-root account on
Linux/Unix with a private durable state directory and an independently generated
high-entropy transport-admission bearer already provided in the operator's
protected process environment (`PEERPACT_RELAY_TOKEN`; do not put it in source,
shell history, URL or argument). The following shows only the local transport
process, **not a public deployment command**:

```sh
peerpact-relay server --bind 127.0.0.1 --port 18789 --state-dir /absolute/private/relay-state
```

The profile rejects a non-loopback bind, zero/invalid explicit port, absent or
invalid bearer, non-absolute state location, unrelated populated directory or
unsafe/corrupt/locked persistent state. The boot may create the dedicated
directory; do not use a node's private data directory. It does not expose
MCP, provider, repository, backup-admin or management surfaces. Existing
`serve` behavior is not changed. Remote clients require an operator-reviewed
TLS reverse proxy or SSH forwarding to the data-plane socket; do not expose
the plain HTTP port on the Internet. Windows durable relay storage remains
unsupported, fail-closed; Linux self-host server is the intended first target.

The shared transport bearer + signed peer mailbox proof is appropriate for
a private, controlled team test only. It is not per-project grant
administration, multi-tenant admission or a public production allowlist.
Clients get transport admission, **not** operator/archive/coordinator
privileges. No client gets the server's state directory credentials. For a
public/multi-team self-host role, reuse the full-key pre-admission and scoped
grant policy before exposure.

## Explicit project choice (Unix candidate)

Use the existing local replica directory and an already-created project.
Stop all local daemon/standalone MCP processes first, including older versions
which do not hold the lifecycle lock. The new binary shares the local lock
between active processes and requires an exclusive lock to inspect/change
mode offline. It also refuses when the configured local control port is live.
Use the existing authenticated daemon MCP connection; server-only standalone
MCP without a daemon leaves work pending rather than making a direct call.

```sh
# Inspect local choice and revision (legacy_auto_route means unset).
peerpact-node --data-dir /absolute/node-state project-mode --project-id example-project
# First selection:
peerpact-node --data-dir /absolute/node-state project-mode --project-id example-project --mode p2p-only --confirm
# Switch only while stopped, with the prior revision:
peerpact-node --data-dir /absolute/node-state project-mode --project-id example-project --mode server-only \
  --server-base http://127.0.0.1:18789 --expected-revision 1 --confirm
```

After setting server-only, start the node with the existing
`PEERPACT_RELAY_URL` (exact local approved base) and protected
`PEERPACT_RELAY_TOKEN` or matching configured managed hosted grant for
that project. For this early explicit mode, the selected relay must be the
existing credentialed shared sink and the local client's own hosted alias
where applicable. No inferred bearer or peer's alias is accepted; a missing
or mismatched configuration leaves work queued. A remote HTTPS relay is
preferred; the example HTTP base is a numeric loopback for a locally
authorized forwarding arrangement only. Legacy signed-only relay behavior is
unchanged when no mode is set. Credentialless independent relays are not
accepted in the explicit server modes, which target the private authenticated
server profile and hosted scoped grants.

Hybrid uses `--mode hybrid --server-base ...` with the current revision:
direct first, then this *one* exact approved server, preserving the same
sealed bytes and scoped fallback budget. General legacy/signed-route
three-route negotiation remains separate when unset; this candidate does not
implicitly add other approved backups to explicit mode.

All explicit project IDs are denied on the locally embedded ingress relay.
The transport task manager filters shared subscriptions against their exact
project/base and never starts dynamic peer/embedded relay subscriptions for
these projects. Inbound direct frames are fenced by local project mode before
decryption; relay frames are fenced by actual authenticated subscription base
and project, with pairing proof scope checked locally and ACK suppressed when
the path is denied. Mixed projects may retain legacy tunnel/provider
operations for unconfigured projects but not use those paths for the selected
project. If every existing project is explicit, startup suppresses automatic
embedded-tunnel restore; it retains prior configuration for a future legacy
project. Historical transports may have unacknowledged data: review pending
mailbox/outbox state before migration, and do not treat old unacknowledged
relay frames as automatically migrated.

P2P-only uses the existing pinned direct route and manual signed card
exchange. An explicit direct path requires the exact current project's
full public pin to match the short fingerprint; a conflicting live full pin
under that short identifier in another project refuses direct traffic
instead of relying on the legacy global endpoint cache. Hybrid may still
use its exact credentialed relay when direct is denied. No pin check is
relaxed by this policy, and legacy relay-based SPAKE pairing is denied in
P2P-only.
Transport selection does not change identity or grant authority, and no
user setting is writable by a received frame. Standalone process mode,
Windows ACL/lifetime-lock and Windows/macOS runtime acceptance, richer
per-project credential management and UI controls remain follow-up work.
No live policy mutation or automatic downgrade to legacy is offered.

## Experimental opaque transport archive (disabled by default)

On a dedicated private-server state directory, an operator who has obtained
the separate participant consent for *one exact project* can explicitly opt
in to retaining the encrypted transport envelope after mailbox ACK. This is
not enabled merely by choosing server mode. The initial local implementation
is deliberately bounded and uses the existing signed registration/submit
and durable snapshot transaction; it introduces no remote archive or
management endpoint.

For example, on an isolated authorized project:

```sh
peerpact-relay server --state-dir /absolute/private/relay-state \
  --archive-project example-project --confirm-project-archive \
  --archive-retention-days 7 --archive-max-frames 1024 --archive-max-bytes 2097152
```

Only the opted project is retained; both sender and recipient require pinned
keys. Bounds are 1–30 days, 1–4096 unique sealed ciphertexts and 1 byte–4 MiB
raw ciphertext, subject to the existing durable snapshot cap. Quota refusal
must leave mailbox, sender watermark and recipient delivery sequence
unchanged. A retry with identical encrypted bytes under a newer transport
watermark preserves the first archive entry. This is not deduplication of two
different encryptions of a logical Board message. Expiry is checkpointed at
startup, append, local export, and on a five-minute local timer; stopped
servers do not delete until reopened, and deletion is not secure erasure of
filesystem history or other copies. An ambiguous backward clock fails
closed. A persisted archive policy cannot silently be changed or disabled by
reopening with different flags; downgrade must not reset archive state.

An experimental export command is available only to a local operator with
filesystem authority while the server is stopped. The operator writes a
private (0600, regular, nonlinked) JSON grant with exact scope/destination and
a valid interval of at most one hour. The grant is a local safety fence, **not**
a remote signed project grant or a replacement for participant consent.
Example schema (use real timestamps in milliseconds and absolute canonical
paths, not these placeholders):

```json
{
  "operation": "opaque_transport_archive_export",
  "project_id": "example-project",
  "state_dir": "/absolute/private/relay-state",
  "output": "/absolute/private/export-directory/frames.json",
  "issued_ms": 0,
  "expires_ms": 3600000
}
```

```sh
peerpact-relay archive-export --state-dir /absolute/private/relay-state \
  --project-id example-project --grant-file /absolute/private/export.grant \
  --output /absolute/private/export-directory/frames.json
```

The destination parent must be an existing canonical private directory
outside the relay state. It will not overwrite a file or bypass the live
exclusive lock. The resulting file is private, bounded and contains only
that archive, its transport metadata and ciphertext, not relay bearer,
private keys, provider credentials, plaintext Board, or raw transcripts.
An export may retain old pairwise ciphertext beyond in-server retention;
the operator must apply its retention policy separately. There is **no**
fresh-device import/replay, decryption, full project task/state checkpoint,
or automatic remote authorization migration in this slice. Those require the
separate typed journal, consent/recovery design and acceptance below.
Do not enable this experimental retention for ordinary production users until
consent and archive access controls are integrated and the recovery model is
reviewed.

## What exists, and what it actually proves

| Existing source | Actual capability | Gap |
|---|---|---|
| `crates/peerpact-relay/src/{main,lib,durable}.rs` | Separate opaque signed relay; per-project/mailbox watermarks, bounded queues, WS delivery, ACK. Optional `PEERPACT_RELAY_STATE_DIR` persists sealed frames, public pins, sequences and watermarks using a bounded snapshot and lifetime lock on Unix. | ACK prunes mailbox frames. This is durable **undelivered mail**, not historical Board/progress archive or offsite backup. Persistence is opt-in; a volatile process is not a backup. Current standalone auth is signed mailbox registration plus optional shared bearer; it is not a pre-admitted multi-tenant membership roster or per-project operator grant service. |
| `deploy/cloudflare-native-relay` and shared `peerpact-relay-core` | Same opaque transport protocol, project-scoped SQLite DO, closed beta full-key roster, scoped bearer grants, quotas and opt-in WSS. | Hosted transport is not forced, not a permanent default, not a complete project archive; real clients' state/ownership remain local. Reuse its proven auth and quota contracts for a self-host admission profile instead of another authentication design. |
| Existing CompositeSink / signed route work | Direct, explicit relay and durable outbox, route identity and path approvals; separate scoped route branch has real byte-identical failover tests. | Legacy unset selection still uses peer/global/embedded relays. The explicit branch fences the existing ladder at send and receive entry points and embedded admission; further multi-server selection and cross-platform acceptance remain open. |
| `peerpact-store` v1, v2/v3/v4 and later local projections; Board/tasks/handoff/session/worktree code | Local durable Board, task and event identity; CAS event streams, idempotency, bounded/redacted projections; existing DATA-only handoff; local workspace/checkpoint information. | No global conversation/task replica archive on the relay; local event sequence is not a globally ordered sequence across devices. Archive is an explicit classified export, not a database or native provider-directory copy. |
| `INSTALL_AND_UPGRADE.md`, M0 updater | Version-pinned, staged binaries/plugin, controlled restart and rollback. | A server state/profile upgrade needs pre-migration consistent archive/mailbox snapshots and restore drill, and should not install provider integrations. No automatic failover or cross-node state migration promised. |

The explicit route tests use two real local encrypted sessions and durable
replicas, not an all-platform deployment or separate provider-agent integration.
The original signed-route negotiation and cryptographic pairing remain
independent. Transport path diagnostics outside the actual send/receipt
evidence are existing estimates; a future UI can expose the selected policy
and verified route separately.

The local `projects.content_key_wrapped` column and protocol text are not an
implemented backup-key service. Current revoke path writes random bytes into
that column, not a verified archive epoch/distribution/recovery protocol.
Pairwise `SealedFrame` ciphertext is bound to a live pair session/counter.
Retaining a copy after delivery does **not** ensure a lost device or a fresh
authorized member can decrypt it. Do not call retained relay ciphertext a
project restore or upload pair private keys/session state to make it replayable.

## The isolated project policy primitive

`project_transport_policy.rs` stores a versioned exact-project choice in local
`local_device` KV using key `project.transport-policy.v1.<hex-project-id>`.
The primitive creates no new table or network endpoint. Runtime call sites now
enforce it for explicit project selection; the local CLI is not a remotely
callable tool. A scope mismatch, unknown/corrupt record, unavailable storage, stale
revision, or nonselected path is distinguishable from an unconfigured legacy
project. Creation/update are CAS: first revision 1, compare entire prior raw
record on update, no blind overwrite/deletion fallback. Only an explicitly
confirmed local operator path may call the setter. No peer frame can set it.

A policy can narrow an independently approved route; it cannot confer trust,
membership, role, endpoint permission, or bearer authority. The first model
requires one exact configured local relay base; extending Hybrid to the existing
bounded signed three-path authorization is a separate additive change (never
reinterpret a single configured server as consent to a second service).

Call `require_path` with the **actual** path and current revision, not the
remote destination alias or a claim inside plaintext. Denial must be observable
locally as mode-specific pending/policy rejection, not as "delivered". Unit
tests verify exact path/scope choices, canonical URL restrictions, persisted
CAS under concurrency/restart and fail-closed corrupt records. They do not
establish that a live node enforces the new mode.

### Required integration gates (route and transport owner)

1. After ordinary pin/pairing/local route checks, apply policy to each resolved
   signed path and the **legacy** `CompositeSink::submit_with_outcome` ladder.
   Also guard `submit_pairing` and any initial bootstrap registration; manual
   V2 pairing works without an implicit relay. Use the receiver/sender's actual
   local selected relay base after alias resolution. Do not put credentials in
   the policy or Graph. A blocked alternative leaves the same outbox/message
   identity, not a newly sealed logical message.
2. Filter both `serve_relay_client_managed` / shared project registration and
   `serve_dynamic_tunnel_and_peer_relays` desired workers (embedded, peer and
   shared) before connecting/registering; stop workers no longer allowed.
   Server-only never starts an unauthorized relay worker; peer-only registers
   none. Use the existing project-change notification rather than new polling.
3. At `handle_connection` (direct) and `apply_relay_inbound` (actual relay
   client) gate real transport provenance for exact project. Outer frame
   header project may be used to **deny** before cipher counter/session
   mutation (not to authorize); verify authenticated session/header project
   equality through the existing cryptographic path. Verify policy again at
   the protected commit boundary. A direct attempt carrying server-only data
   must not consume a nonce/counter, write Board state, wake an agent, or return
   acceptance. Retain proper retry semantics when a policy disallows a queued
   relay frame; don't ACK a locally disallowed frame as if delivered. Cover
   unsealed pairing response path too.
4. A live mode transition must be a local controlled boundary: prepare next
   revision, quiesce or fence in-flight submits/receive and worker tasks,
   commit new local revision, reconfigure allowed registrations, then resume
   outbox. Explicit restart with quiescence is acceptable for an initial
   implementation. The CAS record alone cannot retract bytes that were already
   submitted under the old policy or prevent a concurrent network operation.
   No rekey or project ID reset is required; pending sealed frames remain
   durable with bounded retention. Do not migrate live queues to a new server
   by deleting the old server state; drain/reconcile first, explain duplicates/
   uncertain old receipts and retry idempotently through the authorized path.
5. Graph/UI displays **configured vs observed route**, local pending vs relay
   accepted vs actual recipient stored/verified, and explicit mode selection.
   Real-time metadata observations do not wake unrelated AI agents.

Acceptance must use actual two fresh nodes and a native durable relay on
isolated loopback/TLS test services: receiver offline, server stopped during
send, direct reachable, no direct submit/ingress accepted in server-only,
no other relay registered, reconnect and same message stored once. Also test
P2P-only with relay configured/enabled elsewhere, server unavailable, hybrid
lost-ACK fallback, cross-project different modes on one node, stale revision,
hosted alias mismatch, invalid config and unauthorized peer. Count network
attempts and durable recipient IDs rather than simulated success. This
integration is intentionally **not yet implemented or claimed**.

## Centralized backup: opt-in archive, not a relay queue

Use SQLite on a private server volume for project journal metadata and bounded
ciphertext objects. Reuse the existing typed event/Board/task/conversation
projections, origin identities, blob digests, handoff and lease semantics.
Do not mirror raw filesystem/database snapshots from an agent. The client must
construct a narrowly whitelisted **shareable archive envelope** at an existing
durable application-commit boundary; atomically add a local export-outbox
entry in that same transaction when enabled (not a best-effort log scrape).
Enabling archive is independent of choosing a relay. P2P-only means **no
remote archive by default**; a separate explicit backup destination would be a
deliberate additional service/permission, not "P2P-only" routing by stealth.

### Data, keys, authorization

- Initial archive scope: project-shared, typed task state/ownership, opaque
  shared conversation/run IDs, delivery/receipt status, codebase branch/worktree
  logical IDs, commit/patch *references*, bounded signed handoff summary and
  explicit shared Board messages (if audience also opted in). No private
  provider native IDs, absolute paths, raw transcripts, machine identity
  secrets, relay tokens, model credentials, peer ratchet state or Git remote
  credentials. Do not copy Git repositories or arbitrary blobs by default.
  Raw local domain events classified `public_local` are **local**, not public
  remotely; `sensitive_local` never leaves device; `shareable_summary` still
  requires field whitelist and project/audience authorization. A direct/private
  Board chat must not be put into a whole-project archive with a shared
  project-reader key; skip it initially, or require a separately consented
  audience and independently keyed encrypted archive.
- Use a distinct versioned **archive encryption epoch key**, generated
  cryptographically at the authorized client/owner, not the relay bearer nor a
  pair ratchet/counter nor randomly-initialized DB column. Use reviewed
  existing AEAD and HKDF primitives, domain-separated per-origin keys/nonces
  and canonical typed AAD for project, audience, epoch, event ID, origin key
  and origin sequence. Client signs the header and ciphertext digest using
  its existing full identity. A reviewed key-distribution protocol is
  needed: owner sends archive epoch keys through existing sealed consent-bound
  peer channels only to authorized audience members; keys in protected local
  storage; separate protected recovery copy/key available to authorized owner.
  Server holds only ciphertext, public routing/auth metadata and digests; not
  archive or private signing keys. Do not implement an ad-hoc crypto or invent
  a recovery phrase without cryptographic review. Rotation/revocation stops
  future grants; it cannot erase already learned keys or historical copies.
- Server admits exact `(project, full public key, role, audience, epoch)` via
  locally approved scoped grant/credential, rechecks signature, pin, schema,
  bounds, current revocations and upload/read authority. Prefer reusing existing
  hosted grant/renewal verifier and relay-core signature helpers. Short display
  fingerprint is not an authorization key. Alias presence, collection name,
  successful `/health`, a relay registration, and a shared bearer alone do not
  grant archive access. Separate archive route from relay submit; its bearer
  is narrowly scoped and never exposes the node control API. Server checks
  envelope and ciphertext without inspecting plaintext. It cannot execute
  embedded text or certify semantic validity of encrypted content; receiver
  also verifies and validates decoded typed records before projection.

### Durability, retention, recovery

- Archive append uses a stable origin event ID scoped by full origin key,
  monotonic origin sequence and authenticated content digest; conditional
  transactional insert, exact idempotent acknowledgement, conflicting payload
  for same ID refused. Different nodes' local SQLite sequence numbers are not
  a total order; preserve causal parent/turn/task links and the existing domain
  rules. UI can sort independent progress by server ingestion sequence, never
  infer a global task lease or conflict resolution from wall-clock order.
- Keep transport `delivery_seq/ACK` independent from `archive_append_ACK`.
  Relay ACK frees undelivered queue slots. Archive acceptance happens only on
  durable append commit. Client keeps authorized export pending until the
  exact committed receipt; user sees "local only / backup pending / archived".
  Server crash before commit -> resend same event ID; after commit but before
  receipt -> same idempotent receipt, not duplicate. No green backup status
  from HTTP success or relay acceptance alone. A replicated project view may
  be rebuilt from authorized archive records, but leases are re-acquired and
  pending execution remains inert after restore.
- Require explicit finite per-project retention days, bytes/events, request
  and record size limits; no silently dropping unacknowledged backup work.
  Refuse new archive writes or mark backup degraded at capacity, preserve
  local work and queued pending state with visible quota/retention alerts.
  Retention deletion is explicit and respects snapshots needed for the
  advertised recovery window; don't keep a hidden infinite audit copy. Use
  protected local storage, non-root service account, TLS, separate volumes,
  backups/checksum and least privilege. A single VPS local disk is one failure
  domain, **not independent disaster recovery**. Optional encrypted offsite
  export is a separate user-owned destination; operator determines cadence,
  retention and fees. No unapproved paid backup service.
- Restore into an **isolated staging replica** on an authorized client, fetch
  bounded account/project/audience manifest and pages, verify signatures,
  exact hashes/counts, schema, epoch/audience recovery key, replay ordered
  authorized records and deterministic projections. Fail on truncation,
  rollback/tamper, duplicate conflicting IDs, corrupt keys or cross-project
  records. Rollback protection requires a separately retained authenticated
  checkpoint/last-known-good manifest digest; a server alone can omit/delete
  data. Verify reconstructed project state and compare against expected
  checkpoint, then explicit operator approval to import/activate. Never replay
  a tool command or provider transcript, clone an old identity, reset active
  worktree or resurrect lease/approval/wake credentials automatically.
  Backup restore must reconstruct progress and evidence as DATA, not replay
  execution. Server archive restoration and client identity recovery have
  different security requirements.
- Update/upgrade gate: drain/checkpoint mailbox and journal; operator creates
  consistent backup/snapshot with SQLite-safe method or stopped service, keeps
  previous version/config and verified state generation. M0 cluster updater
  and migration checksum verification remain in place. Test restore before
  replacing active state. Use a real server-only package/compose role and
  compatible mixed-version protocol or explicitly stop with clear error.
  Never copy a live SQLite file without WAL or lock discipline.

### Server role acceptance milestones (not yet claimed)

1. Actual exclusive transport-mode tests above, self-host native deployment
   profile, required durable state and strict private project admission with
   full-key roster/access grants, no public unauthenticated relay. One native
   server and at least two clients; actual receiver DB evidence under failure.
2. Typed archive protocol schema/cryptographic review; exact opt-in, bounded
   allowed classifications, no raw local private fields, signature/wrong
   project/audience/epoch/read denial; no archive upload when not opted in.
3. Server crash at append/response boundary; offline clients resume with exact
   once durable archived event receipt, server restart, then verified restore
   into a separate client staging replica with recovery key; receiver has
   authorized shared progress (Board/tasks/conversation mapping), no codebase/
   transcript/credential leak and no wake or tool invocation. Tampered archive
   and missing/offsite checkpoint tests fail safely.
4. Optional central coordination uses separately explicit authority and a
   monotonic fenced lease/CAS journal; actual multi-client conflicting lease
   tests including crash/expiry and revoked coordinator. Worker local
   permissions and human review remain intact. No split-brain claim from two
   independent servers without explicit authority transfer; server failure
   can leave work local/pending, not grant leases automatically.

Feature-complete goal is supported by these distinct roles. Reusing the
existing relay, local event projections, Git/checkpoints, signed identity and
handoff primitives avoids a new inference stack, a duplicate repository/history
database, or a mandatory public service.
