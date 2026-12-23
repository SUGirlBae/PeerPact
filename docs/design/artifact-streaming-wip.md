# Artifact streaming WIP (not release-ready)

Base: integrated RC 73bccab3790435fbdae5080f9152c10fbaf1db03.
Independent PeerPact implementation. No third-party source, tests, schema or
assets copied. Idea source: public LocalSend REST upload preparation, explicit
acceptance and hash validation principles; no LocalSend wire compatibility.

## Existing gap and design

The original 2026-12-04 design G2 requires a 2 GiB artifact interrupted at 60%
and resumed with matching BLAKE3. The legacy file_send path has a 64 KiB cap
and file_fetch reads only a local blob. This experimental additive MCP tool
leaves all 51 legacy names and their order unchanged.

- Offer snapshots an explicitly selected file from an explicitly bound project,
  checks path/Git/secret policy, streams BLAKE3 and never sends bytes by default.
- A signed sealed Chunk packet identifies one full pinned peer and project;
  unsolicited data and attempts before a local accept are refused. No raw file
  endpoint, public management endpoint, model or provider credentials.
- A receiver explicitly requests its next missing 64 KiB chunk. Durable index
  advances only after writing and syncing the bytes. Duplicate exact bytes are
  a no-op; changed duplicates and wrong indices/digests are refused.
- Sender permits the next chunk or one previous retry only. Receiver verifies
  whole BLAKE3 and byte length; a hard-link publishes into the existing
  content-addressed BlobStore without overwriting. Only an explicit separate
  materialize action may write to an approved workspace path, without overwrite.
- Local transfer metadata is bounded; two active transfers; max 2 GiB each;
  24-hour authorization; receiver retries bounded. Cancel stops further bytes;
  no new traffic after peer revocation, and local cancel can remove staging.

## Experimental entry point (manual or explicitly automatic)

`peerpact_artifact_transfer` requires `project_id` and supports:
`offer` with peer_fp + rel_path; `list`, `status`, `accept` (optionally
`auto:true`), `pull`, `pause`, `resume`, `cancel`, `materialize` with id +
rel_path, `reoffer`, `finish_ack`. Local offer, acceptance, auto-pull and
materialization require explicit consent. A Board message cannot authorize them.
Both nodes need the artifact-capable revision; legacy small file tools are
unchanged, but automatic capability negotiation with an old peer is not
implemented, so do not send a new artifact offer to a legacy peer.

Bulk iteration:

- Uses the existing direct or private-server sealed transport, not a public
  raw file endpoint. The 64 KiB chunk is portable across existing relay and
  direct framing limits. One outstanding receiver pull (including disk cursor),
  bounded retry budget, 20ms automatic pacing and a separate authenticated
  byte-credit bucket (8 MiB/s peer, 16 MiB/s node; project cannot exceed node
  budget). Only exact locally approved Pull/Data packets in their current
  authorized state can enter this bucket; malformed/unsolicited traffic and
  Board/agent messages retain the normal loop-breaker.
- On local auto accept the daemon requests the first chunk, then each missing
  chunk only after durable write. Idle recovery uses the existing outbox tick
  and a due timestamp, not model polling. An acknowledged-but-lost encrypted
  frame may leave a strict AEAD counter gap; the existing signed Hello v2
  handshake recovers the session and advances its epoch before retry. No counter
  rule, replay acceptance or long-term identity is changed. Retry is bounded.
- File scanning and staging run on blocking workers; preparing metadata is
  reserved before snapshot so interrupted staging can be cleaned. Max 2 GiB
  per file and per-project active staging, two active transfers, 4 GiB global
  staging, 8 GiB maximum content-addressed blob store admission. Owner-only
  staging on Unix; safe path policy, content screening and explicit
  materialize without overwrite. Existing blob table records verified hashes.
- The sender retains its source snapshot until a verified recipient completion
  receipt; it does not rely on retained encrypted outbox data for retry. The
  new artifact-data-only enqueue path atomically records a local audit marker;
  ACK compacts the marked ciphertext in the same transaction that records
  actual sealed BLAKE3, byte size, ACK timestamp, transfer ID, chunk index,
  project and peer. Ordinary Board, nonartifact frames and pending frames
  retain their bytes and existing semantics. There is no new schema/table.
- Progress events are UI-only invalidations; no model wake or message prose.

## Outstanding before release

- Original actual G2 2 GiB interrupted transfer remains unverified. Debug local
  direct throughput on the 8 MiB fixture was about 0.195 MiB/s (40.96 s, before
  compaction); a linear extrapolation is about 2.9 hours for 2 GiB in that
  configuration, not an optimized benchmark or a service guarantee. Do not use
  public relay quotas for a stress gate. Separate private-loopback opt-in test
  needs disk/time guards and release-optimized benchmark.
- Windows/macOS real transfer and UI workflow require acceptance. Automatic
  old-peer capability negotiation remains open; public hosted relay quota
  policies require separate explicit testing. The 64 KiB portable single-credit
  path is conservative; do not enlarge the window without disk/queue/replay
  checks.
- Stress coverage should separately exercise crash during snapshot/finalize,
  destination platform case conflicts, prolonged offline/expired pin and
  concurrent transfers. A failed/bounded rekey does not relax cryptographic
  counters; the transfer pauses for local intervention.

This prototype has no new provider or third-party runtime dependency. The
observed proof must not be interpreted as 2 GiB, cross-platform, or release
acceptance. The original G2 gate remains open.

## Observed proof (local Linux)

`cargo test --offline --locked -j1 -p peerpact-node --test two_node_e2e -- --nocapture`:
4/4 passed (7.29 s), including the original board and pairing/revocation tests.
The transfer test used a 327,680-byte file, five sealed chunks, an actual
loopback HTTP relay and fresh receiver identity/session restoration after
chunk three, then bounded existing outbox retry after restart. Whole file
BLAKE3 matched after explicit materialization. Incorrect chunk digest,
conflicting duplicate, unintended paired-peer cancellation, premature pull,
traversal, overwrite, and >2 GiB sparse file offer were refused; exact duplicate
was idempotent. Actual 2 GiB transfer not run. No public relay usage.


## Bulk iteration observed on Linux (signed local private HTTP and P2P TCP)

- 3.125 MiB / 50 chunks; no pull/resume tool call after explicit auto accept.
  Interruption after chunk 30: sender's next data response reached relay ACK,
  its ACKed ciphertext was compacted, then response was deliberately dropped
  before receiver application. Receiver Node recreated with same identity and
  persisted session/file state, existing signed Hello recovered strict AEAD
  gap, exact missing index was read from retained source; completed BLAKE3
  matched, staging removed only after receipt. Ordinary Board receive bucket
  still refuses excess messages. Full two-node suite 4/4 (43.42 s).
- Direct-only real TCP listeners at loopback, P2P-only mode, daemon retry tasks,
  no relay/model: 8 MiB / 128 chunks matched; blob completion recorded; source
  and path checks. Earlier targeted artifact suite 3/3 (41.11 s), direct data
  40.96 s. Final compaction regression is recorded separately below.
- Store focused artifact ACK test 1/1: ordinary payload intact, marked payload
  empty after ACK, retained resealed digest/size/transfer/index/ACK evidence,
  duplicate ACK idempotent, pending bytes intact, invalid marker rollback,
  payload read API does not return acknowledged compacted data.

Sources are independent PeerPact code only. Research reference: LocalSend
protocol specification and public application repository reviewed at
`62bd3406ec80d62f2ed46269cdc06c4dcc391083` and
`c9c3e3fc01fbf96a835838b067a30f51787344bc`. No copied source, tests, assets,
or imported license bundle. PeerPact root license and NOTICE unchanged.
