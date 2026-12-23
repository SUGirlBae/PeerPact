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

## Manual experimental entry point

`peerpact_artifact_transfer` (requires `project_id`) supports:
`offer` with peer_fp + rel_path; `list`, `status`, `accept`,
`pull`, `cancel`, `materialize` with id + rel_path, `reoffer`,
`finish_ack`. A user must approve offer, accept, and materialize explicitly.
Do not authorize by a Board message. Both nodes must be running the prototype.

## Outstanding before release

- This is a conservative correctness proof, not a practical high-throughput
  file transfer yet: existing agent-message limits are 30 frames/min/peer and
  600/hour/project. A 2 GiB, 64 KiB-chunk stream requires 32,768 chunks and
  exceeds the 24h grant at those rates. Do not disable the message loop breaker.
  Separate authenticated bulk-byte-rate/credit admission, opt-in event-driven
  progress and an outbox credit/timeout policy are necessary. Preserve the
  signed identity, no autoaccept, no remote commands and route-policy checks.
- Add crash-recovery and disk quota/cleanup cases (including restart during
  snapshot, revoked pin, expired state, interrupted finalize), verify streaming
  content-secret policy at chunk boundaries; move file scans/copies to bounded
  blocking workers so large files do not stall the network runtime.
- Add UI/API integration, automatic resume within local opt-in and cancellation,
  full 2 GiB test at 60% interrupted plus independent Windows/macOS tests.
  Never use public relay capacity for a stress test; use direct/private relay
  fixtures. This prototype has no new provider or third-party runtime dependency.

The proof must not be interpreted as 2 GiB performance, cross-platform, or
release acceptance. The original 2 GiB G2 gate remains open.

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
