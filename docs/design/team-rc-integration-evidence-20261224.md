# PeerPact integrated RC — 2026-12-24

Development candidate, not release approval. Runtime source checkpoint:
`2c994e614141179bd45426c76a04939a3d46487b` (tree
`129be703f68beab7f7095b7ee67d6344d9dfbd17`). The GitHub commit may differ
because of reconstructed commit metadata, but the tested source tree is exact.

## Provenance

- Quality RC: `ba0701d9a25a60c34c68557037027217fc8636e1`; retained Graph
  rollback suppression, quarantined worktree lock-loss guard, formatting.
- Signed remote task status: `28a224000576e1b42b7bcffa2897d3543cb8be6a`.
  Combined RC preserves existing Graph branches; hooks Graph, task status and
  artifact maintenance together. An idle direct retry test proves an empty
  outbox with a due task status still processes maintenance, and disarms it
  with no configured policy; no additional periodic worker.
- Artifact streaming: `93c1a915cd3a30d5aef9d2dc00d36310755e14b5`;
  frozen auto bulk and ACK compaction: `8db9ac119cc5dd4a32e19b547eb0b882bb7801d0`.
  Artifact implementation, framing, MCP definition, integration tests and
  design document match byte-for-byte; store compaction is formatted; shared
  transport/tools glue preserves both existing and new features.
- DeepSeek adapter metadata aligned to the canonical MCP auth card/roster and
  v2 pairing declarations; the 52-tool schema and description tests pass.

## Local acceptance evidence

Scoped Linux tests cover signed conversations and task claims, Git project and
worktree fencing, Graph metadata, WSS/control event replay, bound pairing,
relay archive/transport policy, one-shot authorized wake with mock ACP child,
MCP and artifact transport. Actual direct TCP 8 MiB and private HTTP relay
3.125 MiB interrupted transfer preserve exact content, receipt and resume;
HTTP test includes ACK compaction, loss after ACK, signed rekey and restart.
No live model provider is invoked. The private relay stress and Windows/macOS
acceptance are not implied by these tests.

The initial integration compilation after a shared test-target reuse hit a stale
relay method resolution. Only the isolated node/relay package artifacts were
cleaned and rebuilt from the unchanged source. The fresh combined integration
suite passed all 107 cases in 11 targets; the HTTP artifact test took 44.17 s.

A separate full-library repeat exposed a timing-sensitive 429 after the reverse
Board write was visible but before relay acknowledgement released the peer mutation
lock. Only the test fixture was synchronized on advancing the actual relay
delivery watermark and both drained outboxes; no runtime retry, limiter, or route
policy was weakened. The precise probe test passed alone (1.83 s), the parallel
peer/server group passed 43/43 with four test threads (44.72 s), and the complete
library repeated with four threads and explicit mock ACP wake passed 381/381
(49.34 s). Independent support suites passed 175/175 and JS/UI/adapter suites
168/168. Total distinct scoped tests: **831/831**; the 44 probe/network repeats
are additional repetitions, not extra distinct tests.

Production Clippy (`--lib --bins`) exits successfully with seven warnings;
format check succeeds. Full all-targets Clippy was not re-run after integration;
previous quality RC reported test-only strict lint violations. Do not call the
candidate warning-free or all-target lint clean.

## Outstanding production gates

- A real provider's agent wake, Windows explicit-mode acceptance on this exact
  RC, macOS acceptance, and independent cross-host long-lived configuration.
- Full project-state backup/restore, 50 actual independently connected nodes,
  2 GiB interrupted private transfer performance and disk-cap acceptance.
- Legacy-peer automatic artifact capability negotiation, full artifact UI flow,
  membership lifespan UI/Rust integration until separately verified.
- A reviewed release candidate, production operational monitoring and signed
  packages; none of those is asserted by this isolated Linux run.
