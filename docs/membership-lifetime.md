# Pairing invitation, membership, and hosted access are different lifetimes

Pairing invitations, project memberships, and hosted relay credentials govern
three independent lifecycles:

1. **Pairing invitation (`v2` bound opening/reply or `v1` card):**
   The recommended v2 invitation (`BoundOpening` / `BoundReply`) is single-use,
   expires in 1–600 seconds, and cannot be reimported after expiration or
   consumption. A completed pair stores durable peer trust and session state
   independently. Signed route changes and hosted relay credential renewals do
   not renew an invitation or create a duplicate peer.
2. **Hosted relay access:**
   A hosted relay's short bearer/grant remains a separate transport access
   control managed off-Tokio (`hosted_renewal.rs`) and is never embedded in a
   permanent pairing card or project membership record.
3. **Project-scoped timed membership & authority (`peerpact-project-membership-v1`):**
   Supports `15d`, `30d`, `365d`, custom durations, and manual-only (`no-expiry`
   / `None`) terms as explicit project-authorized memberships backed by `schema_v7`
   (`project_memberships` and `membership_watermarks`).

## Implemented Policy & Guarantees

- **Explicit pinned project authority:**
  A project opting into timed membership explicitly pins an Ed25519
  `authority_pubkey` (`roster::pin_project_authority`). Legacy unconfigured
  projects without a pinned authority remain compatible (`LegacyUnconfigured`)
  and do not fabricate distributed kicks. Sponsored rosters (`SignedRoster`)
  remain discovery-only snapshots, never membership grants.
- **Canonical domain-separated signed records (`peerpact-crypto::membership`):**
  `SignedMembershipRecord` binds `schema`, `format_version`, `project_id`, full
  `subject` (`signing_key`, `static_key`, `fingerprint`), full
  `authority_pubkey`, monotonic `generation: u64`, `issued_at_ms`, optional
  `expires_at_ms` (`15d`, `30d`, `365d`, custom, or `None` for manual-only),
  `op` (`grant | revoke | leave`), and `role` (`owner | collaborator | observer`).
  - `grant` and `revoke` require a strict Ed25519 signature by the project's
    pinned authority (`authority_pubkey`). No general member can eject another.
  - `leave` requires the subject's own Ed25519 signature for the exact
    `(project_id, subject, authority_pubkey, generation)` and does not confer
    authority over any other member.
- **Monotonic generation, durable tombstones & exact-replay idempotency:**
  The ledger stores the highest verified generation and durable tombstone per
  `(project_id, subject_pubkey)`. Exact identical replay at the same generation
  is idempotent; conflicting bytes at equal generation, stale generations,
  invalid signatures, wrong project, or unauthorized issuers fail closed.
  Re-admission after `revoke`, `leave`, or expiry requires a fresh
  authority-signed `grant` at a strictly higher generation — never legacy v1
  card import, v2 pair replay, or route discovery.
- **Monotonic clock watermark (`membership_watermarks`):**
  Observed wall-clock progress (`max_observed_at_ms`) and highest generation
  (`max_generation`) are persisted monotonically per project and subject. Local
  clock rollback below the persisted watermark fails closed so rolling back the
  system clock cannot resurrect expired terms.
- **Boundary enforcement & local-vs-distributed distinction:**
  Membership validity is enforced at roster/conversation resolution, inbound
  frame application, committed-receipt retransmission verification, outbound
  transport sinks (`CompositeSink`, `StandalonePolicySink`), and V1/V2
  re-admission paths (with Lead M2 CLI/MCP/wake/outbox-drain wiring hooks
  exposed on `roster`). Local `messages`/history remain readable after
  expiry or removal. Local trust revocation (`revoke_local_trust`) is
  explicitly distinguished (`local_revocation_only: true`,
  `project_wide_ejection: false`) from authority-signed project-wide ejection
  and subject self-leave.
- **Offline convergence bound:**
  An offline peer cannot observe a remote `revoke` or `leave` until it
  reconnects and synchronizes authenticated membership records (`PeerFrame::Telemetry`
  kind `membership.record.v1` or out-of-band sync), after which revocation
  immediately terminates live sessions, retires export salts, purges pending
  outbox rows, and persists across restarts.
