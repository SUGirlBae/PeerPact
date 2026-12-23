# Project-scoped Board graph observation (experimental)

This branch does not replicate private Board messages or start any agent.
It uses the existing sealed peer outbox, authenticated project membership,
SQLite telemetry store and local realtime UI invalidation stream.

## Consent and evidence

- Default: no project shares third-party Board metadata.
- The local authenticated control API `POST /v1/graph/observation-policy`
  accepts an exact project and independently pinned bound-v2 full public
  identities, not bare short fingerprints. Lists `share_with` and
  `accept_from` are limited to 16 identities each for this lab slice.
  Empty lists withdraw consent. This first slice tests collaborator/owner
  pins; it does not promise all legacy observer-role combinations.
- The operator may enable `share_board_edges: true` once per project, or a
  direct Board message may carry the explicit structured marker
  `graph.observe.alpha.v1` gives sender consent to share its structural
  edge in that project. The marker contains neither goal nor task fields.
  Arbitrary prose and mentions never grant it. Without project opt-in,
  ordinary messages do not either. Explicit `observe_graph: false`
  suppresses both automatic sharing and that marker for a private post.
- A reports local persistence; B independently reports recipient
  persistence, only after committing its own Board row. Each report is
  separately authenticated by the existing bound-v2 sealed peer frame.
  C shares neither contents nor the sender/recipient's local session ID,
  native conversation ID, channel, tags, message ID, attachments or
  transport routes. The public keys and opaque stable edge digest are
  the only identity/correlation data carried across the wire, alongside
  project, phase and report timestamp.
- C must independently approve A and B and still have current exact
  project-bound pins. Without A's report, C will not render an edge.
  Matching B's report advances the same edge, labelled as recipient
  *reported* persistence; it is not C's own verified Board delivery.
- Only explicitly authorized compatible observer peers are targets.
  Legacy nodes that do not implement the reserved telemetry kind reject
  it; no autonomous capability or membership escalation is attempted.
  Do not configure legacy peers as observation targets.

### Local control policy example

Use the existing private loopback control authentication, without sending
the token in chat or Board. Replace the placeholders below with public
identities from the independently verified bound-v2 cards.

```json
{
  "project_id": "example-project",
  "share_board_edges": true,
  "share_with": [{
    "signing_key": "<full peer Ed25519 public key>",
    "static_key": "<full peer X25519 public key>",
    "fingerprint": "<peer fingerprint>"
  }],
  "accept_from": []
}
```

Set `share_with` on A and B; on C use empty `share_with` and
`accept_from` containing A and B. With A's project default enabled, direct posts automatically request
structural observation (not conversation contents). Alternatively, use
`observe_graph: true` or `markers: ["graph.observe.alpha.v1"]` on a single
post. Set `observe_graph: false` on a private post.
Select that project in Graph. C receives metadata-only invalidations
through the existing authenticated UI WebSocket/long-poll transport,
rather than a fixed interval Graph poll. Local UI subscriptions of the
same project see the same metadata regardless of which local conversation
is open; neither allocates an agent event or a trusted wake grant. The
local invalidation API is project-scoped by design, not session/thread-scoped.

## Durability, boundedness and limitations

- The existing encrypted outbox queues a report for an offline but paired
  observer. Recipient C stores unique semantic report IDs, with a bounded
  512 report cap per project in the 24h timestamp validity window.
  Duplicate reports within the validity window do not emit another UI
  invalidation. Current policy/pin checks hide withdrawn edges even
  when historical observations remain in SQLite. This lab does not
  repurpose or truncate the normal Board or telemetry history.
- No new schema is needed: the reserved telemetry kind is excluded
  from the legacy general telemetry list. Graph reads select the project
  and independently validate membership on every projection.
- The local cursor ring allocates/inserts sequence numbers under one
  mutex. Each process has a distinct boot epoch so a stale client must
  fetch the durable Graph snapshot on restart, rather than reuse a
  numerically plausible old cursor.
- The opted-in Board transaction now stages each metadata-only report
  and its exact recipient identity in a reserved local telemetry kind.
  Existing outbox flush/retry work drains the staged reports with a bounded
  round-robin batch and revalidates present authorization before sealing.
  It deletes a stage only after durable encrypted enqueue. A process restart
  before enqueue recovers the stage; a crash after enqueue but before deletion
  can re-seal the same semantic ID, which the observer deduplicates. There is
  no new network polling loop. Idle staging checks use an in-memory hint.
  Retention and quota are intentional: pending reports expire after 24h;
  saturation (512 pending/project, 4096 node-wide) omits optional observation
  with a warning rather than blocking ordinary Board work. Existing queued
  data follows the existing outbox's independent retry/delivery rules.
  This does not make ordinary Board storage and outbound transport atomic,
  or guarantee an observer that was unavailable beyond the retention horizon.
- A report cannot erase an already delivered observation from other
  computers; revocation prevents further authorization/read visibility
  locally, not retrospective retraction from third parties.
- Project-wide task/branch/file ownership and shared conversation metadata
  are a separate projection integration. This slice deliberately does not
  expose full conversations or broadcast private Direct Board content.
- No SDK, provider/model call, background polling, public deployment,
  main merge or release.
