# Explicit shared conversation identity (local-first)

## Scope

A project can have multiple independent shared conversations. A shared
conversation is an application ID (`conv-v1-<128 random bits>`), not a provider
session ID, thread path, worktree name, task ID, or swarm ID. Each participating
machine retains its own native provider session. There is no native-session
transfer, provider process launch, cloud filesystem indexing, credential
forwarding, or account/quota sharing.

The existing durable local thread projection is the local catalog read model.
An explicit binding atomically commits a signed mapping in local KV, a
`thread.opened` event, and its projection using the existing store transaction.
An opaque handle is derived locally with the node identity and
`(project, provider, local_session_id)`; the raw ID is never stored in these
records, returned to the user interface, or sent over Board. Catalog metadata
is local, scoped by exact owner and project, paginated by durable cursor.
Provider-native histories are not scanned. Existing legacy session KV is
preserved but hidden from the new catalog; legacy raw sync returns 410. The
old button was only a local KV write, not P2P session synchronization.

## Manual signed membership and Board workflow

All operations below use authenticated local control or the capability-gated
Sessions panel. The project must already have an exact local workspace
binding. No action is accepted from arbitrary Board text or a remote node.

1. **Create:** choose an existing project, provider, exact local session ID
   (local-only input), and local display title. The creator gets a stable
   shared ID, local application thread ID and its signed participant card.
   An exact re-create returns the same immutable local mapping.
2. **Invite:** the creator supplies the shared ID and a locally pinned
   collaborator/owner fingerprint. The node signs an invitation for that
   peer's full public identity, exact project and conversation, expiring in
   ten minutes. Copy it to the *intended* peer; no automatic sending.
3. **Join:** the recipient explicitly imports the invitation on its own
   machine, chooses its own provider and local session ID, and obtains a
   self-signed participant card. Verify inviter signature, freshness,
   recipient identity, and pinned project membership. An existing local
   provider binding cannot be remapped to another conversation. A shared
   ID cannot silently change creators. Exact local retries are idempotent.
   A renewed valid invitation for the same binding can export fresh proof
   without replacing its original stored acceptance.
4. **Verify participant:** the creator (or another authorized participant)
   explicitly imports the signed participant card into its own joined
   conversation. The creator's and participant's full identities must match
   current pinned collaborator/owner project membership; observers,
   unpinned/revoked identities, forged cards, wrong scope, expiry on new
   import and conflicting mappings fail closed. Each participant must
   import other participants before direct exchange, except the creator
   identified by a valid signed invitation. Authority is local; another
   node cannot make the operator join a conversation.
5. **Board:** reuse the existing `thread_id` field and stable reply relations
   for the reserved `conv-v1-` namespace. Explicit directed recipient
   required; no accidental project-wide broadcast. Both send and receive
   require a local joined mapping and verified participant before
   persisting content. A reply must preserve the parent conversation. Managed conversations refuse the
   existing project-scoped direct-wake target until a conversation-bound local
   session grant exists; this prevents waking an unrelated chat in the same project.
   Native app session IDs never appear in a Board thread ID. Read the
   selected conversation's durable Board independently via the existing
   Board read implementation. The Sessions panel exposes controls to
   create/invite/join/import, copy public signed JSON, direct post, and
   read/reply within general channel.
6. **Restart:** accepted signed bindings and thread projection survive
   reopening SQLite. Current peer trust is rechecked before sending or
   receiving; a revoked peer's original historical metadata does not
   grant new authority. Old generic Board threads remain compatible.

This is an additive closed-beta **manual conversation pooling** feature.
It does not claim automatic multi-party fanout, a synchronized native
chat transcript, independently distributed membership consensus, or actual
provider resume. Nodes on versions without `conversation_v1` capability
must be upgraded before using managed conversation traffic. The test
fixture validates actual sealed relay delivery in process, not WAN/device
interoperability.

## Agent CLI

The existing running local daemon owns the mutation and control credentials.
Pass the exact local action JSON on stdin using
`peerpact-node --data-dir <local-state> --mcp-port <port> --json conversation --confirm`.
The local session ID stays out of command-line arguments. Example JSON:
`{"action":"create","project_id":"example","provider":"codex","local_session_id":"local-id","title":"Plan"}`.
Other actions are `invite` (conversation_id, recipient_fp), `join` (provider,
local_session_id, title, signed invitation), and `import` (signed card).
All require explicit local intent and exact existing project/workspace binding.

Use the existing agent message CLI with
`message --project-id <project> --conversation-id <conv-v1-id> send --to <peer-fp> --stdin`,
or `read`/ `wait` under the same scope. Reply with the local
`--ref-seq` returned by read. This scope maps to the existing MCP
`thread_id` field; normal Board posts without a managed conversation ID
retain their original behavior. User-facing history remains local and
does not import raw provider transcripts.

## Hierarchy: next implementation

```
project (existing project_id, local workspace binding)
  conversation (globally stable signed conv-v1 ID)
    local application threads (one per machine/provider/opaque binding)
    shared Board messages (thread_id = conversation ID)
    team run (new app-owned run ID, parent = conversation ID)
      agents / task DAG / worktree leases / checkpoint evidence
      local provider or swarm run reference (owner-only)
```

A conversation may own multiple independent team runs, including multiple
Antigravity swarms. Different conversations in a project can run in
parallel. The next slice should attach an explicit app-owned team_run_id
to existing workflow/team session/task events and graph, not use local
swarm IDs or provider-native IDs as global keys. Reuse existing task DAG,
worktree lease, provider bridge, checkpoints and signed DATA-only handoff
capsules. Add project→conversation→run filtering, local permission-bound
execution and monotonic lifecycle, reporting evidence rather than duplicating
transcripts/repositories. No peer message can spawn or launch a local model.
