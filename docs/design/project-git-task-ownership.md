# Project-bound Git operations and same-device task ownership (experimental)

This slice hardens the existing PeerPact Git harness rather than duplicating Git,
building another CI engine, or running model calls. The established Task/Workflow
DAG, worktree registry, Git patch review/forwarding and checkpoint facilities
remain the foundation.

## Bound workspace and safe worktree lifecycle

- Git MCP operations and local harness worktree, review, integration and state
  routes resolve the requested project against an exact durable local workspace
  binding. They capture the canonical repository root, fence rebinds during the
  operation and serialize cooperative writes using the Git common directory.
  The startup-root compatibility path is only for default when no binding
  exists. Multiple bindings make an omitted project ambiguous.
- Use a Git checkout root, not a nested directory whose containing repository is
  outside the selected binding. Workspace arguments to harness actions must
  resolve to the same bound root. A project can intentionally bind the same
  canonical Git repository as another project; competing claims then conflict.
- A worktree's lease is scoped to project, local owner, common directory and
  registered path. Dirty or untracked worktree content blocks automatic cleanup;
  there is no forced removal. Expiration is not permission to erase work.
- Legacy integration only reviews. An explicit local integration action needs
  the worktree ID, live lease epoch, worktree head, committed-diff digest,
  destination HEAD and review ID returned by the proposal. A changed HEAD,
  digest, lease, dirty source/destination or conflict refuses integration.
  The existing wire field `diff_sha256` is historically BLAKE3; this change
  deliberately does not change it. User-confirmed integration remains a local
  operation, not a remote auto-merge/push. A supplied independent verifier
  fingerprint is not by itself cryptographic proof a human reviewed the code.

## Local task ownership

A host can opt in with authenticated local control
`POST /v1/harness/task-ownership`. The host generates a fresh, uniformly random
32-byte secret, encodes it as 64 hex digits, and keeps it private. Do not send
capabilities through Board/chat, command arguments, logs or model context.
Only BLAKE3 digests are stored. The result lists no capability. The host, not
an untrusted model or peer message, should own the credential.

Example request shape (the token placeholder must be replaced locally):

```json
{
  "project_id": "my-project",
  "action": "claim",
  "token": "<host-generated private 32-byte hex capability>",
  "ttl_seconds": 3600,
  "session": {
    "conversation_id": "shared-chat-id",
    "team_run_id": "swarm-run-id",
    "task_id": "existing-accepted-task-id",
    "worktree_id": "existing-project-worktree-lease-id",
    "owned_paths": ["src/ui", "tests/ui.rs"]
  }
}
```

The task must already be accepted/active and assigned to the local node.
The conversation and team run identifiers distinguish local contenders; they
are opaque labels in this slice, not proof of conversation catalog membership.
Claim metadata includes the full local node signing identity, project, session,
task, branch, original base commit, lease epoch, claim generation and expiry.
Only one live claim can own an overlapping branch, worktree, or file/directory
scope in this repository. Case-only and ancestor/descendant conflicts are
conservatively treated as overlaps, including across projects sharing one
repository. Claims use a single durable SQLite transaction and compare the
exact capability and generation; retries do not duplicate ownership.

- `list` only needs the project and returns live claims belonging to it.
- `handoff` supplies the existing `claim_id`, `generation`, `previous_token`,
  a fresh private `token` and the next session metadata. It atomically settles
  the old generation while keeping the same live underlying worktree/branch;
  replaying the same request is idempotent. A stale capability cannot use the
  new generation.
- `release` supplies the exact `claim_id`, `generation` and `token`. It is
  idempotent and does not remove the worktree or commit/merge anything.
- Owner-scoped Git status/diff/commit add `project_id`, `task_claim_id`,
  `task_generation`, `task_capability`. Commit additionally requires the
  expected HEAD SHA and explicit owned paths. It validates existing staged
  paths, claimed paths, assignment, current worktree/branch/epoch and ancestry.
  Generic checkout mutations are blocked while an active claim owns the
  repository; settling a claim does not automatically integrate its branch.
- Project-local claim/handoff/release invalidations occur only after the
  transaction commits, with opaque claim IDs and no capability or chat
  content. The existing workflow worktree panel renders task ownership via
  harness state. Expiry is evaluated on query; no new polling subsystem.

This is an opt-in **cooperative local fence**, not an OS sandbox, distributed
lock, or proof of identity of the human review approver. Direct processes
running Git/editing files outside PeerPact, independent node stores sharing
the same filesystem, and remote task reassignment can race local state. The
host must isolate worktrees and manage its local control authority. The
existing local control token must not be granted to untrusted remote agents.
A task capability narrows supported owner operations; it cannot revoke someone
who already holds full local Git or daemon authority.

## Team workflow and remaining gates

Recommended professional workflow uses existing tasks/workflows as a DAG:
decompose into disjoint owned paths; allocate one branch/worktree per writer;
hand off the exact base and resulting commit with evidence; run focused tests
and reuse results only for the same commit/toolchain/configuration; independently
review the diff and re-test the integrated commit. Never omit tests because
they are costly, and never let a worker's own pass claim bypass review. CI
continues as the repository's existing CI, not a new service.

The present slice leaves distributed ownership reconciliation across independent
stores, catalog binding of session IDs, provider-side capability brokering,
checkpoint/saga routes' complete project isolation, signed reviewer evidence,
automatic lease renewal across long sessions, local Windows runtime validation,
cross-machine trustworthy review, and CI evidence caching as separate follow-up
gates. Existing checkpoint capture/reconcile routes are not newly claimed to
be multi-project safe. No main/release, remote push, CI jobs, model usage,
automatic merge, privileged agent execution or user repository changes are
part of these synthetic tests.
