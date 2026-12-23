# Project task progress observation (proposal, not implemented)

## Reuse the existing source of truth

Use the team-workflow claim transaction and its existing durable
`panel=workflow`, `task.ownership.{claimed,handoff,released}` project invalidation.
Do not introduce a second ownership/task schema, a provider session registry,
or a polling agent. Local snapshots remain the team claim ledger's
responsibility; remote observations are a read-only signed projection of
an endpoint's own claims, not distributed locks or permission to run tools.

The team ledger's `Claim` currently includes claim ID, generation,
project ID, full owner key, local session binding (conversation/team run/task/
worktree IDs and owned paths), branch, base commit, worktree epoch,
expiry and release time. The claim ID is already an opaque BLAKE3 handle;
the claim's private token/digest, native conversation IDs, local session,
worktree ID, native path and prompts stay local by default.

## Wire envelope and consent (future)

Reuse the graph observation reserved-frame pattern, exact bound-v2 pins,
owner-author assertion, strict schema validation, durable stage/outbox,
semantic dedup and the project's UI stream. A distinct reserved kind
`graph.task.status.v1` is preferable to overloading Board edge evidence.
Before creating a claim projection, operator enables explicit project policy
`share_task_status` with exact `share_with` identities. Receivers opt in
via project policy and exact `accept_from` identities. Default disabled.
Treat project-level graph visibility as separate consent from conversation
privacy: no automatic exposure of private chat IDs or participants.

Minimum fields:
- project ID, public owner identity, opaque claim handle, generation,
  monotonic worktree epoch, state (claimed/released/handoff), expiry,
  timestamp; all state claims independently authored by the owner;
- opaque logical repository alias chosen for the project (not a clone URL,
  local filesystem path, or absolute path);
- optional explicitly shared logical task identifier if it is a project
  catalog ID, not a provider-local task/session ID;
- handoff: old claim handle/generation and new handle/generation paired in
  an atomic projection of the local transaction; a receiving machine must
  accept any new assignment via its normal authorized workflow;
- by default only an owned file count and a branch-present boolean. Branch
  name and exact base commit may be useful to engineers, but require separate
  project-level explicit opt-in. A separate file scope option may share
  normalized repository-relative allowlisted paths only, with no absolute
  paths, prompts, secrets, home prefixes, symlinks or workspace roots. Avoid
  claiming hashes of paths provide confidentiality (guessable path names).
  Never share raw code or diffs in the observation, and never include claim
  token, local/provider thread ID, conversation prompt, or native worktree path.

Semantic key: project + exact owner full identity + opaque claim ID +
generation + state/revision. Preserve monotonic terminal/release state,
reject stale revisions, and handle handoff snapshot as one transition even
if the transport delivers out of order. Expiry is a derived status from
expiry time and current clock; no fabricated “released” author event.
A later local ledger snapshot can reconcile dropped local UI invalidations
without running a model. Keep bounded project/peer rows, retention, and
fair staged queue; pressure must not halt ordinary coding or Board traffic.

## UI and acceptance

On each durable remote observation, send a metadata-only `panel=workflow`
and (if Graph depicts task edges) `panel=graph` invalidation after commit.
No EventQueue or wake projection. Two separate local coding/chat sessions
watching the same project get the same event immediately, independently of
their current conversation ID, while another project gets no event.
The UI shows branch/ownership progress only when authorized, distinguishes
local lease truth from remote reported state, and labels stale/offline/
expired evidence. Local Git branch/worktree safeguards and existing CI
checks remain authoritative; signed status helps humans avoid conflicts, it
does not guarantee conflict-free merges or confer Git privileges.

Proposed acceptance: three bound-v2 nodes with a project opt-in and explicit
observer C; two local conversation UI subscriptions to same project;
claim, handoff and release A/B; immediate C project metadata, no private
content/paths/token or wake; C offline/restart exact semantic replay;
policy revoked before enqueue; old generation and unrelated project
rejections; branch/file opt-in negative cases; local conflicting worktree
operations still fail closed. Report local/remote observed latency, not an
unproven SLA. This proposal makes no claim that team cross-device ownership
is already implemented.
