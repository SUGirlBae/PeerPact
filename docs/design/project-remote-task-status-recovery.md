# Remote task status — recovered experimental implementation

The original local-only task status commit was lost when the cloud checkout was
reprovisioned. This recovered implementation is newly written against the
published scoped checkpoint/saga commit 651b3b6. It is **not the lost exact
tree**, and earlier test counts/latency do not verify this recovered tree.
This branch is an experimental implementation and is not a release. The
initial recovered source was preserved on the separate WIP branch; the
implementation and test evidence here concern this tree only.

The feature uses existing local task claims, authenticated bound-v2 peer pins,
existing encrypted Telemetry/outbox and project UI events. Signatures cover
project, logical repo alias, full owner identity, durable revision and opaque
ownership metadata. Receiver checks explicit exact peer policy; duplicate or
lower revisions cannot refresh the original receive time. Task release and
handoff replace the complete current ownership snapshot. The local HTTP
task transitions kick an existing coalesced outbox pass without model calls.

Policy is disabled by default. POST /v1/harness/task-status/policy is local
control only. It specifies project_id, repo_alias, share_task_status,
share_branch_metadata, share_file_metadata, accept_branch_metadata,
accept_file_metadata, require_clear_remote_status, share_with and accept_from
(exact full PublicIdentity objects). The author binding is private and
generated from the exact canonical local checkout/common-dir. Rebinding
requires explicit reauthorization. A receive-only status observer may have
no matching local checkout. Optional branch and relative file disclosure
requires explicit sender permission and upgraded receiver permission.
Legacy capability negotiation is not implemented; authorize richer metadata
only for known upgraded peers. No native session identifiers, absolute
workspace paths, prompts, claim secrets, code or diffs are sent.

Advisory fan-out is explicitly bounded to 64 identities. Strict freshness
coordination is limited to six mutually opting participants; additional
advisory recipients may observe. Real changes are immediate outbox work;
idle advisory refresh is sparse (10 minutes), with strict freshness
120 seconds and 45–72 second refresh. This avoids excessive idle traffic
against the existing project rate limits (50 advisory reporters ≈300 idle
reports/hour per receiver, and 50 advisory recipients ≈300/hour per sender). No 50-node network throughput or WAN latency is verified.
Project UI shows unknown, stale, withdrawal, observed conflict and
observed-clear-not-exclusive. The bounded conflict preview cannot prove
clear if truncated.

Strict opt-in requires current binding, fresh complete signed reports from
mutually coordinated peers and no remote overlapping task/branch/relative
paths before new ownership and task capability commit. Generic code writes
are refused and reviewed integration must see remote ownership settled.
Local worktree/session/capability/expected-HEAD checks remain authoritative.
P2P is not a global lock: races and partitioned claims can overlap. No remote
observation grants tool authority or triggers an agent. Already queued
ciphertext cannot be unsent on withdrawal; current upgraded receivers
recheck policy before persisting; sender must opt only into known upgraded
consenting peers. Server atomic coordinator grants are separate future work.

## Local test entry points and boundaries

* `cargo test --offline -p peerpact-node --lib task_status::tests` checks
  advisory/strict heartbeat arithmetic at 50/6 identities and rejects stale
  signed timestamps even with a new receive timestamp.
* `cargo test --offline -p peerpact-node --test project_team_scope` includes
  two independent real node/database identities, bound-v2 exchange and encrypted
  relay delivery. Withheld delivery permits independent overlapping claims; after
  delivery both report conflict, two UI event waiters receive the same committed
  invalidation, and the owner commit cannot alter HEAD or the index. Releasing
  the conflicting claim allows the commit; stale report state and withdrawal
  block coordinated mutation. New transport envelopes with identical signed
  revisions are ignored, modified signatures are rejected, and revoked membership
  hides the report. No wake/model call occurs.
* The UI is a read-only Workflow status card. Policy installation is via the
  local control HTTP endpoint; a public account-management wizard is not yet
  provided. Hash-derived handles are pseudonymous identifiers, not encrypted
  secrets: use non-sensitive random IDs for task/agent/session keys.
* Tests use a local encrypted relay fixture, not a public WAN or live 50-node
  test. No distributed exclusivity under partition or bypass prevention for a
  direct shell Git process is implied. Persist the node database alongside
  its identity to retain report revisions across rebuilds.

Integration with the full RC and independent network/platform verification
remain separate gates. No main merge, release or production update.
