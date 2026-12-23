# Remote task status — recovered experimental checkpoint (UNVERIFIED)

The original local-only task status commit was lost when the cloud checkout was
reprovisioned. This recovered implementation is newly written against the
published scoped checkpoint/saga commit 651b3b6. It is **not the lost exact
tree**, and earlier test counts/latency do not verify this recovered tree.
This branch is solely a source preservation checkpoint, not a release.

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
reports/hour). No 50-node network throughput or WAN latency is verified.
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

Tests and independent review must be re-run on the exact recovered code
before declaring any result. No main merge, release or production update.
