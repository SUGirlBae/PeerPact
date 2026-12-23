# Project-scoped checkpoints and local saga evidence (experimental follow-up)

This follow-up depends on the project Git scope and same-device ownership
fence. It reuses the existing private Git refs, scratch index, local domain
event journal, checkpoint projections, and local-device KV. No migration, new
database, remote execution, CI calls, provider credentials, or global Git
configuration changes are required.

## Exact checkout and scope

The local authenticated checkpoint and saga HTTP routes use the durable
project-to-canonical-workspace binding, same repository mutex, and full local
node signing identity. A scope digest also includes Git common directory,
actual checkout path/branch (detached HEAD identity if applicable), and optional
worktree ID, live lease epoch and original base. This is a local identity/
provenance fence, not a distributed lock or OS sandbox. A client supplies
`project_id` (required when bindings are ambiguous) and, if targeting a leased
worktree, both `worktree_id` and `lease_epoch`. `workspace` is only a check
against the existing project binding, never permission to access another path.

Writes require the existing harness mutation policy. An active task claim
on the selected worktree additionally requires exact `task_claim_id`,
`task_generation` and `task_capability` (private locally generated host
capability; not Board content, URLs, model context or diagnostic logs). A
task handoff transfers access to the same live worktree; a renewed lease
epoch is a new provenance scope and old checkpoint/saga refs are not silently
adopted. Existing unscoped checkpoint/saga IDs remain on disk for explicit
manual recovery; this API does not guess their project or lease.

## Checkpoints

- `POST /v1/harness/checkpoints/capture`: `scope_id` is a local label, not
  a raw Git ref. It is hashed below the checkout namespace. The same
  label/thread/ordinal in two projects, even sharing a Git repo, generates
  distinct opaque IDs. Existing `phase` baseline/final/manual and optional
  positive `ordinal` remain supported. Duplicate ordinal or concurrent
  duplicate durable event is refused. Git private ref is created once with
  a compare-and-set after the durable event commits, never overwritten.
- The real index state is compared using stage/object entries, not just file
  names. Dirty content is captured using a scratch index; explicit paths are
  literal Git paths and nested registered worktrees are not added from a
  parent checkout. Existing secret/internal/symlink exclusions still apply.
- `GET /v1/harness/checkpoints`: exact selected checkout provenance, default
  page 1 of 32 (max 64); returns `page`, `page_size`, `has_more`. The
  existing harness state displays a bounded preview (latest 32 scoped records).
- `POST /v1/harness/checkpoints/reconcile`: only the chosen exact namespace,
  requires the durable local capture event and matching actual private ref
  OID for readiness. Orphan, tampered or missing proof is degraded and
  not eligible for restore; no automatic migration/adoption/deletion.
- `GET /v1/harness/checkpoints/diff`: `from`/`to` each must be `HEAD`,
  an exact scoped checkpoint ID or exact private checkpoint ref with
  matching durable capture event. It resolves/fixes the actual commit OIDs
  before diff, disallows arbitrary foreign/legacy ref expressions, retains
  pagination. Ordinary arbitrary Git branch diff remains available through
  the project-bound Git diff tool.
- `POST /v1/harness/checkpoints/restore`: requires
  `materialize_temp: true` and the exact checkpoint ID with current matching
  scope, capture metadata, phase, and ref/commit proof. The ref is rechecked
  immediately before Git materializes the frozen OID in a new detached review
  checkout beneath the selected checkout's `.peerpact` directory.
  A symlink/noncanonical restore parent or existing destination is refused.
  There is no reset, clean, in-place rewind, auto-apply or forced replacement.

## Saga

The three local saga routes record **local evidence only**. The same
idempotency key in two project/checkout scopes names different records.

- Prepare (`POST /v1/harness/saga/commit`) requires the current branch,
  actual HEAD and an explicit `idempotency_key`. It records a scoped ID
  and is idempotent without overwriting the prior state.
- Advance (`POST /v1/harness/saga/advance`) requires that scoped ID and the
  current same checkout/lease/branch and original HEAD lineage. `branch`
  records only the actual prepared branch/HEAD. `commit` requires a
  new actual current commit descending from the prepared base.
- Unsupported or missing state/ID is refused, rather than creating a phantom
  saga. Push and PR confirmation are specifically refused until trusted
  provider evidence is integrated. The existing local HTTP route cannot
  claim remote push/PR from caller-supplied strings.
- `fail`, `compensate`, `rollback` record local metadata only; they never
  perform Git reset, worktree deletion, remote operations, or code changes.
- Status (`GET /v1/harness/saga/status`) requires the same exact scope and
  original base lineage; stale/rebound/legacy/unknown IDs do not resolve.

These are opt-in local cooperative gates. The host still manages local full
control authority, direct Git processes and trusted reviewers. No remote
task reassignment can forcibly cancel a Git subprocess already executing;
cross-device ownership, authenticated provider receipts, and any approved
legacy data migration remain separate integration work. Existing low-level
checkpoint APIs remain available for trusted local library callers and
regression fixtures; the HTTP boundary is deliberately stricter. Windows
and macOS path/runtime validation still needs actual device acceptance.
