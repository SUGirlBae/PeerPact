# Direct-mention wake: opt-in design and non-activated policy prototype

Status: isolated prototype. **Nothing is wired to the existing events API,
startup script, hooks, CLI, provider bridge or runtime.** The Node tests use
mock dispatch only. This is not an automatic agent executor or a claim of host
resume support. Do not enable the old broad coldstart daemon as an approximation.

## Why a different event is required

The current Event ring is not a durable message ledger and carries short author
fingerprint and resolved mentions rather than the authenticated full identity,
original target, unique Board message ID and signature provenance.
`extract_and_resolve_mentions` in the node's tools expands role, alias, tag and
group mentions. Filtering that presentation array cannot establish a direct
mention. A Board post is not authority and a resolved match is not authentication.
The existing coldstart daemon also accepts other high-priority event kinds and
has its own opt-out and limiter. The existing wait-event hooks are for an
already-running session and do not establish genuine host idleness.

## Server projection (required next phase)

* Default passive: ordinary Board posts and all role/tag/channel/group, @all,
  short fingerprint, display-name and alias mentions must never wake a model.
* An explicit direct recipient should be selected from verified project roster
  entries in the UI. For the first protocol, require the **first raw token** of
  the original authenticated Board text to be exactly @ plus the recipient's
  64-character lowercase public signing-key hex, delimited by whitespace/end.
  Never derive this from the normalized/resolved mentions array, quotation,
  forwarded text or display label. A later signed structured wake-target field
  would remove ambiguity and should be preferred after version negotiation.
* Capture the sender full signing/static identity at the successful inbound
  frame open and authorization boundary (signature, pinned sender, intended
  recipient, project role). Do not reconstruct it from a short fingerprint
  later. Confirm the recipient is local, exact project, current pinned sender
  and either collaborator or owner. Don't elevate an observer. This grants no
  execution permission.
* Insert a private local wake-candidate row in the same SQLite transaction as
  the first successful inbound Board message insertion in peer/sync. Duplicates,
  replays, locally authored messages, unauthorized project/recipient, failed
  authentication and ordinary posts yield no row. Use a DB-assigned durable
  monotonically increasing projection sequence and unique key (project,
  authenticated full sender identity, message ID). Store a fixed versioned
  schema: source marker, sequence, exact opaque message ID, project, kind,
  full sender and recipient identities, role, exact direct target, receive
  timestamp, digest of authenticated frame. No message prose or secret.
* Serve that projection only over authenticated local daemon transport to
  the local authorized dispatcher, with project/cursor scoping, ordered
  catch-up, long poll/event hint, and durable replay after process restart.
  A marker claiming “authenticated” in arbitrary JSON is NOT a security
  mechanism: only this daemon boundary provides provenance. Do not accept
  an MCP caller-supplied projection, broadcast raw events, forwarded wake or
  peer-provided local grant. Revalidate current trust/pin/role/session revision
  and local grant immediately before dispatch, atomically where practical.
* Consumer persists cursor and decisions atomically in protected instance
  state before ack; only after persisted enqueue, dedup or explicit rejection.
  Queue full means no ack or advance; pause until capacity. Projection
  uniqueness and ordered cursor remain authoritative across reconnects and
  bounded terminal history pruning. Use an OS-lock per instance, mode 0600
  file + atomic rename/fsync (Windows equivalent ACL/flush/replace), not an
  unprotected public file or process-memory-only limiter. A crash after
  dispatch reservation leaves an uncertain outcome, no automatic retry.
  An explicit local operator can inspect the durable Board and decide.

## Local consent and prototype

A local human grants a named, expiring, project-specific read-only scope,
local full key pair and allowlist of exact remote full key pairs; no wildcard,
provider address or credential in source. Grant and cursor states are
local-only and not transferable through PeerPact. Revocation/kill switches
must take effect before any host call. Scope permits only reading allowed
Board entries and returning local review. No shell, filesystem edits, tool
invocations enabling side effects, agent spawn, sending externally, credentials
or approval changes merely because a peer said so. Broader work needs a new
local authorization. Host permissions and MCP tools must enforce this outside
the prompt, not rely on instructions alone.

The prototype in plugin/scripts/lib/direct-mention-wake.mjs validates candidate
shape and grant, persists a cursor/dedup/pending queue through injected atomic
storage, stops at 64 entries, batches at most eight, caps attempts two/hour
and six/day with a 60-second sender cooldown, denies known revoked pins, holds
unknown pins, requires explicit kill=false and known idle before dispatch, and
reserves the attempt durably before an injected adapter call. It reserves
again only when there is no unresolved prior attempt. A successful adapter
acceptance records acceptance, not completed task. Its fixed prompt and opaque
message IDs contain no peer prose. This prototype does not implement production
persistence, locking, trusted server projection, real host state or real adapter.
Do not connect a raw event stream to it or activate the pre-existing broad
coldstart/hook dispatch alongside a future strict direct profile.

## Host adapter path

The existing registry builds Codex `codex exec` and Antigravity `agy -p`
commands as new turns, with resume capability false; absence of its local
lease does not prove a desktop conversation is idle. Never infer idle from
absence of host RPC. Future integration should use supported, owner-bound
host interfaces and active-session queueing; select one verified recipient
instance, coalesce incoming mentions while busy and release only when genuinely
idle. Unknown host state is passive. No model polling.

* Codex: [official non-interactive mode](https://developers.openai.com/codex/noninteractive/)
  can run a **new** explicitly authorized headless task;
  [official app-server](https://developers.openai.com/codex/app-server/) describes
  persistent threads with thread/resume and turn/start, but only for an owned,
  authorized local app-server session. Do not assume this can resume a running
  desktop session, use a public unauthenticated socket, or override default
  sandbox/approval restrictions. MCP permissions require separate enforcement.
* Antigravity: [official CLI headless mode](https://antigravity.google/docs/cli/headless/)
  and [CLI reference](https://antigravity.google/docs/cli/reference/) document
  `agy -p` and explicit conversation ID; avoid last-workspace auto-selection,
  auto/accept-edits modes and undocumented conversation-service RPC. The
  installed versions and permission behavior must be verified before enabling
  any host adapter.

## Acceptance before activation

1. Existing direct profile stays OFF and ordinary Board delivery still works.
2. Two real signed nodes: direct target -> one durable projection; ordinary,
   broadcast, role/tag/alias, quoted/forwarded, local-self, wrong project and
   observer attempts -> zero. Pin/static key changes, signature mismatch, short
   fingerprint collision and revoked member cannot authorize wake.
3. Duplicate frame/message after reconnect -> one projection; ring overflow,
   restart and offline client -> ordered catch-up without loss. Full queue does
   not advance cursor. Test local persistence fsync/atomicity and OS-lock
   contention on Linux, Windows and macOS.
4. Mock adapter: busy/unknown/kill/expiry -> no call; two accepted direct messages
   coalesce; run budget persists over restart; revocation between enqueue and
   dispatch holds/denies; invalid state and failed storage fail closed; ambiguous
   result -> no replay. Test active-session lease race before real integration.
5. Validate adapter capability and effective sandbox/tool scope with mock or
   dry-run. One explicitly authorized, read-only headless pilot only after user
   consent and real two-node projection evidence. No general model calls, swarm
   or automatic arbitrary commands. Offline delivery stays parked, not lost.

## Implemented isolated projection (schema v5, experimental)

This branch implements the server side above. Enable on the **receiving**
test node with `PEERPACT_DIRECT_WAKE_ENABLED=1`; it is disabled by default.
A locally authenticated control client must install a unique, expiring grant
through `POST /v1/wake/grant` (schema 1, grantId, projectId, sessionId,
local and senders exact signingKey/staticKey objects, scope
`board-read-only`, expiresAtMs no more than 24 hours). Do not share the
control token or bind management publicly. Only an explicit targeted Board
post with `to: <recipient fingerprint>` and
`wake_target: "@<recipient full signing key>"` is eligible. CLI:
`message --project-id <project> send --to <fp> --wake-target @<full signing key> --text <notice>`.
Plain text mentions, ordinary Board posts and broad mentions cannot create a
projection. Full recipient keys, nonce and authenticated sender are bound to
the sealed frame. Current exact pinned collaborator/owner plus validated
historical v2 pairing record are required; legacy pairs and observers don't
authorize wakes.

Board row and projection are committed in one SQLite transaction. Private
control endpoints are /v1/wake/next (GET grantId, sessionId, after, waitMs
bounded to 240000; notification + durable cursor), /v1/wake/claim (POST
grantId, sessionId, projectionSeq), /v1/wake/settle (POST same IDs plus
claimNonce/status), and /v1/wake/revoke (POST grantId/sessionId). Claim checks
the current grant, live exact pair, role, kill switch and exclusive in-flight
reservation per session. A reserved row cannot be retried, even after crash;
operator resolution is required. Receipt `accepted` means local dispatch
transport acceptance only, not task success. The local host must still hold
an actual exclusive idle scope lease and recheck authority before dispatch.
Do not run legacy broad coldstart listeners as a substitute for this policy.

Migration 5 is additive (new local-only grant/projection tables, existing
migration checksums untouched). Old readers that reject newer migration
ledgers will not open an upgraded DB; test on a fresh isolated DB first.
No GUI wiring, provider setup, automatically launched adapter, external
actions or real model call is included. The mock-only optional Rust test
`PEERPACT_TRUSTED_WAKE_MOCK_TEST=1 cargo test -p peerpact-node --lib
actual_two_node_board_commits_one_projection_and_claim` forwards the actual
projection to the local JS mock; it does not prove a live provider's
permissions or desktop-session wake. The current durable claim API reserves
one projection per session; a future host integration must not dispatch the
prototype queue's multi-message batches without a corresponding atomic
batch claim (or single-event dispatch).
