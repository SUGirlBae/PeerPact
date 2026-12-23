# Swarm-like wake experiment (not activated)

Antigravity documents native swarm workers waiting without model token
consumption until a direct mention and subagents automatically resuming their
own context. A PeerPact sidecar cannot assume it has that internal capability.

Supported routes:

- [Swarm](https://antigravity.google/docs/swarm/?tab=cli) and [subagents](https://antigravity.google/docs/subagents/):
  built-in runtime provides internal idle-to-running transitions. No external
  bridge API for arbitrary desktop swarm workers was established.
- [SDK lifecycle](https://antigravity.google/docs/sdk/lifecycle/):
  an application owning `async with Agent(config)` may register a custom async
  trigger awaiting a queue and use `await ctx.send(notice)`. This is a
  notification to its own active SDK connection, not proof of a completed turn.
  The SDK cancels triggers on context exit; unexpected trigger exceptions stop
  that trigger. Application code can persist its own context with
  [save_dir, conversation_id and RESUME](https://antigravity.google/docs/sdk/sessions/).
- [Antigravity ACP](https://antigravity.google/docs/ide/extensions/acp/) supports
  protocol version 1 and CLI/ACP persisted sessions, but expressly excludes
  conversations saved by the Antigravity App or its IDE. An existing desktop
  conversation must not be attached by guessing a session ID. For an owned
  ACP conversation the [protocol](https://agentclientprotocol.com/protocol/v1/overview)
  provides `session/prompt` and a response stop reason. A transport stop reason
  is not acceptance of the underlying task.

This isolated prototype adds an injected adapter and bounded wait loop, OFF
unless enabled explicitly. It requires an exact locally owned ACP session, a
trusted host acquire-and-enforce idle/read-only lease, and a local grant,
kill switch, pin and policy recheck within that lease. The test adapter calls
only a fake ACP transport, with fixed review notice and opaque message IDs
(no peer prose, no shell, no actual model request). The wait source must both
authenticate the daemon's durable projection and honor abort; it wakes on
projection, true host-idle or budget-ready notification, not model polling.
It ACKs only already-durable enqueue decisions. Full queue does not consume
unacknowledged projection. A model transport cannot be automatically retried
when its result is ambiguous.

The source, host lease, sandbox/tool scope, timeout/cancellation of active
ACP turns, recovery, real persistence and stable process supervision remain
unimplemented integration requirements. In particular, a mock lease boolean
does not enforce actual permissions. The loop's deadline only bounds a
cooperative event reader; a real host adapter must enforce its own bounded
turn timeout and cancellation within the exclusive lease. Unsupported,
unavailable or unknown host stays passive.

Run the mock policy+adapter tests:

```sh
node --test plugin/scripts/direct-mention-wake.test.mjs plugin/scripts/owned-acp-wake.test.mjs
```

No network, credentials, model calls, installation, provider-specific address,
or startup activation are involved in the tests.

The experimental schema-v5 local projection is now implemented separately in
the trusted-wake branch. The opt-in actual two-node Rust test can pass one
committed verified projection to the JS mock adapter. No production host
reader, model transport or actual permission enforcement is installed;
read/claim/settle integration must still be implemented with a genuine owned
host idle lease. See direct-mention-wake.md for the private local API.

## Single-item authenticated ACP child bridge (experimental)

The local `plugin/scripts/lib/owned-acp-single-wake.mjs` now implements the
missing single-item path. It is not wired to plugin startup. A trusted local
caller establishes a new ACP v1 session over newline-delimited JSON-RPC stdio,
following [initialization](https://agentclientprotocol.com/protocol/v1/initialization),
[session setup](https://agentclientprotocol.com/protocol/v1/session-setup),
[prompt turn](https://agentclientprotocol.com/protocol/v1/prompt-turn) and
[tool calls](https://agentclientprotocol.com/protocol/v1/tool-calls). No
authentication flow, session discovery, loading or desktop attach is performed.
No MCP servers, client filesystem, terminal, permission approvals or raw
Board contents are sent. An unexpected client/tool request cancels/denies
and terminates the owned child. Provider text is not logged or forwarded.

The launcher must be independently verified by trusted local host code before
and after startup and before a prompt. ACP advertised client capabilities are
not proof that a provider cannot run its own internal tools. **There is no
real provider launcher registered here**; the included fixed mock launcher
only demonstrates the protocol and cannot attest an arbitrary provider. A
real host must enforce the exact executable, immutable configuration,
non-secret isolated workspace, no-tools policy, permitted inference-only
network access, and termination of the whole owned job. The verification
callback is an integration trust boundary, not an assertion that the generic
bridge enforces an operating system sandbox. If this proof or existing
legitimate auth is missing, do not launch or prompt. No real model request
should be made without separate user authorization.

Once the caller owns the actual ACP session ID, a local human installs the
session-bound grant. Each explicitly triggered invocation acquires that
session's exclusive idle lease, performs one durable authenticated local
`/next` wait (no model calls), selects the oldest pending projection and
`/claim`s it once. `/check` (POST grantId/sessionId/projectionSeq/claimNonce)
revalidates the reserved row, live full pinned identity/role, grant and kill
switch immediately before dispatch. An active turn checks authority every
500 ms; denial or transport failure cancels/terminates that child. No periodic
model calls, idle polling or automatic retries are used. The prompt is fixed
and contains only opaque project/message IDs. A single `/settle` attempts to
record accepted, denied or uncertain. A failed or lost receipt leaves a
durable reservation and closes the child; operator resolution is required.
A cross-process HTTP check cannot be perfectly atomic with writing bytes to
the provider; revocation after final check but before dispatch, or before
the provider observes cancellation, is a small inherent race. A model turn
already started cannot be undone. This bridge does not authorize any tool
or external action, and a returned "end_turn" is not task acceptance.

The bounded bridge handles exactly one projection per explicit invocation;
the earlier coalescing queue is not used. A future host scheduler must respect
local budget/cooldown, trigger the next lease only when appropriate, and never
launch an indefinite polling task. This branch creates only a new host-owned
ACP session, not a resumed App/IDE conversation. It does not implement a
provider identity or login.

Tests:
```sh
node --test plugin/scripts/owned-acp-single-wake.test.mjs
PEERPACT_TRUSTED_WAKE_MOCK_TEST=1 cargo test -p peerpact-node --lib direct_wake::tests
```
The second command sends actual sealed Board frames between two fresh
bound-v2 nodes, receives two committed projections, and uses an authenticated
loopback daemon router plus a real mock ACP child process to settle one. No
provider login or model call. These tests are not proof of an actual
Antigravity/other provider no-tool sandbox.
