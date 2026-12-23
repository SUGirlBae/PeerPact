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
