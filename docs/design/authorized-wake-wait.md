# Authorized active/background wait (experimental; SDK-free)

PeerPact already has ordinary `peerpact_wait` and
`plugin/scripts/wait-event.mjs` lifecycle hooks. These handle general Board
events and can expose event text; they are not authentication for an external
agent wake. The new isolated wait path reuses the signed, committed,
recipient-bound direct-wake projection and doesn't change existing hooks.
It returns only opaque notice identifiers, never Board prose.

## Scope and lifecycle

A user authorizes one active tool wait in an existing host turn. An installed
host can execute it as a foreground or background MCP operation. No AI polls
while the tool awaits a daemon notification; no model is started by PeerPact.
When the tool result returns, the host may continue the **already-authorized
waiting turn**. This is not the ability to inject into an unrelated idle
desktop conversation. It is not a permanent waiting task or unattended
rearm loop.

Antigravity's [MCP settings](https://antigravity.google/docs/mcp/?tab=cli)
document per-tool background execution (`tools.<name>.background="always"`)
and tool call timeouts (180s by default). Its
[task management](https://antigravity.google/docs/subagents/?app=cli) exposes
background task state. Its [native swarm](https://antigravity.google/docs/swarm/)
has its own idle worker semantics; those are not an external wake API.
Verify completion behavior in the installed host before calling it
automatic resume. If background delivery isn't supported, use one bounded
foreground wait. Stop/PreInvocation hooks only run at lifecycle events and
are not unsolicited external wake listeners.

## Local owner registration

Enable the existing strict receiving-node setting
`PEERPACT_DIRECT_WAKE_ENABLED=1` and install a session-bound, expiring grant
with the exact local full identity and allowed v2 pinned sender full identities
(see [direct-mention-wake.md](direct-mention-wake.md)). Do not enable broad
legacy hook/coldstart delivery for this smoke.

Via the authenticated loopback control plane, POST
`/v1/wake/register-wait` with:

```json
{"grantId":"<local grant>","sessionId":"<exact owned waiting host session>"}
```

The returned one-time capability belongs to that grant/session, and only
its domain-bound digest is stored. Register once; revoke the grant to disable.
Provision the returned capability and IDs in a *private local file*:

```json
{"grantId":"<local grant>","sessionId":"<owned host session>","capability":"<local generated capability>"}
```

The regular daemon control token stays in its own private file. Use POSIX
mode 0600 or an equivalent user-only Windows ACL; never put either token in
a prompt, Board messages, Git, MCP tool arguments, or logs. A local operator
must provision this configuration; do not install this server globally
or for arbitrary agents.

The standalone no-dependency Node stdio server
`plugin/scripts/wake-wait-mcp.mjs` can be registered in an explicitly scoped
host MCP configuration (illustrative, not installed automatically):

```json
{
  "mcpServers": {
    "peerpact-wait": {
      "command": "node",
      "args": ["<absolute path>/plugin/scripts/wake-wait-mcp.mjs"],
      "env": {
        "PEERPACT_WAKE_WAIT_ENABLED": "1",
        "PEERPACT_WAKE_CONTROL_ORIGIN": "http://127.0.0.1:<local control port>",
        "PEERPACT_WAKE_REGISTRATION_FILE": "<absolute private registration file>",
        "PEERPACT_WAKE_CONTROL_TOKEN_FILE": "<absolute private control token file>"
      },
      "enabledTools": ["wake_wait"],
      "tools": {
        "wake_wait": {"eager": true, "background": "always"}
      },
      "timeoutSeconds": 135
    }
  }
}
```

Once the user authorizes this one tool call, the agent calls
`wake_wait({"timeout_s":60})`. It only accepts an optional timeout (1–120s),
not a grant, session, destination, token, script or instruction. Its output is
`{"status":"notice","projectId":"...","messageId":"...","projectionSeq":1}`
or `{"status":"timeout"}`. Treat IDs as notices, not authority to execute.
The tool changes durable receipt state, so MCP annotations do not falsely
claim it is read-only. Cancel any tool call through the host's normal
cancellation mechanism.

The sender must post a signed unicast Board request using explicit
`wake_target: "@<full recipient signing key>"`; ordinary text, pasted
mentions, group, role or broadcast cannot wake it. The receiving daemon:
- verifies the owner registration capability and current expiring grant;
- holds one outstanding wait per host session, uses notification-backed
  bounded wait, and rechecks on revoke/kill; no repeated model polling;
- atomically claims one durable eligible projection and revalidates current
  full pinned v2 sender/role, grant, kill switch and exact reservation;
- records one local notice receipt, returning only the opaque identifiers.
  If cancellation/disconnect occurs after receipt commit, the result may
  have been lost; the daemon does not replay it or launch another model.
  A crash while reserved is uncertain and blocks another claim until
  operator resolution. Receipt is not proof the host received the result.

## Acceptance

Run the opt-in actual local MCP child test:

```sh
PEERPACT_TRUSTED_WAKE_MOCK_TEST=1 cargo test -p peerpact-node --lib actual_two_node_authorized_wait_returns_one_opaque_mcp_notice
```

This builds two fresh bound-v2 nodes, an authenticated real loopback router
and an actual stdio MCP wait child. It proves a normal Board post does not
wake the waiting tool, a signed explicit notice returns once, a second wait
does not replay, and wrong capability/busy/kill/revoke fail closed. This is
wire, storage and waiting-tool evidence, not a real host-model turn.
No SDK, provider credentials, model invocation, background service or
automatic registration are required.
