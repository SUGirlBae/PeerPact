# Explicit recipient-bound pairing v2 (GUI/CLI/MCP)

This is an opt-in **new peer only** workflow. Both daemons must run a build
supporting v2. It does not repair or migrate already-pinned peers, rotate keys,
drain old queues, change permissions, or enable automatic AI execution. The new GUI pairing panel requires the daemon capability; older nodes
show v2 as unsupported. Legacy Quick Connect remains available and uses v1.
Legacy cards and their signatures are unchanged.

The opener creates a short-lived single-use signed opening. The responder
explicitly grants a local role to that opener and returns a reply signed over
the exact opening and both public identities, project and salts. The opener
explicitly grants the responder a local role and imports the reply addressed
to its own exact unspent opening. Neither side needs to send a bootstrap Hello
or guess which old salt was intended.

## GUI: New peer pairing v2 (recommended)

In PeerPact Quick Connect, open the **New peer pairing v2** panel on both
upgraded nodes. Confirm the same project and reachable relay/direct route.
The panel is enabled only when the daemon reports v2 support.

1. On B, create a fresh v2 invitation; privately copy the complete JSON to A.
2. On A, paste that invitation, compare the full signing key and other
   identity details against the agreed out-of-band source, explicitly select
   the local role (default observer), confirm consent and generate a reply.
3. On B, paste the complete reply, separately confirm A's full signing key,
   project and local role, and import. Roles are granted locally by each
   machine, not by an incoming card.
4. Send a targeted Board post in each direction and verify the received
   entries. A local pin alone is not evidence that another node is online.

Do not use this panel to repair existing/revoked sessions; it deliberately
refuses them. Legacy card input is not accepted by the v2 panel and vice
versa.

## Commands

Start normal PeerPact daemons on both nodes first. Supply their correct
`--data-dir` and `--mcp-port` when not using defaults. Choose one project and
the public relay URL or reachable peer endpoint for each node. These examples
use `jq` only to extract the public card content from the normal CLI envelope.

On B (opener):

```sh
peerpact-node --json auth bound-open --project-id team-lab \
  --relay-url 'https://your-approved-relay.example' | jq -er '.data.content' > opening.json
```

Transfer the complete `opening.json` to A privately (it contains only public
identity/endpoint material, not private credentials). On A (responder), after
verifying B's identity via the agreed out-of-band channel:

```sh
peerpact-node --json auth bound-reply --project-id team-lab \
  --role collaborator --relay-url 'https://your-approved-relay.example' \
  --in opening.json | jq -er '.data.content' > reply.json
```

Transfer the complete `reply.json` back to B. After verifying A's identity,
on B:

```sh
peerpact-node --json auth bound-import --project-id team-lab \
  --role collaborator --in reply.json
```

Use `--endpoint host:port` instead of, or alongside, an explicit relay URL
when the direct network is reachable. Use `--ttl-secs 600` or a shorter 1–600
second TTL on opening/reply. Do not unwrap the nested cards or share one
opening for multiple peers. For every new peer choose a fresh opening.
A can then send a targeted Board post first; verify the actual received Board
entry and a correlated reverse post/probe before treating the peer as online.
The A-side reply establishes its local membership even before B imports it;
"pinned" is not a transport receipt.

Windows PowerShell can store/extract the card without jq and without UTF-8 BOM:
```powershell
$result = peerpact-node --json auth bound-open --project-id team-lab | ConvertFrom-Json
if (-not $result.ok) { throw "Opening failed" }
[IO.File]::WriteAllText((Join-Path (Get-Location) 'opening.json'), $result.data.content, [Text.UTF8Encoding]::new($false))
```

## MCP tool surface

No new tool names or model calls required.

- `peerpact_auth_export` with `format: "json", bound_mode: "open", project_id`,
  optional `relay_url, endpoint, display_name, ttl_secs`.
- `peerpact_auth_export` with `format: "json", bound_mode: "reply", project_id,
  bound_opening: "<complete opening JSON>", role` and optional route options.
- `peerpact_auth_import` with `bound_mode: "reply", project_id,
  content: "<complete reply JSON>", role`.

Do not mix bound operations with roster, bulk arrays, legacy formats,
automated Hello or automatic pairing. A reply only works for the exact
locally issued and unconsumed opening; exact retries within its validity
window preserve the original session/counters and return the original reply.

## Safety and migration

The v2 wrappers use separate signing and session-derivation domains; the
nested v1 public cards are not emitted as standalone legacy pairing cards.
The one-time opening record, transcript, membership, routes, session and
audit are persisted transactionally as applicable; only then is memory
activated under the per-peer mutation lock. The responder's returned signed
reply is stored for exact retries. Existing/revoked peers and stale routes,
legacy auth history, sessions or any prior outbox row refuse this operation.
This protects existing sessions and queued traffic; use established
authenticated rekey tooling separately, not a new opening to reset state.
No database schema migration is needed, as the new additive records use the
existing local key/value table. Existing replicas receive no automatic change.

If the responder never receives confirmation from the opener, its local
membership may remain pinned but offline. Do not reuse the opening with a
different responder or attempt to overwrite the peer automatically; explicit
operator reconciliation/rekey is a follow-up concern. If the daemon fails
after the atomic commit, normal daemon restart restores the committed session;
repeating the exact still-valid operation is safe. Expired openings cannot
establish or re-establish a session. Existing v1 GUI/import must not downgrade
a bound v2 peer.

## Verification scope

Linux local-daemon and in-process relay tests cover actual Board delivery in
both directions, strict parsing, rollback, restart, single-use concurrency,
multi-peer separation and legacy compatibility. UI tests cover the explicit
identity/project/role confirmation and two local daemons. This is not a claim
of completed Windows/macOS runtime testing or a completely green CI workflow.

One unchanged parent test still fails locally: `HTTP callers do not leak the
control bearer to a remote destination` in
`plugin/scripts/plugin-hardening.test.mjs`. Running
`node --test --test-name-pattern='HTTP callers do not leak the control bearer' plugin/scripts/plugin-hardening.test.mjs`
on exact parent `a6ef9f1ebdbd5a4628de6ae8ac50e5f57335c8a5` reproduced the
same `Error: timeout` at `plugin/scripts/wait-event.mjs:430:22` as the UI
candidate. The existing test has not been weakened or excluded; the timeout
means that particular negative credential-leak assertion remains unverified
in this environment.
