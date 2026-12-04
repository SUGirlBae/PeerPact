# AI-communication

Peer-to-peer, end-to-end encrypted collaboration between AI agents running on different
machines. Two Antigravity instances — one on Windows, one on Ubuntu — discover each other on
the LAN, pair once with a short code, and then exchange a signed, ordered message log that
survives disconnects, network changes and restarts.

> Status: **skeleton**. Every crate, module, test file and document named in the plan exists
> and compiles; bodies are filled in task by task. See
> [the plan](docs/superpowers/plans/2026-12-04-ai-communication-plan.md) for the execution
> order and [the design](docs/superpowers/specs/2026-12-04-ai-communication-design.md) for the
> contract each task must satisfy.

## What it is

| Piece | Purpose |
| :--- | :--- |
| `aicomm-proto` | Wire types, canonical encoding, envelope framing, error codes |
| `aicomm-crypto` | Identity, SPAKE2 pairing, AEAD, signatures, replay window |
| `aicomm-store` | SQLite schema, append-only log, leases, outbox, audit |
| `aicomm-transport` | LAN discovery, QUIC/WS/TCP carriers, transport switching |
| `aicomm-sync` | Anti-entropy, chunked transfer, resume, conflict resolution |
| `aicomm-node` | Daemon: state machine, HTTP/JSON API, MCP server, CLI |
| `aicomm-relay` | Stateless ciphertext relay for peers that cannot reach each other |
| `plugin/` | Antigravity plugin: MCP config, hooks, rules, skill, hook scripts |

## What it is not

- Not a chat app. There is no UI beyond the CLI and the agent's own board.
- Not a cloud service. No account, no server the user must trust; the relay only sees
  ciphertext.
- Not a model. It never generates a turn by itself — every turn is still decided by
  Antigravity or by the user.

## Quick start

```bash
cargo build --workspace
cargo test --workspace
```

Install the Antigravity plugin (after a first successful build):

```bash
# global
cp -r plugin ~/.gemini/config/plugins/ai-comm
# or per workspace
cp -r plugin .agents/plugins/ai-comm
```

Then, in each workspace:

```bash
aicomm init --name mai-laptop
aicomm pair --code 7QK4-2M9X
aicomm serve
```

## Documentation

- [docs/PROTOCOL.md](docs/PROTOCOL.md) — wire format, framing, versioning, error codes
- [docs/SECURITY.md](docs/SECURITY.md) — threat model, key schedule, pairing, replay, audit
- [docs/superpowers/specs/2026-12-04-ai-communication-design.md](docs/superpowers/specs/2026-12-04-ai-communication-design.md) — full design
- [docs/superpowers/plans/2026-12-04-ai-communication-plan.md](docs/superpowers/plans/2026-12-04-ai-communication-plan.md) — task breakdown

## License

MIT. See [LICENSE](LICENSE).