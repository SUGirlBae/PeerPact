# RC private repair / recipient evidence integration candidate

**Source-only experimental candidate, not an approved RC or deployment.**
No integration compiler or runtime test was run as part of preparing this
checkout. The exact source inputs have separate test evidence; this merged
source still requires its own Linux and native-platform gates.

## Provenance

Base source: `1e5ba794728e5b81f56802d14ac4eb9ecfdbec09`
(PP-WIN-02 + settled probe watermark; source tree
`adedcc18a7804b0ff8353c8d28572cc2db48e22f`). The historical common ancestor
for the private repair/receipt branches is `a57bcd4`.

| Exact donor | Delta |
| --- | --- |
| `98e18154a3d67eef295d17b4b1c94a69311a31f3` | Entire `a57bcd4..98e18154` donor delta, including protected terminal crypto, private journal, independent Unix stage vault and test fixtures. Includes terminal donor `713e330`. |
| `908ee2e3dc31ab8fc8614a1eb12ce012799d6ce1` | Only the exact 375 added test lines from `713e330..908ee2e` appended after vault tests. |
| `5db585dd76609741ef1dba1902177d730669097a` | Entire `a57bcd4..5db585dd` donor delta, including typed receipt primitives and test-only inbound capability/atomic persistence. |

One main CLI conflict was resolved by preserving current PP-WIN-02 code:
project-mode show remains read-only under the shared lifecycle lock; mode
mutation keeps its exclusive lock, the Windows 4-second / other-platform
500-ms stopped-daemon check, strict confirmation/CAS and existing validation.
Both branches read the repair-startup fence before their DB operations.
Route signing and ordinary startup similarly check the journal while
holding the local replica lock. The original Unix startup fence test is
extended to exercise both project-mode branches; the existing Windows
project-mode test remains enabled. No changes to Windows ACL / DPAPI
implementation, relay, or UI in this integration. Cargo.lock adds only
existing workspace dependencies chacha20poly1305 and zeroize to peerpact-node;
no dependency version changed. Rustfmt also normalizes the previously
unformatted test-only journal fixture.

## Explicit limitations

- Protected repair stages and private journal functions have no production
  permit constructor, control endpoint, wire operation, automatic activation,
  or authority to repair any live state. Unix vault only; Windows and all
  other non-Unix vault provisioning/loading explicitly fail closed. Existing
  Windows hosted renewal DPAPI is a different protection domain; it is not
  used for repair.
- Inbound Board recipient receipt staging is available only in
  `cfg(test)` using exact synthetic local capabilities. Ordinary product
  construction returns no capability; receipt issuance remains off.
  No egress/negotiation implementation is included here.
- No live node, key, project, account, old-pending row, worker or provider
  operation performed. No source push, publish, release or binary.
- Full candidate acceptance must verify compile and test the exact tree,
  including native Windows/macOS, complete Rust core/integration, Node
  adapter/wake, all current project-mode/ACL behavior and post-repair
  synthetic Board. Independently passed donor tests are not proof of this
  integrated source. No model execution in test-only wake gates.
- Actual two-way Shiro–Antigravity Internet transport, explicit repair
  consent/reconciliation, recipient-to-sender verified receipt egress and
  actual targeted AI wake remain unresolved or separately scoped.

## Proposed next isolated checks

Use one heavy Rust target at a time. Suggested targeted gates on this exact
source: `peerpact-crypto --lib`, `peerpact-store --lib repair_journal_fixture`,
`peerpact-node --lib bound_auth::repair_journal::tests`,
`peerpact-node --bin peerpact-node pinned_repair_journal_blocks_ordinary_cli`,
`peerpact-node --lib board_receipt::`, `direct_wake::`,
`graph_observation::`, then current full node lib and selected existing
transport/integration/CLI tests. Never promote this candidate on source-only
format, metadata or upstream test evidence alone.
