# Linux integrated PP-WIN-04 gate — 2026-12-24

Exact source commit 7bbe64df96850e4728c48aff3d2acc0e88d058b1 (tree 8b24fad9d71d55f146d0e34dc251883385fbd264), clean local tree 139873e7ca53e2f8dc50ed7699718a277158e471. Linux x86_64. Locked/offline test run, exit 0.

```sh
cargo test --locked --offline -j1 -p peerpact-node --lib --test member_tags_and_graph --test git_collab --test two_node_e2e --test bound_auth --test m2_worktree_checkpoint_review --test project_team_scope --test realtime_control_ws --test tos_guard --test win_subprocess_git_cache -- --test-threads=1
```

| Suite | Passed | Failed | Seconds |
|---|---:|---:|---:|
| node lib | 422 | 0 | 303.37 |
| bound_auth | 12 | 0 | 11.87 |
| git_collab | 8 | 0 | 2.67 |
| m2_worktree_checkpoint_review | 22 | 0 | 3.68 |
| member_tags_and_graph | 16 | 0 | 18.83 |
| project_team_scope | 5 | 0 | 8.84 |
| realtime_control_ws | 8 | 0 | 2.57 |
| tos_guard | 11 | 0 | 1.29 |
| two_node_e2e (incl. artifact resume) | 4 | 0 | 72.40 |
| win_subprocess_git_cache (Linux static/cache regression) | 11 | 0 | 3.15 |
| **Total** | **519** | **0** | — |

No ignored tests in these suites. The previous-session exact committed retransmission and tampered replay negative are included. Linux tests do not prove native Windows or macOS. No real nodes or model execution. Release build is being run on exact source; no new binary or official RC manifest yet. Earlier c0f2e26e lab package proof remains separate. Native macOS runner run51588893173 job159449047555 cancelled with no steps, not a product test failure; earlier b1b0f456 native result remains older evidence.
