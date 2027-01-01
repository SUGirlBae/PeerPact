# PeerPact 3-Host Cross-Host Verification Evidence (`1ad7fbd6`)

- **Candidate Commit:** `1ad7fbd6005c65ae7a48a8b1db12fbaa615fdf39` (tree `691bc010d9543df7dace88e520889373276cc2e9`)
- **CI 5-OS Run:** `53080061000` (attempt 2, `23/23` `success`)
- **Canonical Artifact:** `18378490153` (`peerpact-linux-x86_64-release`)
- **Canonical `peerpact-node` SHA-256:** `576fcfc73129ae0dfb13a6c081b71d68276b894426fe2d84aad09e1438d791b9`
- **Canonical `peerpact-relay` SHA-256:** `b953ede7791375105b40de4bd4b00d80bd05d566d0041fb1de211b4c61392e36`
- **Model Invoked:** `false`
- **Public Listeners:** `false` (private L3 TUN overlay over pinned SSH; loopback-bound relay bridged over overlay)
- **Distinct Hosts Verified:** `3` distinct `boot_id`, `machine-id`, and SSH hostkeys (salted SHA-256 only; raw host identifiers omitted)
- **Teardown Verified All 3 Hosts:** `true` (all lab processes stopped, overlay interface removed, lab directory deleted; unrelated pre-existing Host C process untouched)

## Gates (`status: PASS`)
- `G1_XH`: `PASS` (`g1_xh.json`)
- `G1_XH_REPLY_CORRELATION`: `PASS` (`g1_xh_reply_correlation.json` — live and post-restart `P2->P1` `ref_seq`, SQL self-join parent `msg_id`, `project_id` column, and inherited `thread_id`)
- `G2_MESH_3VM`: `PASS` (`g2_mesh.json`)
- `G3_RECOVERY`: `PASS` (`g3_recovery.json`)
- `G6_GRAPH_MEMBERSHIP`: `PASS` (`g6_graph_membership.json`)
- `G7_GIT_TEAM`: `PASS` (`g7_git_team.json`)

## Scope Boundary
This QA-only bundle verifies cross-host behavior on `1ad7fbd6` and does not approve release (`release_approved = false`). Independent `W6-G8` Full 2 GiB endurance, `#11`/`QA05`, `#10`/`W5-#10`, and `S1`/`S3-G9`/Workflow-A are tracked separately on Issue `#12`.
