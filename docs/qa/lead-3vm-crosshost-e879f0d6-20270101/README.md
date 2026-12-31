# Lead 3-VM Cross-Host Acceptance Evidence (`e879f0d6`)

- **Candidate:** `e879f0d67eaea43b6a7805cf29d82aac6fabd1fa` (tree `b4ecb5f581069cd296425c9ef6d7812ac61ca50c`)
- **CI 5-OS Run:** `52978620740` (attempt 2, `23/23` success)
- **Canonical Artifact:** `18336375010` (`peerpact-node` SHA-256 `ecf76a66404ea039a54e3f855400387226cf25ecbc562625861be72e7b7f3b01`, `peerpact-relay` SHA-256 `b953ede7791375105b40de4bd4b00d80bd05d566d0041fb1de211b4c61392e36`)
- **Topology:** 3 distinct Linux x86_64 hosts (`host_a`, `host_b`, `host_c`) attested via per-run salted SHA-256 digests over `(boot_id, machine-id, ssh_host_ed25519_key.pub)`, connected over a private L3 TUN switch over pinned SSH pipes (`public_listeners = false`, `model_invoked = false`).
- **Pre/Post Binary Integrity:** Verified identical canonical SHA-256 before and after the run on all 3 hosts (`node` on 3/3, `relay` on `host_c`).
- **Teardown:** Confirmed lab directory, overlay interface, and lab processes removed on all 3 hosts after completion (`teardown_verified_all_3_vms = true`).
- **Confidentiality:** No SSH usernames, gateway/provider hostnames, IPv4/overlay addresses, raw host keys, raw machine/boot IDs, credentials, or external model endpoints are included in this bundle.

## Gate Results (`5/5 PASS`)

| Gate | File | Result | Key Checks |
| --- | --- | --- | --- |
| `G1_XH` | `g1_xh.json` | `PASS` | Two-host `p2p-only` bound-v2 pairing, probes `200`, bidirectional exact-ID/author/project single-row delivery, restart zero-loss/zero-dup, non-zero overlay packet deltas (`17`/`16`). |
| `G2_MESH_3VM` | `g2_mesh.json` | `PASS` | 6/6 directed cross-host pairs (`200` probe + exact row), private A-B project isolated from `host_c` (`0` rows). |
| `G3_RECOVERY` | `g3_recovery.json` | `PASS` | `p2p-only` outage + sender restart (zero relay leak, recovers once), `server-only` durable relay restart with direct link blocked, `hybrid` direct -> relay -> total outage -> direct recovery. |
| `G6_GRAPH_MEMBERSHIP` | `g6_graph_membership.json` | `PASS` | 3-host observer `/v1/graph` HTTP `200` with zero body leak; cross-host active grant allowed, signed tombstone revoke (`expires_at_ms: null`) denied live and after restart. |
| `G7_GIT_TEAM` | `g7_git_team.json` | `PASS` | Local `file_leases` acquire/release lifecycle; 3-host task contract with distinct verifier (`host_c`) and assignee (`host_b`) self-verify refused (`consent_required`); live HTTP `peerpact_git_sync` push/inbox staging (`1` frame, `1` staged patch, metadata recorded) with dirty receiver `HEAD` and working tree untouched. |

## Supplement: `G1_XH` `P2 -> P1` Reply Parent-Correlation (`g1_xh_reply_correlation.json`)

Added on top of `11c76d09caea9a6a075bc46c2cc268c86bf0f30d` (all 6 original JSON files remain byte-identical) to explicitly close the `P2 -> P1` `parent-correlation` and reply `project_id` assertion gap identified during independent cross-review:

- **2 distinct hosts (`host_a`, `host_b`):** fresh salted `(boot_id, machine-id, ssh_host_ed25519_key.pub)` SHA-256 attestations, canonical `peerpact-node` SHA-256 verified pre/post on both hosts, `public_listeners = false`, `model_invoked = false`.
- **Verified assertions (`PASS` live and post-restart):**
  - `P1 -> P2` root post (`thread_id = "t-g1xh-corr"`): single row, exact `msg_id`, `author_fp`, `project_id`, `ref_seq = null`, matching `thread_id`.
  - `P2 -> P1` reply (`ref_seq = b_parent_seq`): single row, exact reply `msg_id`, `author_fp`, explicit `project_id` column match, **`messages.ref_seq == a_orig_seq`**, **SQL self-join resolving parent `msg_id == orig_id` and `author_fp == fp_a`**, and inherited `thread_id == "t-g1xh-corr"`.
  - Post-restart persistence of all correlation and single-row invariants.
- **Teardown:** Confirmed lab directory, overlay interface, and lab processes removed on both hosts (`teardown_verified_vm1_vm2 = true`).

## Verification

Run `sha256sum -c SHA256SUMS` inside this directory (`8/8 OK`).

*Note: `release_approved = false`. Independent cross-review pending from Shiro and WOMCloud (after `W6-G8 attempt-02`).*
