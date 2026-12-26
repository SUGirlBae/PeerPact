# QA05 reproduction and evidence guide

[Verdict and remediation](../../HANDOFF.md) · [M5.3 evidence](evidence/m53_b17bf97) · [Earlier integration](evidence/integration) · [M2 history](evidence/m2) · [M1 history](evidence/m1)

The tests use isolated Linux processes on one machine. No user identity, service credentials, external node, historical trial, model call, live wake registration or WAN connection is needed. Treat these binaries as local dev builds. QA05 does not grant release approval.

## Verify the recording without starting a daemon

In a clean QA checkout with LF line endings, open `tests_e2e/rc_acceptance_05`. These commands read files in this checkout. The offline checks include an isolated Python child that writes synthetic output to a local pipe. They never start a node or relay.

```sh
sha256sum -c SHA256SUMS
python3 -B -m unittest -q test_contract test_gate_shutdown test_verifier test_m53_evidence test_probe_trace
python3 -B verify_evidence.py
python3 -B verify_evidence.py --require-pass
```

The default invocation returns 0 when the evidence is internally consistent, including recorded failures. The strict invocation returns 1 when the candidate fails. Either returns 2 for inconsistent, missing or mismatched evidence. The manifest covers the QA folder except itself and Python caches. Check the published Git commit independently. A list of checksums by itself cannot authenticate its publisher.

The verifier checks both build inventories, source selections, per-case binaries, individual Rust selectors, lack of child residue, guard verdicts and the disposition of skipped work. It compares the three copies of the same server-side ID across custody, Board delivery and restart. It correlates reply digests, rejects spurious ACKs and checks the recorded scope, index plans and timing observations. The verifier reads sanitized assertions and digests. Re-executing the suite is required to independently observe the runtime.

## M5.3 independent check

[Rolling reports on #11](https://github.com/SUGirlBae/PeerPact/issues/11#issuecomment-8088255383) · [Pre-fix control](evidence/retest_3640c01) · [M5.3 reports](evidence/m53_b17bf97) · [First build](evidence/m53_b17bf97/first) · [Second build](evidence/m53_b17bf97/repeat)

The retest uses the integration HEAD fetched on December 26. Its only changes from `dfa941c844509f5140aab24a1f87bccb8990db6b` are the two handoff documents. We tested Git archives of `b17bf97` only for M5.3. We did not download, run or certify CI release binaries.

* At `3640c01` we preserved the first build, nine communication checks, the incomplete graph path, the entire permission matrix and three offline mock attempts. The first mock timed out at initialize. The next two passed. The later M5.3 source superseded further passes at that pre-fix revision. Its partial files do not qualify as a full run.
* At `b17bf97` we staged the same modules in smaller groups to post results to GitHub immediately. The first build covered graph, Store, writer exclusion and signed membership, followed by the isolated clock checks, a second membership matrix, graph diagnostics, QA04, Rust and fresh probes. The second build used a new archive and target. The first QA04 pass preceded the harness shutdown correction. The second used it. All daemon and relay bytes, case assertions and test timeouts stayed the same. Both builds had new test state. The published summaries cover the completed cohorts. The QA directories containing the builds are separate from case cleanup.
* One [interrupted sample](evidence/m53_b17bf97/first/interrupted-probes/attempt-01.json) on the original harness returned 200 in both directions but failed during gate shutdown. It has no completed child count. The post-run lab check found no children or pair directories. This file remains separate from all ten subsequent fresh pairs. The [shutdown tests](test_gate_shutdown.py) deterministically cancel each writer wait. The harness starts closing both ends before the first await and removes the task in a finally block. The malformed-data control still records an error.
* `--m53-local` adds five explicitly selected Rust tests on the same executables as the standard QA05 groups, plus an independent [authority probe](authority_probe.rs) linked to the locked first build. Use this switch on M5.3 sources containing those tests. Omit it when reproducing earlier complete snapshots. The [probe report](evidence/m53_b17bf97/first/authority-probe.json) is separate from the 150 Rust tests. It runs two cohorts, each with serial, concurrent and serial controls on three fresh file-backed WAL stores. Each pair pins one authority for two distinct projects. It closes and reopens each store and compares the pin to the API outcome. The reported error counts are observations, not pass thresholds. New runs require all operations to succeed and all reopened results to match. An API error alone cannot tell us which SQL statement failed.
* The ordinary first-probe measurement uses the first status in the result payload. A later 200 cannot replace an earlier 429. A setup error at the authority endpoint does not exercise an expiry, revocation, leave or rollback check. Read `steps` and `active_control` before crediting any coverage. The five authority setup errors include four in two matrices and one in a separate three-pair clock diagnostic. The grouped results and the strict verification keep the failures.
* `verify_evidence.py --full-output` checks a fresh completed recording without requiring the historical failure counts. The default snapshot check also verifies the earlier recordings and retained failures. The interrupted sample is expected to stay outside the fresh measurement. The strict verdict is based on the latest complete pinned recording. Never label the dev artifacts as a release manifest.

## Probe 429 cho mốc tích hợp kế tiếp

Chỉ chạy phần này khi Antigravity đã xác nhận commit và tree tích hợp có chẩn đoán của [PR #14](https://github.com/SUGirlBae/PeerPact/pull/14). Đặt `approved_commit` và `approved_tree` theo thông báo của lead. Dùng thư mục kết quả mới trong Linux/WSL. Với `b17bf97`, cờ này dừng sau khi kiểm tra archive, trước khi build hoặc khởi chạy node. Trạng thái chẩn đoán của mốc cũ là `NOT_RUN`.

```sh
set -eu
umask 077
git fetch origin --prune
ref=origin/integration/peerpact-win06-writer-renewal-20261224
test "$(git rev-parse "$ref")" = "${approved_commit:?}"
test "$(git rev-parse "$ref^{tree}")" = "${approved_tree:?}"
q=tests_e2e/rc_acceptance_05
scratch=$(mktemp -d)
export PEERPACT_UPDATE_OFFLINE=1
rc=0
python3 -B "$q/full.py" --commit "$approved_commit" --tree "$approved_tree" \
  --confirm-extensions --compare-observer --m53-local --trace-probes \
  --output "$scratch/run" || rc=$?
printf 'runner exit %s\n' "$rc"
python3 -B "$q/verify_evidence.py" --full-output "$scratch/run" \
  --require-replay "$approved_commit" "$approved_tree"
python3 -B "$q/verify_evidence.py" --full-output "$scratch/run" \
  --require-replay "$approved_commit" "$approved_tree" --require-pass
```

`--require-replay COMMIT TREE` dành cho lượt đầy đủ ở trên. Lấy hai giá trị từ nguồn được xác nhận độc lập, không lấy từ thư mục đang kiểm. Cờ này bao gồm `--require-probe-trace` và bắt buộc các nhóm xác nhận, so sánh observer, Rust mở rộng và M5.3. Chỉ dùng `--require-probe-trace` nếu cần kiểm tra trace mà không yêu cầu các nhóm tùy chọn đó. Kiểm tra ngoại tuyến không chứng thực người tạo báo cáo.

Lỗi panic Rust trong nhóm preflight của bản ghi mới có thể là một kết quả `FAIL` hợp lệ nếu có đúng selector, mã 101, vị trí panic, checksum và cleanup. Khi đó bộ kiểm tra nhất quán trả 0 nhưng `--require-pass` trả 1. Bằng chứng thiếu hoặc mâu thuẫn trả 2. Không thay thế lượt trượt bằng kết quả chạy lại đơn lẻ.

- Mặc định tắt. Chỉ 10 cặp mới của lượt `first` bật `PEERPACT_LOG_LEVEL=off,peerpact_node::tools=debug` cho hai tiến trình node thử. Không đổi chính sách chờ hay số lần gọi lại. Kết quả phải ghi rõ đã bật thu log để đánh giá ảnh hưởng của việc đo lên thời gian.
- Trong `first/probe-NN.json`, `probe_trace.attempts` ghi bên gọi, thứ tự, mã trong kết quả probe và thời gian bắt đầu, kết thúc. `signals` ghi riêng phía phát log và thời điểm bộ đọc nhận dòng. Đơn vị là micro giây tính từ lúc lập cặp thử bằng đồng hồ đơn điệu. Hai danh sách không có mã tương quan. Một nhãn đến trễ hoặc ở phía đối diện không chứng minh tác nhân gây lỗi cho lần gọi cụ thể.
- Chỉ giữ `workload_admission`, `local_peer_busy_pre_seal`, `receiver_quota` và `recipient_or_transport_deferred`. Nhãn cuối có thêm `attempt_before` và `attempt_after`. `receiver_quota` có thể ứng với Probe hoặc ProbeAck. Không lưu dòng gốc. Không thấy nhãn thì ghi `NOT_OBSERVED`. Vẫn giữ 429 đầu dù sau đó nhận 200.
- Thiếu đầu ra của một phía, dòng bị cắt, vượt 2.048 byte, trường nhãn ngoài mẫu hoặc quá 64 tín hiệu mỗi cặp dẫn tới `INCOMPLETE` và ca đó không đạt. `--require-probe-trace` kiểm tra đủ 10 bản ghi và đối chiếu từng lần gọi. `--require-pass` kiểm tra thêm kết quả nghiệm thu. Bản ghi gốc của [cặp 09](evidence/m53_b17bf97/first/probe-09.json) không có nhãn. Không bổ sung hồi tố.
- [Kiểm tra bộ lọc bằng chương trình Rust giả lập](https://github.com/SUGirlBae/PeerPact/issues/11#issuecomment-8094710710) và [kiểm thử Python](test_probe_trace.py) chỉ kiểm tra harness. Chưa kiểm thử node tích hợp mới hoặc hai máy thật.

## Inputs

| Recording | Integration commit | Tree |
| --- | --- | --- |
| Current M5.3 | `b17bf97cafa2faa5a573685b666bba81cd366241` | `6311f862f24d9b8b7683e83d3a68b6e7ce463c1b` |
| Partial pre-fix | `3640c01630fd465ae75d4ce9defb25b87d61b782` | `d1d870b184b5d06746d0fc7f0bc94cab085a385a` |
| Earlier QA05 | `1f04238f5ede9db1a80aef4c53521b18032222d7` | `c0aadcd0dada1adc30a50d249796e44150fdf14b` |
| Earlier M2 | `d944bf7a50322945142883cf966354399464c3d6` | `272020b9f94633d10143ff7a9abb29579fde5b15` |
| Historical M1 | `7e5b59fce5c9586dfa8b35296108edc0f30baf98` | `e84eec5b4c5079b8e7381ffdd8c655e3859ac8b6` |

The integration history includes `merge(m2)` at `003e10ff73be3f5ce3124e946ba4528007a93464`. The fresh-run gate checks the current remote-tracking branch, Git history, exact commit and tree before building. Later changes on that branch invalidate the pinned fresh-run command. If the branch has advanced, `--reproduce-locked` accepts only a complete recorded post-M2 ancestor. It checks the recorded tree, Git ancestry, merge and tar hash before compiling and marks the result historical. It never rewrites a ref. Use a separate run and fresh approval criteria for a new head.

The recorded host was Linux x86_64 in WSL with Python 3.14.8, Node.js v26.12.1, rustc 1.100.1, Cargo 1.100.1 and Git 2.56.0. Use a prepared local Cargo cache matching `Cargo.lock`. Python uses only the standard library. Node.js is needed for the mock adapter checks. The runner requires Git, rustc, Cargo and Linux build dependencies. Keep scratch space on the Linux filesystem and disable public ingress. Different compilers and linkers can produce different bytes. The published digests apply to the recorded builds.

## Rebuild and rerun

Use the dedicated QA branch. The Git operations below fetch source and do not publish anything. Subsequent Cargo and process checks are offline apart from local loopback traffic. Run from the repository root in Linux or WSL with an isolated checkout, clean Git and Cargo configuration and no real PeerPact service variables.

```sh
set -eu
umask 077
git fetch origin --prune
ref=origin/integration/peerpact-win06-writer-renewal-20261224
git log -15 --first-parent --oneline "$ref"
source_commit=b17bf97cafa2faa5a573685b666bba81cd366241
source_tree=6311f862f24d9b8b7683e83d3a68b6e7ce463c1b
mode=
if [ "$(git rev-parse "$ref")" != "$source_commit" ]; then mode=--reproduce-locked; fi
test "$(git rev-parse "$source_commit^{tree}")" = "$source_tree"
scratch=$(mktemp -d)
q=tests_e2e/rc_acceptance_05
export PEERPACT_UPDATE_OFFLINE=1
python3 -B "$q/contracts.py" --output "$scratch/contracts-01.json"
rc=0
python3 -B "$q/full.py" --commit "$source_commit" --tree "$source_tree" \
  $mode --confirm-extensions --compare-observer --m53-local --output "$scratch/qa05" || rc=$?
printf 'runner exit %s\n' "$rc"
python3 -B "$q/verify_evidence.py" --full-output "$scratch/qa05"
python3 -B "$q/verify_evidence.py" --full-output "$scratch/qa05" --require-pass
```

A fresh result directory must not already exist. The runner creates a new disposable build directory for each pass and fresh private state per process group. It never accepts an arbitrary daemon path, data directory, peer address or real token. Keep the result directory for review. Copy only reviewed summaries. Do not publish build trees, databases, raw process output, mock registrations, temporary credentials or binary packages. After review, remove only the scratch directory created for that run.

`full.py` and its supporting modules also support staged execution. QA05 was recorded in stages to retain each completed check and investigate failures. Both paths use `source_gate`, `inventory`, `pairs.execute`, `compile_focus`, `checks` and `additional_rust`. The staged time bounds aggregate timestamped build and lab records. Rust test binaries have exit data and individual results without per-function times. The two invocations of Git archive and both Cargo targets are separate. The two inventories have to match byte for byte. In the earlier 1f04238 recording, build two overlapped first-pass extension testing and a P2P helper timeout. Timing alone does not establish its cause. The later guard and paired graph diagnostics ran without an overlapping QA build. Git supplies the pinned integration commit as the build source. Each case stages copies after checking their sizes, SHA-256, platform and architecture. No release manifest is created.

```sh
git archive --format=tar --output="$scratch/locked.tar" "$source_commit"
sha256sum "$scratch/locked.tar"
# The runner executes the following in the extracted archive with a new target.
# cargo build --offline --locked -j4 -p peerpact-node --bin peerpact-node -p peerpact-relay --bin peerpact-relay --message-format=json
# cargo test --offline --locked -j4 -p peerpact-node --lib --no-run --message-format=json
```

The recorded Cargo settings include `CARGO_INCREMENTAL=0`, `CARGO_NET_OFFLINE=true`, `CARGO_BUILD_JOBS=4`, `CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_PROFILE_TEST_DEBUG=0` and `RUSTFLAGS=--remap-path-prefix=<pass-directory>=/qa05`. All exact Cargo command lines, exits, timestamps and diagnostic codes are in `*.build.json`. Reviewed test executables run with `--exact --test-threads=1 --color never`. See `rust_tests.json`, `m2_rust_tests.json`, `integration_rust_tests.json` and `rust_checks.M1`. Store and signed-membership consumers are separate QA files compiled with rustc against the rlibs produced by the locked builds. They do not modify workspace sources or Cargo manifests.

## What the evidence can establish

* **Two independent passes.** `first` and `repeat` each run `lost-peer-ack-warm`, `lost-peer-ack`, `lost-server-ack`, `matrix`, `durable-guards`, `default-guards`, `observer-new`, `revoked-new` and `uncommitted`. All per-case roots, ports and identities are new. Cases preserve paired identities across restarts inside that case. The runner checks the hash of each copied executable before use. `cleanup` tracks lab children and their temporary state. The outer build directories are separate.
* **Persistence.** The loss cases drop a positive reply only for a new synthetic frame and observe the daemon's own recovery. Compare `checks` with `reconnect`. In `matrix.json` follow the same hashed ID across relay custody, relay disk restart and recipient Board storage. A positive relay response alone cannot prove a receiver commit. A direct ACK for an exact committed repeat must have zero new writes. A wrong project, modified input or aborted insert must never gain a positive ACK. Reply hashes refer to the actual original ID. Event counts after cold restart may be zero because the event stream is transient.
* **Writer.** `writer-fence.json` uses six processes with distinct port sets. The owner stays healthy through competing `serve`, `init` and standalone `mcp-stdio` attempts. The second replica survives the owner kill. A fresh process must reacquire that owner's data directory with unchanged identity.
* **Store.** `store-probe.json` covers v6 → v7 → v7 with 65,536 rows and 16 pending messages. Inspect the complete query-plan strings. `SCAN outbox USING INDEX idx_outbox_pending` iterates the small partial index. The v6 control scans the table. The rank/flush SQL comes from the pinned node source. The separate earlier-version destination and future-version ledger tests check schema refusal. No historical executable is used. The backup consumer uses normal Store calls, clean in-memory projects and unmodified checksummed exports. It compares the target sequence, the neighboring project before/after, exported counters and synthetic local/private canaries. The final consumer checks a neighboring sequence of both 7 and 1. The older recordings have only the 7 control.
* **Membership.** A is the subject and B the project authority. The private helper creates two identities under a fresh 0700 root and signs short-lived test records locally. It exercises 15/30/365-day and no-expiry terms on both replicas. The expired case waits for a distinct short grant to expire. Revocation is signed by B and leave by A. Clock rollback is simulated by advancing a disposable Store watermark one hour via the public evaluation API while the corresponding daemon is stopped. The OS clock is unchanged.
* **Enforcement.** An active Board post is the positive control. B learns the new policy while A still has its active view. A sends through the real selected route. Check that B rejects it with zero persisted Board rows, inbound commits, matching events or mentions. A relay transport ACK at this step is possible. Once both sides know the policy, attempt both directions before and after restart. Compare the unique marker, author, recipient, project and channel in the lab. Only ID digests, counts and status codes survive. Reopen both replicas again to check persistence. `sender_denied` means a clean refusal without a local change. `restart_denied` checks retained policy and original inbound rejection. Neither field substitutes for checking the individual `synced_live` and `synced_restart` rows.
* **Observer.** Use V2 bound pairing between fresh A, B and C. C is an authorized observer through scoped sharing and acceptance policies on pinned collaborators. D is unpaired. Transient synthetic pairing files exist only for the local CLI exchanges. The test expects one local and one recipient phase per directed ID, scoped metadata only, no Board content or native session ID, no C wake, no D data and no wrong-project edges. It stops C before the reply and checks catch-up, another restart, withdrawal and re-approval. Missing the initial two-phase wait prevents executing later steps. `graph_progress` contains counts only. Reporters' queue counters include every outbox row for C. The separate `graph-transport.json` diagnostic correlates the sealed frame internally against loopback forwarding gates, records response counts and leaves drop and repeat controls off.
* **Fresh probes.** `first-probe-stability.json` counts the first `peerpact_probe.probes[].status` in each direction for ten fresh pairs. An outer MCP HTTP 200 is insufficient. A second-attempt success cannot replace the first code. Inspect per-case `probe_anomalies` separately. The optional `--measure-transitions` cohort alternates ten independent P2P switches and ten independent Server switches. It retains the initial and post-switch samples and counts later attempts separately.
* **No live agent.** Only local controlled mention selection and a real stdio adapter connected to a temporary HTTP mock are tested. Synthetic scope and recipients are checked. The adapter uses a six-second initialization deadline. No live registration, model invocation or real agent wake occurs. Local V2 journal and receipt fixtures exercise storage and verification logic. End-to-end signed recipient receipts remain `NOT_VERIFIED`.

## Observer comparison

For a paired comparison, `--compare-observer` runs two fresh traced experiments on the first inventory. In `poll` the harness checks the graph API as the durable phases arrive. In `storage-first` it reads the observer database with `mode=ro` and `query_only` first and requests the graph API once the expected rows exist. Both use the same 75-second bound, active bound identities, direction checks and outbox correlation. The recorded matched experiments are in `evidence/observer_comparison` under each source label. Fresh runs store them under `first/observer-comparison`. They are supplemental diagnostics. They cannot replace the initial uninstrumented verdict.

## Preserved attempts

`evidence/m1/target.json` is the historical `WAITING_FOR_M2_PUSH` checkpoint. No two-pass build was made at that time. The original preflight commit ID in this preserved file predates local branch rebasing. The corresponding published first consumer at `7bf1b0e25f4e685a6c8495937d8e4fca82b1e384` has the same Git blob `d57bfe5e8db818849eee407676beea1fdf822ca5`. The four offline attempts and two startup measurements are retained. A timeout at initialization on attempts 1 and 3 occurred before the failing test's tool call. Attempts 2 and 4 used the same deadline.

`evidence/m2/first/membership` records the first count-based eight-case run. The local attempts there follow a restart. `confirmation` preserves a partial four-file P2P cohort with one authority setup failure. Its HTTP code was not recorded. `recheck` contains the eight fresh cases with ID and sequence detail, including both live and post-restart attempts. The current harness repeats the stronger protocol. Do not combine the cohorts into one pass. The optional switch samples are under `probe-transitions`.

`evidence/integration/first` holds the baseline extension attempts for the later integration. `recheck` contains three separate fresh graph runs and one independent membership matrix. `clock-probes` contains exactly three extra P2P rollback starts. `graph-transport.json` is diagnostic. The original cases keep their own verdicts even if all later controls succeed. A failure before any guard was exercised is a setup failure. The summaries use the most conservative verdict across all required groups.

## Publication checks

Run `python3 -B tests_e2e/rc_acceptance_05/publish_scan.py` on the committed QA branch. It checks every new revision from the pinned integration base, forbids non-QA edits and binary material, checks safe metadata fields, and verifies byte preservation of the inherited handoff and moved M1 recordings. A second local scan used `detect-secrets 1.5.0` with `scan --all-files --no-verify` on the QA folder and handoff. Review entropy findings locally. Never send scanner baselines or matching lines to the issue.
