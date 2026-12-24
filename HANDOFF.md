# QA04 · Bàn giao kiểm thử PeerPact cho Shiro

**Kết luận ngày 24-12-2026 UTC** — Hai lượt Linux/WSL độc lập đều đạt **9/9** ca trên mã nguồn `13a7fb05`. Cả hai lượt đều khôi phục ACK sau khi mất phản hồi, chuyển được tin qua relay khởi động lại và từ chối ACK sai. **Chưa phê duyệt phát hành.** Bộ unit test của node trên đúng commit này lỗi biên dịch. Hai commit sửa test sau đó được đối chiếu riêng.

- Nhánh QA `test/peerpact-rc-acceptance-04` xuất phát trực tiếp từ [`13a7fb05de0a68be14d4c17b8e38f71402c8b7a8`](https://github.com/SUGirlBae/PeerPact/commit/13a7fb05de0a68be14d4c17b8e38f71402c8b7a8) trên nhánh `experiment/rc-win03-ack-integration-20261224`. [Checkpoint của Shiro](docs/RC_WIN03_DIRECT_ACK_CHECKPOINT.md).
- [Harness QA04 `8a95cc8ba258313eca2b4a3901cfa96c5f7d3a1e`](https://github.com/SUGirlBae/PeerPact/commit/8a95cc8ba258313eca2b4a3901cfa96c5f7d3a1e) kế thừa [`453504a3e0b4056d40af6fea61311a0a3353d714`](https://github.com/SUGirlBae/PeerPact/tree/453504a3e0b4056d40af6fea61311a0a3353d714/tests_e2e/live_acceptance_03). Chỉ thay phần QA và tài liệu. Không sửa runtime, CI, DPAPI, V2 hay logic biên nhận.
- Mỗi ca dùng hai tiến trình node và một relay lưu trên đĩa trên cùng máy, cổng loopback động, dự án mới và một cặp ghép bằng mã ngắn. Cùng cặp và pin được giữ suốt các lần restart và đổi chế độ trong một ca. Không dùng node thật, dữ liệu cũ, Auth Card mới, model, cổng công khai hoặc lệnh wake thật.
- [Lượt 1](tests_e2e/rc_acceptance_04/evidence/linux-wsl/first/suite.txt) và [lượt 2](tests_e2e/rc_acceptance_04/evidence/linux-wsl/repeat/suite.txt) đều có 9/9 kết quả `first-probe PASS`, 9/9 `cleanup PASS` và 0 tiến trình con còn lại do harness quản lý. Lượt 2 chạy từ Git archive của commit harness. Mỗi lượt dùng một bản build ở thư mục riêng.

## Kết quả trên đúng mã nguồn yêu cầu

| Ca | Bằng chứng đo ở cả hai lượt |
| --- | --- |
| [lost-peer-ack-warm](tests_e2e/rc_acceptance_04/evidence/linux-wsl/repeat/lost-peer-ack-warm.json) | PASS. B ghi 1 lần, mất phản hồi, A còn pending. Cùng frame nhận ACK với `written=0`. Một dòng Board, một bằng chứng commit cục bộ, 1 → 1 sự kiện nhắc. |
| [lost-peer-ack](tests_e2e/rc_acceptance_04/evidence/linux-wsl/repeat/lost-peer-ack.json) | PASS. Khởi động lại cả A và B trước khi nối lại. Cùng ID, một dòng và một bằng chứng commit. A có `acked_at`, lần gửi lại ghi 0. Vòng sự kiện trong RAM trống sau restart, 0 → 0. |
| [lost-server-ack](tests_e2e/rc_acceptance_04/evidence/linux-wsl/repeat/lost-server-ack.json) | PASS. Sau khi mất phản hồi, cùng frame đi qua HTTP 409 rồi 200. A ghi ACK, B giữ một ID và một bằng chứng commit. Relay không báo số lần ghi Board. |
| [matrix](tests_e2e/rc_acceptance_04/evidence/linux-wsl/repeat/matrix.json) | PASS. 30 bước P2P-only, Server-only, Hybrid. Mỗi replica giữ 12 ID duy nhất, tổng 12 dòng ACK phía gửi và 0 pending sau restart. Ba reply B → A trỏ đúng tin gốc. Graph mỗi bên có 12 luồng đã lưu và 3 cạnh trả lời, pin đầy đủ không đổi. |
| [durable-guards](tests_e2e/rc_acceptance_04/evidence/linux-wsl/repeat/durable-guards.json) và [default-guards](tests_e2e/rc_acceptance_04/evidence/linux-wsl/repeat/default-guards.json) | PASS. Đổi project trong header hoặc sửa sequence đều bị `hash_mismatch`. Frame nguyên vẹn đã commit chỉ nhận ACK khi còn quyền. Đổi project trên đĩa, hạ quyền và thu hồi đều bị từ chối. Số bản ghi và số lần nhắc vẫn là 1. |
| [observer-new](tests_e2e/rc_acceptance_04/evidence/linux-wsl/repeat/observer-new.json) và [revoked-new](tests_e2e/rc_acceptance_04/evidence/linux-wsl/repeat/revoked-new.json) | PASS. Hai cặp riêng, mỗi cặp còn session trong RAM. Tin mới sau khi hạ quyền hoặc thu hồi nhận `consent_required` hoặc `not_paired` tương ứng. A chưa ACK, B không có dòng, bằng chứng commit hay lần nhắc. |
| [uncommitted](tests_e2e/rc_acceptance_04/evidence/linux-wsl/repeat/uncommitted.json) | PASS. Trigger chỉ trên DB tạm của B hủy lệnh INSERT. Hai lần thử cùng frame đều trả `hash_mismatch`. A vẫn pending, B có 0 dòng, 0 bằng chứng commit, 0 lần nhắc. |

### Cách đọc ACK và wake

Trong matrix, B đã tắt khi relay trả HTTP 200 và A có `acked_at`. Lúc đó B có **0** dòng cho ID này. Tắt A, khởi động lại relay với cùng kho lưu trữ trong lúc B vẫn tắt, rồi chỉ bật B. B lưu **1** dòng đúng ID trước khi bật lại A. Điều này loại trừ việc A gửi bù trong khoảng đo. Trạng thái pending bằng 0 ở bên gửi chỉ phản ánh hàng đợi vận chuyển. Cần bằng chứng lưu ở bên nhận để kết luận về Board.

[Relay](crates/peerpact-relay/src/lib.rs#L668) từ chối watermark đã dùng bằng [HTTP 409](crates/peerpact-relay/src/lib.rs#L1014). [Transport](crates/peerpact-transport/src/wire.rs#L1106) đọc `last_watermark`, tăng watermark và gửi lại cùng payload. Các ca trực tiếp vẫn kiểm tra [quyền bền và bằng chứng frame](crates/peerpact-node/src/tools.rs#L13881). Không có thay đổi biến `hash_mismatch` thành ACK.

Một bằng chứng `inbound_commit.v1` nằm trên B, phục vụ đối chiếu frame đã ghi. ACK TCP và bản ghi đó chưa chứng minh A đã nhận biên nhận có chữ ký của B. Mọi báo cáo giữ `signed_recipient_receipt=NOT_VERIFIED`.

Ca matrix loại tin không nhắc và tin nhắc A khỏi bộ lọc của B. Chỉ tin nhắc B xuất hiện đúng một lần ở inbox và `peerpact_wait` thông thường. Mọi ca đều tắt direct wake, kiểm tra 0 grant và 0 projection trên hai replica. [Mock stdio](tests_e2e/rc_acceptance_04/test_wake_wait_mock.py) dùng adapter thật và HTTP giả lập, trả một thông báo rồi timeout theo kịch bản, từ chối đổi đích, dữ liệu thừa, chờ đồng thời hoặc quá giới hạn. Chưa đo dedup ở host có grant thật.

## Đối chiếu Rust và harness

| Nguồn | Phạm vi | Kết quả |
| --- | --- | --- |
| `13a7fb05` | Cargo build node + relay với lock | **PASS** hai lần, cùng SHA-256 |
| `13a7fb05` | [Giao thức repair](tests_e2e/rc_acceptance_04/evidence/linux-wsl/logs/crypto-13a7fb05.txt) và [journal lưu trữ](tests_e2e/rc_acceptance_04/evidence/linux-wsl/logs/store-13a7fb05.txt) | **PASS** 18/18 + 6/6. Có commit, restart, duplicate, CAS, sai scope, thu hồi và dữ liệu lỗi ở cấp fixture. |
| `13a7fb05` | [member_tags_and_graph](tests_e2e/rc_acceptance_04/evidence/linux-wsl/logs/graph-13a7fb05.txt) | **PASS** 8/8 ca chọn, gồm quyền, revocation, cô lập project, nhắc bằng tag và 12 loại cạnh. 8 ca phụ thuộc thẻ được loại. |
| `13a7fb05` | [Biên dịch unit test node](tests_e2e/rc_acceptance_04/evidence/linux-wsl/logs/node-13a7fb05-build.txt) | **FAIL** `E0063` thiếu `wake_target` ở [inbound_receipt.rs dòng 361](crates/peerpact-node/src/inbound_receipt.rs#L361) và [tools.rs dòng 23277](crates/peerpact-node/src/tools.rs#L23277). Unit test node trên mốc này **NOT RUN**. |
| [`61c44116`](https://github.com/SUGirlBae/PeerPact/commit/61c4411616f6a0f0e2e71a76b00ac1994d47f2e2) | [44 ca đối chứng](tests_e2e/rc_acceptance_04/evidence/linux-wsl/logs/node-61c44116.txt) | **42 PASS, 2 FAIL**. Thêm trường còn thiếu đã khôi phục biên dịch. Hai fixture chỉ đổi role trong cache. Quyền bền vẫn là collaborator nên nhận Ok, một lần ghi mới và một lần lặp ghi 0. [Chi tiết đã lọc](tests_e2e/rc_acceptance_04/evidence/linux-wsl/logs/fixture-61c44116.json). |
| [`c0f2e26e`](https://github.com/SUGirlBae/PeerPact/commit/c0f2e26eab08c65a7b48355b6510e6e83fd26d6f) | [Cùng 44 ca](tests_e2e/rc_acceptance_04/evidence/linux-wsl/logs/node-c0f2e26e.txt) | **44/44 PASS**. Đổi đúng dòng `peers` theo project và fingerprint, để cache cũ. Gồm 9 ca inbound receipt, 18 frame, 6 chính sách, 5 graph và 6 ca kiểm tra cấu trúc, chữ ký, phạm vi của biên nhận. 378 test khác không được chạy trong lượt này. |
| QA04 | [Harness](tests_e2e/rc_acceptance_04/evidence/linux-wsl/logs/live_acceptance_03-safe.txt) và [wake_wait mock](tests_e2e/rc_acceptance_04/evidence/linux-wsl/logs/rc_acceptance_04-safe.txt) | **21/21 + 4/4 PASS**. Không gọi model. |

Đã so sánh cả 392 file của từng archive đối chứng với mốc gốc. Chỉ hai file Rust khác nhau trong module test. [Diff của Shiro](https://github.com/SUGirlBae/PeerPact/compare/13a7fb05de0a68be14d4c17b8e38f71402c8b7a8...c0f2e26eab08c65a7b48355b6510e6e83fd26d6f). Không lấy kết quả từ hai bản sửa để thay kết quả biên dịch ở mốc gốc.

### Những lần chưa đạt khi phát triển harness

[Nhật ký riêng](tests_e2e/rc_acceptance_04/evidence/linux-wsl/logs/development-runs.json) giữ cả các lần FAIL trước khi chốt harness.

- Ở P2P-only, [TCP kiểm tra pin theo project](crates/peerpact-node/src/peer/server.rs#L2113) trước lớp xử lý frame. Nếu thiếu pin hợp lệ hoặc đã thu hồi, lớp này trả `not_paired`. Cấu hình mặc định đi vào [kiểm tra bên trong](crates/peerpact-node/src/tools.rs#L521), trả `consent_required` cho sai project và `peer_revoked` khi đã thu hồi. Harness ban đầu kỳ vọng mã bên trong ở cả hai đường. Đã tách ca và bắt buộc đúng mã ở từng đường.
- Ca gộp hai lần từ chối tin mới không thấy frame thứ hai đến B trong thời hạn đo. Tin trước vẫn pending, phù hợp với [cách xử lý theo thứ tự từng peer](crates/peerpact-node/src/tools.rs#L15527). Chạy riêng hai cặp để mỗi ca có bằng chứng B từ chối. Không can thiệp hàng đợi.
- Một probe ban đầu của B ở lượt phát triển trả 429 rồi 200, cả hai bên có 0 pending lúc quan sát. [Mã probe](crates/peerpact-node/src/tools.rs#L708) ánh xạ RateLimited thành 429. [Khóa peer đang bận](crates/peerpact-node/src/tools.rs#L12029) là một khả năng, chưa đủ dữ liệu truy vết để khẳng định. Cả hai lượt nghiệm thu cuối không tái hiện. Nên theo dõi riêng độ tin cậy lần đầu.

## Hash và cách kiểm tra lại

WSL Arch Linux x86_64, Rust/Cargo 1.100.1, Python 3.14.8, Node.js 26.12.1. Cả hai lần chạy `cargo build --offline --locked -j4 --bins -p peerpact-node -p peerpact-relay` ở dev profile, tắt debug info và incremental. [Thông tin nguồn, lock, thời gian và hash test executable](tests_e2e/rc_acceptance_04/evidence/linux-wsl/logs/build.json).

| Tệp đã dùng | Byte | SHA-256 |
| --- | ---: | --- |
| peerpact-node | 44 568 784 | `f496bb912b9e7a2b99779c2307d7c2b5060f9e27b25302709e1671bb672b4a0c` |
| peerpact-relay | 5 285 464 | `bf7b5f80c4771823da7b748db5c7c8cc77be711012233ae1b80f7952b1356790` |
| wake-wait-mcp.mjs | 5 748 | `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d` |

[Bảng kê QA cục bộ](tests_e2e/rc_acceptance_04/evidence/linux-wsl/PP-QA04-SOURCE.json) có SHA-256 `c4e9a7f6e9aa77792368dffd264e79684ed92a61b3598df16e8914a1ce777329`. [SHA256SUMS](tests_e2e/rc_acceptance_04/evidence/linux-wsl/SHA256SUMS) bao phủ 32 tệp và có SHA-256 `4a0e8dbf16b4c03e775c8a665bd763c735c6562e4da8986ad5a7952bc35c68d6`. Các báo cáo chỉ lưu hash ID và frame, trạng thái và số đếm. Không đưa DB, thẻ, khóa, token, nội dung tin hoặc binary lên GitHub.

[Lệnh build và test chi tiết](tests_e2e/rc_acceptance_04/REPRODUCE.md) có danh sách lọc chính xác. Từ gốc nhánh QA có thể xem lại bằng chứng ngoại tuyến bằng hai lệnh sau.

```bash
python3 -B tests_e2e/rc_acceptance_04/verify_evidence.py
(cd tests_e2e/rc_acceptance_04/evidence/linux-wsl && sha256sum -c SHA256SUMS)
```

## Phần còn mở cho Shiro

- [ ] Giữ hai sửa đổi fixture đã có trên nhánh tích hợp khi chọn mốc tiếp theo. Chạy lại trên commit cuối và xử lý lỗi build, CI trước khi quyết định đưa về main. Chỉ lấy phần QA nếu cần tái sử dụng.
- [ ] **NOT RUN** 11 ca journal ở node V2, 2 ca signed receipt cần cặp bound, 6 ca persistence của signed receipt, nhóm graph observation ba node và các ca direct wake thật. Các fixture tạo hoặc dùng cặp Auth Card, một số cần quyền wake riêng. Trạng thái hiện tại chưa đủ nghiệm thu phục hồi phiên hoặc phát biên nhận end-to-end.
- [ ] **NOT RUN** hai máy thật, Windows ACL/DPAPI, macOS và agent/model thật. Chưa kiểm tra tải production hoặc thay đổi hàng đợi lịch sử. Giữ nguyên HOLD/UNKNOWN với tin cũ chưa có bằng chứng bên nhận.
- [ ] Chờ manifest `PEERPACT-RC-MANIFEST.json` được chủ gói duyệt, SHA-256 độc lập và Git SHA chính xác. Xác minh lại từng binary trên nền tảng đích trước nghiệm thu RC. Bảng kê source-candidate ở đây chỉ dùng cho QA.
