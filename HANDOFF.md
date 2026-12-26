## QA05 · Bổ sung chẩn đoán probe sau khi đọc [#12](https://github.com/SUGirlBae/PeerPact/issues/12)

**Nghiệm thu `b17bf97` vẫn FAIL. Chẩn đoán trên bản tích hợp kế tiếp là NOT_RUN.** Antigravity chốt commit và tree. Shiro đối chiếu quyền, WOMCloud đối chiếu probe. Phần bổ sung chỉ thay bộ thử trên nhánh QA05. Các bản ghi trước đây giữ nguyên.

- **PASS** [63/63 kiểm thử ngoại tuyến](https://github.com/SUGirlBae/PeerPact/issues/11#issuecomment-8094808173) trên Linux/WSL, gồm 13 ca mới. [Chương trình Rust giả lập](https://github.com/SUGirlBae/PeerPact/issues/11#issuecomment-8094710710) kiểm tra định dạng log với thư viện của bản build đã khóa. Chưa chạy node tích hợp chứa PR #14.
- [Cách chạy](tests_e2e/rc_acceptance_05/REPRODUCE.md#probe-429-cho-mốc-tích-hợp-kế-tiếp) dùng `--trace-probes` cho 10 cặp mới, rồi `--require-probe-trace` khi xác minh. Bên gọi và bên phát log được ghi riêng. Thời điểm nhận log không xác định nguyên nhân. Không thể suy ra nhãn cho cặp 09 cũ, B trả 429 rồi 200.
- [SHA256SUMS](tests_e2e/rc_acceptance_05/SHA256SUMS) hiện gồm 414 mục, SHA-256 `524dffc4be2ed544a541fc09fa199049040107cb528c90ee1bd0002dec812be2`. Kiểm tra toàn vẹn trả 0, yêu cầu nghiệm thu trả 1. Yêu cầu chẩn đoán mới trên bản ghi cũ trả 2 đúng dự kiến.

---

# QA05 · M5.3 · Linux/WSL · FAIL

**Giữ mở [#11](https://github.com/SUGirlBae/PeerPact/issues/11).** Hai vấn đề còn lại trên `b17bf97` là lỗi 500 khi thiết lập quyền và 429 ở lần probe đầu. Các ca đã đi tới bước từ chối đều bảo toàn dữ liệu. Xem [kết luận](tests_e2e/rc_acceptance_05/evidence/m53_b17bf97/result.json), [lệnh tái chạy](tests_e2e/rc_acceptance_05/REPRODUCE.md) và [phối hợp với Shiro, WOMCloud trên #12](https://github.com/SUGirlBae/PeerPact/issues/12).

## Nguồn và bằng chứng

| Mục | Giá trị |
| --- | --- |
| Nhánh QA | `test/peerpact-rc-acceptance-05` · [commit bằng chứng 645396c](https://github.com/SUGirlBae/PeerPact/commit/645396c2b17bdd29d79357b18fe3b076f303d2be) |
| Nhánh tích hợp | `integration/peerpact-win06-writer-renewal-20261224` |
| Commit / tree | `b17bf97cafa2faa5a573685b666bba81cd366241` / `6311f862f24d9b8b7683e83d3a68b6e7ce463c1b` |
| So với `dfa941c844509f5140aab24a1f87bccb8990db6b` | Chỉ đổi `HANDOFF.md` và `docs/PEERPACT_LIVE_HANDOFF.md` |
| Git archive, SHA-256 | `6753f648cc72e6d4dd395d4d649f8f53cb5f499e46185944e23ff888c11e9c69` |
| Cargo.lock, SHA-256 | `eab4143a35e1274d5616d3df9a34a196cabda2b6a6aaa723b9df029e0dd432a7` |
| Node 74.394.464 byte, SHA-256 | `06237dbd7bc6d1fe248e96dfc3e0006f388f7842dabc90d8fae88038f7353eb6` |
| Relay 15.432.144 byte, SHA-256 | `5bf8dc3a6ca147f9f0bdfa5dcb8e26c98dd8536463fec3a82c13f322e7fcb9f8` |
| Adapter nguồn 5.748 byte, SHA-256 | `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d` |
| Danh mục [first](tests_e2e/rc_acceptance_05/evidence/m53_b17bf97/first/QA05-BUILD.json) và [repeat](tests_e2e/rc_acceptance_05/evidence/m53_b17bf97/repeat/QA05-BUILD.json) | `f919b9326c826b954db695367e6a2c5942953a1f3e84ecedae8adb80e9b94b7b` |
| SHA-256 của [412 mục tại 645396c](https://github.com/SUGirlBae/PeerPact/blob/645396c2b17bdd29d79357b18fe3b076f303d2be/tests_e2e/rc_acceptance_05/SHA256SUMS) | `7ef59750418f176e2e36731e1e4f91b651a1428d04be8a15c0d6e72eb1911057` |

Hai bản dev x86_64 được biên dịch từ hai Git archive, hai thư mục target riêng bằng `cargo build --offline --locked`. Cả hai có cùng SHA-256 từng file. Mỗi nhóm tiến trình dùng dữ liệu thử mới trên loopback. Các hash trên chỉ dùng đối chiếu lab. Chưa phê duyệt RC.

## Kết quả trên b17bf97

| Phép đo | Kết quả và phạm vi |
| --- | --- |
| [QA04 lần 1](tests_e2e/rc_acceptance_05/evidence/m53_b17bf97/first/summary.json) và [lần 2](tests_e2e/rc_acceptance_05/evidence/m53_b17bf97/repeat/summary.json) | **PASS 9/9 + 9/9**. 40 ID riêng, probe đầu và cleanup 18/18, còn 0 tiến trình con. Hai matrix đều có 12 ID, 3 reply đúng cha và 12 ACK. Xác nhận relay nhận 200 khi B chưa lưu, sau khi relay khởi động lại B lưu đúng một lần. |
| [Graph](tests_e2e/rc_acceptance_05/evidence/m53_b17bf97/first/three-node-graph-isolation.json) | **PASS 7/7**. Mỗi lượt có 4 dòng pha bền ứng với 2 hướng, C bắt kịp đúng một lần sau offline, không có Board hoặc wake tại C. D chưa ghép có 0 dòng. Rút quyền ẩn lịch sử. Ba lượt có đo đường truyền không thấy `hash_mismatch` trực tiếp tới C. |
| [Store](tests_e2e/rc_acceptance_05/evidence/m53_b17bf97/first/store-probe.json) và [writer fence](tests_e2e/rc_acceptance_05/evidence/m53_b17bf97/first/writer-fence.json) | **PASS 8/8 Store**. Khôi phục `qa` giữ nguyên mức 1 và 7 của `qa.other`. Không hạ mức 7 khi khôi phục snapshot mức 2. Cả 3 truy vấn dùng chỉ mục v7 với 65.536 dòng. Chặn 3 va chạm, mở lại giữ identity. |
| Rust chọn lọc | **PASS 150/150**, gồm 145 tên trong QA05 và 5 kiểm thử mới về Store, quyền, bộ đếm nhận, graph TCP. 18 ca V2 journal/receipt chỉ chạy fixture. |
| [Quyền lượt 1](tests_e2e/rc_acceptance_05/evidence/m53_b17bf97/first/timed-membership-guards.json) và [đối chứng](tests_e2e/rc_acceptance_05/evidence/m53_b17bf97/first/recheck/timed-membership-guards.json) | **FAIL**. Lượt đầu đạt 7/8, lượt sau đạt 5/8. Bốn ca P2P dừng trước grant đầu do A trả HTTP 500 `hash_mismatch` tại `/v1/members/authority`. 12 ca hoàn tất có tổng cộng 48 lệnh bị từ chối sau đồng bộ, không ghi sai khi chạy hoặc khi mở lại. Sáu ca hết hạn, thu hồi, tự rời của lượt đầu giảm từ 14 bản ghi sai trước sửa xuống 0. |
| [Lùi đồng hồ riêng](tests_e2e/rc_acceptance_05/evidence/m53_b17bf97/first/clock-probes/summary.json) | **2/3 PASS**, 1/3 lỗi thiết lập tương tự trước bước lùi đồng hồ. Tách mẫu này khỏi 16 ca nêu trên. |
| [API cài đặt quyền](tests_e2e/rc_acceptance_05/evidence/m53_b17bf97/first/authority-probe.json) | **FAIL**. Cùng API trên các DB WAL mới, hai dự án khác nhau mỗi cặp. 128/128 tuần tự thành công. Đồng thời đạt 40/64, còn 24 `HashMismatch` qua hai lượt 9 và 15 lỗi. Mở lại 6 DB không phát hiện trạng thái lệch. Phép đo chưa xác định câu SQL gây từng lỗi 500. |
| [10 cặp mới](tests_e2e/rc_acceptance_05/evidence/m53_b17bf97/first/first-probe-stability.json) | **FAIL 19/20 mã đầu là 200**. [Cặp 09](tests_e2e/rc_acceptance_05/evidence/m53_b17bf97/first/probe-09.json) có A [200], B [429, 200]. Dọn 10/10, không còn tiến trình con. Lần sau không thay kết quả đầu tiên. Nguyên nhân cụ thể của cặp 09 là **NOT_VERIFIED**. |
| [Mẫu probe dừng trước đó](tests_e2e/rc_acceptance_05/evidence/m53_b17bf97/first/interrupted-probes/attempt-01.json) | **FAIL dọn kết nối**. Không có bộ đếm kết thúc trong mẫu này. Kiểm tra sau đó thấy 0 tiến trình và 0 thư mục cặp còn lại. Đã tái hiện lỗi hủy tác vụ bằng hai test, sửa riêng phần đóng stream của harness giữa hai lượt rồi chạy lại đủ 10 cặp mới. Không đổi bộ đếm, deadline hoặc điều kiện ACK. |
| Ngoại tuyến | **PASS** 50 kiểm thử về contract, đóng stream và đọc bằng chứng. 4/4 mock adapter. Kiểm tra toàn vẹn trả 0, chế độ `--require-pass` trả 1 theo kết quả thực tế. |
| Biên nhận và nền tảng | **NOT_VERIFIED** với đường biên nhận có chữ ký về sender. **NOT_RUN** trong QA05 với Windows ACL/DPAPI, macOS, WAN, hai máy thật, 5 node khác máy, model, wake live và duyệt RC. |

## Giao việc tiếp theo

- Antigravity quyết định tích hợp. Khi kiểm tra GitHub ngày 26-12-2026, [PR #13 của Shiro](https://github.com/SUGirlBae/PeerPact/pull/13) ở `5d0ba164d66c1736ebe05abd49dcdc0eab8cfcd0` và [PR #14 của WOMCloud](https://github.com/SUGirlBae/PeerPact/pull/14) ở `5ffd1c9e7c87beb59f66ca45c434abfa740bdf01` cùng dựa trên `b17bf97`. Kết quả cuối của [CI #13](https://github.com/SUGirlBae/PeerPact/actions/runs/51944571814) và [CI #14](https://github.com/SUGirlBae/PeerPact/actions/runs/51947896291) đều là 23/23. Hai PR còn ở dạng draft. Mốc QA trên chưa chứa hai PR này.
- Sau khi lead chọn SHA, kiểm tra lại quyền trên dữ liệu mới, lưu kết quả gọi đầu tiên của probe và đối chiếu nhãn chẩn đoán theo từng phía. Giữ tách biệt kết quả trên từng PR, bản tích hợp và hai máy thật. Không suy diễn ngược nguyên nhân của cặp 09 từ ca tạo tranh chấp có chủ đích.
- [Đối chứng trước sửa 3640c01](tests_e2e/rc_acceptance_05/evidence/retest_3640c01) chỉ chạy một lượt giao tiếp, graph và quyền, cùng ba lần mock. Lần mock đầu timeout, hai lần sau đạt. Đã chuyển sang mốc tích hợp M5.3 khi có bản sửa. Phần dưới là lịch sử cũ trên `1f04238` và các mốc trước đó.

---

# QA05 · Nghiệm thu độc lập trên Linux/WSL · FAIL

**Chưa đủ điều kiện duyệt bản tích hợp.** Hai lượt giao tiếp đều qua 9/9. Ba vấn đề còn mở là ghi Board cục bộ sau khi từ chối, bản sao lưu chứa bộ đếm của dự án khác và thiếu pha graph ở observer. Antigravity Teamwork phụ trách tích hợp. Shiro đối chiếu độc lập. Theo dõi từ [QA04 #9](https://github.com/SUGirlBae/PeerPact/issues/9) và [Store #10](https://github.com/SUGirlBae/PeerPact/issues/10).

[Hướng dẫn tái chạy](tests_e2e/rc_acceptance_05/REPRODUCE.md) · [Log tóm tắt](tests_e2e/rc_acceptance_05/evidence/QA05.txt) · [Bằng chứng tích hợp](tests_e2e/rc_acceptance_05/evidence/integration) · [Đối chứng graph](tests_e2e/rc_acceptance_05/evidence/observer_comparison) · [SHA256SUMS](tests_e2e/rc_acceptance_05/SHA256SUMS)

## Mốc đã chạy

| Thành phần | Giá trị |
| --- | --- |
| QA độc lập | `test/peerpact-rc-acceptance-05`, mã harness `9c0802c7f0843151e5e19fcffafc723f71e90492` |
| Commit bằng chứng QA | `f42d054c1893eb1c802c39103f75119bcaac3787` |
| Nhánh nguồn | `integration/peerpact-win06-writer-renewal-20261224` |
| Commit / tree khóa khi lấy nguồn | `1f04238f5ede9db1a80aef4c53521b18032222d7` / `c0aadcd0dada1adc30a50d249796e44150fdf14b` |
| Mốc merge M2 trên first-parent | `003e10ff73be3f5ce3124e946ba4528007a93464` |
| Hai Git archive sạch, SHA-256 | `af2b74d251c4a7ed28622012c708ef63a93fa43c517f5479bf33231c039105e6` |
| Cargo.lock, SHA-256 | `eab4143a35e1274d5616d3df9a34a196cabda2b6a6aaa723b9df029e0dd432a7` |
| Node, 74.161.000 byte | `619e43e6fbedd003899e2057dc954981220cac8af8ff727461f613a635a3d236` |
| Relay, 15.432.144 byte | `5bf8dc3a6ca147f9f0bdfa5dcb8e26c98dd8536463fec3a82c13f322e7fcb9f8` |
| Adapter nguồn, 5.748 byte | `446ac99da4639bc4d52ca7802c51dfe94bb461707335df23eef8d82ad82ee15d` |
| Danh mục QA05-BUILD.json, SHA-256 | `f2e895a944ec340dd2ae280598312f49574f4a2cc419863c52a76c57d87d6e76` |
| SHA-256 của SHA256SUMS | `bdf73e0056b9aae28664388ee235c9f4243f5e781aebdc1d23121dcf748dd4fb` |

Hai bản dev x86_64 độc lập dùng `cargo build --offline --locked`, source, thư mục target và bản sao chương trình riêng. SHA-256 khớp trên cả hai lượt. Mốc `3640c01630fd465ae75d4ce9defb25b87d61b782` xuất hiện sau khi khóa nguồn. Mốc này và các commit mới hơn **NOT_RUN**. Không dùng hash ở đây để duyệt RC hoặc thay node thật.

## Kết quả trên 1f04238

| Kiểm tra | Kết quả | Bằng chứng |
| --- | --- | --- |
| Chín ca QA04 | PASS 9/9 + 9/9 | [first](tests_e2e/rc_acceptance_05/evidence/integration/first/summary.json), [repeat](tests_e2e/rc_acceptance_05/evidence/integration/repeat/summary.json). Probe đầu và cleanup 18/18, còn 0 tiến trình con. 40 ID riêng giữa các ca và lượt. |
| Mất ACK, bắt lỗi trùng, mất mạng, khởi động lại | PASS | Mỗi matrix có 12 ID, 3 reply đúng cha, 12 ACK, 0 trùng, 0 chờ cuối lượt. Pin giữ nguyên. Frame chưa commit, sai dự án, đầu vào thay đổi, observer và thu hồi không được ACK sai. |
| Relay bền | PASS | Relay nhận 200 khi Board B còn 0. Tắt A, khởi động lại relay khi B offline, sau đó B lưu đúng 1. Ở ca mất ACK relay, cả hai lượt giữ cả 409 lẫn 200 khi daemon tự gửi lại cùng frame. |
| Writer fence | PASS | 6 tiến trình, 6 bộ cổng. Ba va chạm `serve`, `init`, `mcp-stdio` đều exit 1 với chẩn đoán khóa, owner healthy. Replica riêng sống song song. Sau SIGKILL mở lại cùng identity. |
| Schema, truy vấn, downgrade | PASS trong phạm vi đã thử | v6 → v7 → v7, SQLite 3.46.0, 65.536 hàng, 16 pending. Ba truy vấn dùng `idx_outbox_pending`, kể cả SQL flush thực tế. Không còn quét toàn bảng outbox. Từ chối phiên bản tương lai mô phỏng và restore v7 vào v6. Chưa chạy binary cũ. |
| Sao lưu theo dự án | FAIL | Bộ đếm cùng dự án không còn lùi 7 → 2. Hai ca tên có dấu chấm vẫn mang bộ đếm ngoại lai. |
| Quyền theo thời hạn | FAIL | Hết hạn, thu hồi có chữ ký và tự rời trên P2P lẫn relay đều còn ghi trái quyền tại máy gửi. Các lần kiểm được phía nhận đều bị chặn. |
| Lùi đồng hồ | PASS chức năng, FAIL thiết lập được giữ riêng | Relay qua 2/2. P2P gặp timeout khởi tạo và HTTP 500 trước bước thử quyền. Ba cặp P2P bổ sung qua 3/3, không ghi sai. |
| Graph A/B/C với D không quyền | FAIL | Thiếu ít nhất một pha tại C ở cả 7 lượt trên mốc này. Phần reply, catch-up và lần mở lại C phía sau điểm dừng là NOT_RUN trong các lượt đó. |
| 10 cặp mới | PASS | 20/20 mã đầu là 200. Có 0 mã 429, 0 mã khác, 0 thiếu. Đây là trạng thái probe do node báo. |
| Rust chọn lọc | PASS 145/145 | 44 node, 18 repair, 6 Store journal, 8 member tags/graph, 10 V2 journal, 8 receipt và 51 ca bổ sung. Qua cả hai ca graph cục bộ và 9 ca khôi phục Store/CLI. Không có E0063. |
| Kiểm tra offline | PASS | 27 contract, 4 mock stdio/HTTP, 14 kiểm tra công cụ xác minh. Không gọi model. |
| Biên nhận có chữ ký | NOT_VERIFIED | Các fixture V2 cục bộ không xác nhận đường trả biên nhận thực tế về sender. ACK relay chỉ xác nhận relay đã nhận. |
| Nền tảng và phát hành | NOT_RUN | Windows ACL/DPAPI, macOS, WAN/hai máy thật, wake live, model thật, binary downgrade cũ và phê duyệt RC. |

## Việc cần xử lý trước lần nghiệm thu tiếp theo

1. **Teamwork kiểm tra thứ tự ghi Board trên đường gửi đích danh thông thường.** [Bằng chứng sau khi mở lại](tests_e2e/rc_acceptance_05/evidence/integration/first/recheck/membership) đối chiếu marker riêng, tác giả, người nhận, scope và hash ID. Sau đồng bộ, mỗi lượt có 6 ca × 4 yêu cầu bị từ chối, tạo 14 ID cục bộ ngoài ý muốn. Trên mỗi đường, ca hết hạn ghi 3, thu hồi ghi 2, tự rời ghi 2. Các ID vẫn tồn tại khi mở lại. Mỗi lần ghi sai tăng sequence 1. Phía nhận không có bản ghi tương ứng, không có hàng outbox hay ACK mới cho các yêu cầu này. Ở bước riêng khi chỉ B biết chính sách, relay vẫn có thể trả ACK vận chuyển rồi B từ chối.

   Trên mốc đã khóa, [phân phối sequence](https://github.com/SUGirlBae/PeerPact/blob/1f04238f5ede9db1a80aef4c53521b18032222d7/crates/peerpact-node/src/tools.rs#L5815) và [ghi cục bộ](https://github.com/SUGirlBae/PeerPact/blob/1f04238f5ede9db1a80aef4c53521b18032222d7/crates/peerpact-node/src/tools.rs#L5859) diễn ra trước [send_frame_to](https://github.com/SUGirlBae/PeerPact/blob/1f04238f5ede9db1a80aef4c53521b18032222d7/crates/peerpact-node/src/tools.rs#L5939) và bước [kiểm tra quyền đích](https://github.com/SUGirlBae/PeerPact/blob/1f04238f5ede9db1a80aef4c53521b18032222d7/crates/peerpact-node/src/tools.rs#L12507). Đề nghị kiểm tra quyền của cả hai phía trước khi cấp sequence và giữ cùng điều kiện quyền tới khi commit. Shiro đối chiếu rằng mọi từ chối đều giữ nguyên Board, sequence, sự kiện, hàng đợi và bản ghi wake khi mở lại.

2. **Teamwork kiểm tra phạm vi bộ đếm trong [Store](tests_e2e/rc_acceptance_05/evidence/integration/first/store-probe.json).** [Export](https://github.com/SUGirlBae/PeerPact/blob/1f04238f5ede9db1a80aef4c53521b18032222d7/crates/peerpact-store/src/lib.rs#L2517-L2533) và [kiểm tra scope](https://github.com/SUGirlBae/PeerPact/blob/1f04238f5ede9db1a80aef4c53521b18032222d7/crates/peerpact-store/src/lib.rs#L830-L836) vẫn dựa vào tiền tố. Bản xuất hợp lệ của `qa` chứa thêm bộ đếm của `qa.other`. [Restore](https://github.com/SUGirlBae/PeerPact/blob/1f04238f5ede9db1a80aef4c53521b18032222d7/crates/peerpact-store/src/lib.rs#L3258-L3276) giữ mức 7 nếu cao hơn, nhưng dữ liệu ngoại lai làm 1 → 3 nếu thấp hơn. Không phát hiện canary khóa, token hoặc outbox trong bản thử. Giới hạn kết luận vào các canary đã kiểm. Đề nghị đối chiếu đúng cặp project/channel có trong scope trên cả export, kiểm tra tính toàn vẹn và restore. Shiro xác minh chiều ngược, hai mức bộ đếm và restore lặp lại.

3. **Teamwork truy nguyên phản hồi của C ở khâu nhận telemetry.** Cả hai hướng báo cáo đều có thể là bên bị từ chối. [Trace riêng](tests_e2e/rc_acceptance_05/evidence/integration/first/graph-transport.json) ghi 37 lần `hash_mismatch` A→C, B→C nhận một `ok`. [Cặp đối chứng](tests_e2e/rc_acceptance_05/evidence/observer_comparison/integration) ghi 37 lần từ B khi poll và 36 lần từ A khi chỉ đọc API sau khi đủ hai pha. Trong cả ba trace, đường gặp lỗi còn một hàng pending, không có lỗi bộ chuyển tiếp. Đây là số lần tại mẫu cuối, không phải số tin khác nhau. [Cùng phép đo trên M2](tests_e2e/rc_acceptance_05/evidence/observer_comparison/m2) qua 2/2, C nhận đủ hai pha mỗi ID và bắt kịp đúng một lần khi trở lại.

   [Hàm ánh xạ lỗi DB](https://github.com/SUGirlBae/PeerPact/blob/1f04238f5ede9db1a80aef4c53521b18032222d7/crates/peerpact-node/src/graph_observation.rs#L98-L100) cũng trả `HashMismatch`. Mã này chưa xác định được lớp nguyên nhân. Nên ghi riêng loại lỗi không chứa dữ liệu tại bước tiếp nhận, kiểm tra quyền và commit của C. Giữ nguyên nguyên tắc chỉ ACK khi có đủ bằng chứng đã lưu. Shiro kiểm tra lại cả đường qua TCP trực tiếp và bài Rust dùng relay trong bộ nhớ.

## Lịch sử và phạm vi

- [M1](tests_e2e/rc_acceptance_05/evidence/m1) tại `7e5b59fce5c9586dfa8b35296108edc0f30baf98` từng dừng ở `WAITING_FOR_M2_PUSH`. Chỉ chạy phần nền. Giữ hai timeout khởi tạo mock 6 giây ở lần 1 và 3, hai lần 2 và 4 PASS. Scope tên có dấu chấm kéo 7 → 3, snapshot cũ kéo 7 → 2.
- [M2](tests_e2e/rc_acceptance_05/evidence/m2) tại `d944bf7a50322945142883cf966354399464c3d6`, tree `272020b9f94633d10143ff7a9abb29579fde5b15`. Hai lượt 18/18, 131/131 Rust. Node SHA-256 `57d77062201c365124a062d87b85fbf8dd416cb68cfef514ac5268b6f75acbe7`, relay và adapter cùng digest với mốc mới. Cả hai lỗi Store còn tồn tại tại mốc này. Phần quyền có 6/8 tổ hợp không sạch, một lần thiết lập P2P bị gián đoạn và một lượt xác nhận 14 dòng ghi sai. Giữ lần 429 → 200 của B sau đổi P2P và 408 → 408 → 200 sau đổi Server trong các ca rời dự án. Nhóm đo riêng 10 cặp mới và 20 cặp chuyển chế độ đều sạch.
- [Lệnh chạy và các lần thất bại](tests_e2e/rc_acceptance_05/REPRODUCE.md) đi kèm JSON đã lọc. Xác minh tĩnh bằng `python3 -B tests_e2e/rc_acceptance_05/verify_evidence.py`. Thêm `--require-pass` để trả mã 1 khi ứng viên chưa đạt. Kiểm tra toàn vẹn đạt không làm thay đổi kết luận FAIL.
- Chỉ dùng dữ liệu mới trong lab, gồm cặp V2 tạm thời và bản ghi có chữ ký do fixture tự tạo. Không dùng trial, dữ liệu hay thẻ thật, kết nối PeerPact ngoài loopback, cổng công khai, relay cũ, model hoặc wake live. Không xóa hay gửi lại hàng đợi lịch sử. Các thay đổi QA chỉ nằm ở thư mục test và phần đầu handoff này. Không sửa runtime, plugin, Cargo hoặc CI. Không merge, tạo tag hay phát hành.

---

Phần bàn giao của nhánh tích hợp bên dưới được giữ nguyên từ `1f04238`.

# PeerPact Unified Integration Handoff (`HANDOFF.md`)

**Target Integration Branch:** `integration/peerpact-win06-writer-renewal-20261224`
**M0 Baseline Anchor SHA:** `0aed1929f997bba48b20e2fd32513961bb571758` (`tree 512bdaa47ae7176c8d247f462f4b2e75d63b6845`, `2026-12-24 16:47:18 +0000`)
**Verified Code & Binary Candidate (`M4 / G10`):** `c7ce2439b284983e3628510a7585ee0ea631c76f` (`tree 74c0cfd9c5352cf3bccf35cc16980da4d2ec7304`)
**Integrity Mode:** `demo` — real-node acceptance required for `G1–G10`; zero mocks/simulations substituted for real-node gates; operator-gated cross-host (`G1-XH`), live-model (`G5-LLM`), and non-Windows/2 GiB-loop items marked `BLOCKED` / `NOT_RUN` / `HELD` explicitly below.
**Release Status:** **M0–M2, M3 (`G1–G7`, partial `G8`/`G9` on `003e10ff`), and M4 / Gate G10 (`c7ce2439`) verified locally on Windows.** Full Gate 1 + Gate 2 holistic delta + 3 consecutive real 3-node M4 dogfood runs PASSED on `c7ce2439b284983e3628510a7585ee0ea631c76f`. Awaiting Hùng's explicit authorization for `G1-XH`, `G5-LLM`, hosted GitHub CI trigger (`PR`/`main`/tag), and any `main` merge or release decision. **Not yet approved for `main` merge or public release.**

---

## Navigation & Canonical References

- **Product Roadmap & Gate Spec:** [`docs/PEERPACT_TEAM_RC_PLAN_20261224.md`](docs/PEERPACT_TEAM_RC_PLAN_20261224.md)
- **Live Milestone & Team Handoff Ledger:** [`docs/PEERPACT_LIVE_HANDOFF.md`](docs/PEERPACT_LIVE_HANDOFF.md)
- **Historical v0.1/v0.2 Reference (`refactor/rebrand-to-peerpact`):** [`docs/HANDOFF.md`](docs/HANDOFF.md) *(historical reference only; do not apply old test counts to `0aed1929` or newer integration commits)*

---

## 1. M0 Starting SHA & Ancestry Proof

- **Origin Integration Branch (`refs/remotes/origin/integration/peerpact-win06-writer-renewal-20261224`):** `0aed1929f997bba48b20e2fd32513961bb571758` (`integration: incorporate verified PP-WIN-06 ACL startup fix (source candidate only)`). Zero newer commits exist on origin beyond `0aed1929`; preserve all future commits on this branch and never reset or force-push.
- **Tree SHA:** `512bdaa47ae7176c8d247f462f4b2e75d63b6845`
- **Verified Ancestry & Blob Equivalence in `0aed1929`:**
  - `c7915b86a68e35255ddd088d5663fb311f737dc6` (`fix: exclusive replica writer lifecycle fence`): `git merge-base --is-ancestor` = **`True`** (**INCLUDED**).
  - `480afa6ebcd28784f4282a657ad6261bf8247510` (`test: deterministically verify hosted renewal I/O runs off Tokio runtime`): `git merge-base --is-ancestor` = **`True`** (**INCLUDED**).
  - `2d620d40b474293ca70042841b92b1ea2662ccee` (`fix(win_acl): clear PSModulePath and use direct .NET ACL/DPAPI APIs`): commit ancestry = `False` (imported by blob), **`crates/peerpact-node/src/win_acl.rs` blob `c29d8d6b8e8bba9acab0bcc1a306f4b25f2e6407` is byte-for-byte identical in `0aed1929`** (**EQUIVALENT / INCLUDED**).

---

## 2. Complete Branch Disposition Table (`93` Unique `origin/*` Branches)

All `93` unique `refs/remotes/origin/*` branches audited against `0aed1929` (`38 INCLUDED + 25 EQUIVALENT + 21 SUPERSEDED + 7 TO_INTEGRATE + 2 HOLD = 93`). All pre-existing local `refs/heads/*` mirrors match their `origin/*` counterparts byte-for-byte.

### 2.1 `INCLUDED` (`38` branches — strict ancestors of `0aed1929`, `ref <= 0aed1929`)
Do NOT re-import or merge; all commits are already in `0aed1929` history:

| Branch | HEAD | Rationale |
|---|---:|---|
| `integration/peerpact-win06-writer-renewal-20261224` | `0aed1929` | M0 baseline target integration branch |
| `test/hosted-renewal-deterministic-20261224` | `480afa6e` | Direct parent of `0aed1929` |
| `fix/replica-exclusive-writer-20261224` | `c7915b86` | Ancestor of `480afa6e` / `0aed1929` |
| `experiment/rc-win04-integration-20261224` | `7bbe64df` | Ancestor of `0aed1929` |
| `experiment/rc-win03-ack-integration-20261224` | `c0f2e26e` | Ancestor of `0aed1929` |
| `experiment/rc-win02-interop-20261224` | `b1b0f456` | Ancestor of `0aed1929` |
| `experiment/rc-repair-receipt-checkpoint-20261224` | `57068ebc` | Ancestor of `0aed1929` |
| `integration/peerpact-team-rc-20261224` | `ba0701d9` | Ancestor of `0aed1929` |
| `feat/free-relay-capacity` | `ba3dca96` | Ancestor of `0aed1929` |
| `feat/adaptive-hosted-probe` | `c017fb1a` | Ancestor of `0aed1929` |
| `feat/signed-route-three` | `1793b3df` | Ancestor of `0aed1929` |
| `feat/native-managed-renewal` | `e49ae396` | Ancestor of `0aed1929` |
| `feat/native-relay-grant-lifecycle` | `8c7d7648` | Ancestor of `0aed1929` |
| `feat/native-relay-integrated` | `1630581e` | Ancestor of `0aed1929` |
| `feat/native-do-closed-beta` | `885e67e9` | Ancestor of `0aed1929` |
| `feat/native-do-wss` | `98ac50cc` | Ancestor of `0aed1929` |
| `feat/native-do-relay` | `2fff4271` | Ancestor of `0aed1929` |
| `feat/wss-http-connect-proxy` | `d0ce261b` | Ancestor of `0aed1929` |
| `feat/cloudflare-relay-proxy` | `5df958ee` | Ancestor of `0aed1929` |
| `feat/node-route-sign` | `ee97d821` | Ancestor of `0aed1929` |
| `feat/node-rendezvous` | `ace8f2d5` | Ancestor of `0aed1929` |
| `fix/loopback-peer-bind` | `a0108c01` | Ancestor of `0aed1929` |
| `feat/integrated-v2-updater` | `66138b14` | Ancestor of `0aed1929` |
| `fix/recipient-bound-auth-v2-20261223` | `5b781638` | Ancestor of `0aed1929` |
| `fix/relay-poll-diagnostics-20261223` | `a6ef9f1e` | Ancestor of `0aed1929` |
| `fix/delivery-evidence-20261223` | `7f9a5144` | Ancestor of `0aed1929` |
| `fix/board-live-20261223` | `b692ae13` | Ancestor of `0aed1929` |
| `feat/m4-integration-20261223` | `0412ed7f` | Ancestor of `0aed1929` |
| `feat/m4-durable-relay` | `987af037` | Ancestor of `0aed1929` |
| `feat/m4-bulk-auth-import` | `4882d115` | Ancestor of `0aed1929` |
| `fix/peerpact-agent-relay-20261223` | `e1e9fea1` | Ancestor of `0aed1929` |
| `fix/tech-debt-hardening` | `cd7c16f3` | Ancestor of `0aed1929` |
| `main` | `332ad2cd` | Ancestor of `0aed1929` (do not merge into `main` before G1–G10 + owner approval) |
| `feat/node-handshake-probe` | `d0dee3e9` | Ancestor of `0aed1929` |
| `fix/relay-submit-watermark-order` | `e9aa5792` | Ancestor of `0aed1929` |
| `chore/license-polyform-strict` | `35f172d9` | Ancestor of `0aed1929` |
| `feat/v0.2-mesh-harness-ops` | `496a57ba` | Ancestor of `0aed1929` |
| `refactor/rebrand-to-peerpact` | `102ab2ee` | Ancestor of `0aed1929` |

### 2.2 `EQUIVALENT` (`25` branches — squashed/rebased features already in `0aed1929`)
Diff inspection against `0aed1929` confirms equal or newer implementations already exist in `0aed1929`; do NOT merge:

| Branch | HEAD | Rationale |
|---|---:|---|
| `feat/external-signed-updates` | `6a06b454` | Patch-equivalent already in `0aed1929` (`release-trust.mjs`, `updater.mjs`). |
| `feat/m4-signed-roster` | `64bbbc18` | Patch-equivalent already in `0aed1929` (`roster.rs`). |
| `feat/trusted-wake-projection` | `386d6143` | Squashed into `0aed1929` (`direct_wake.rs`, `schema_v5.sql`). |
| `feat/owned-acp-single-wake` | `4ec7336f` | In `0aed1929` (`owned-acp-single-wake.mjs`, `direct_wake.rs`). |
| `feat/authorized-wake-wait` | `95e21373` | In `0aed1929` (`wake-wait-mcp.mjs`, `/v1/wake/wait`). |
| `feat/direct-mention-wake` | `8c1715d0` | Prototype; `0aed1929` has newer conversation-scoped wake (`schema_v6.sql`). |
| `feat/owned-acp-wake` | `d4cbb87e` | Prototype; `0aed1929` has newer single-item ACP bridge & design docs. |
| `feat/project-conversation-catalog` | `4f02bc6b` | In `0aed1929` (`conversation.rs`, UI `conversation-pool-card`). |
| `feat/managed-conversation-wake` | `985ad40b` | In `0aed1929` (`direct_wake.rs`, `schema_v6.sql`). |
| `feat/project-graph-observation` | `06d2c867` | In `0aed1929` (`graph_observation.rs`, `events.rs`). |
| `feat/project-graph-durable-observation` | `a6a1e36d` | In `0aed1929` (`graph_observation.rs`, SIGKILL recovery). |
| `feat/project-git-scope-fence` | `3b6d8f8d` | In `0aed1929` (`team_scope.rs`, `git_collab.rs`). |
| `feat/project-checkpoint-saga-scope` | `651b3b6d` | In `0aed1929` (`checkpoint_scope.rs`, `checkpoint.rs`). |
| `feat/project-remote-task-status-recovery-wip` | `a093d6c9` | Superseded by `28a22400` -> newer `task_status.rs` in `0aed1929`. |
| `feat/project-remote-task-status` | `28a22400` | In `0aed1929` (newer `task_status.rs`). |
| `feat/project-transport-policy-server-archive` | `0a7d8c99` | In `0aed1929` (`project_transport_policy.rs`, `archive.rs`). |
| `feat/explicit-project-transport-modes` | `d31da607` | In `0aed1929` (`project_transport_policy.rs`, `archive.rs`). |
| `feat/windows-transport-mode-validation` | `904006c3` | Integrated & hardened in `0aed1929`. |
| `feat/windows-integration-followup` | `fb8e8f4f` | Integrated in `0aed1929`. |
| `feat/windows-dpapi-hardening-03` | `a22ea307` | Integrated in `0aed1929`. |
| `fix/direct-peer-ack-idempotent-commit` | `fa74d106` | `inbound_receipt.rs` + `win_acl.rs` integrated in `0aed1929`. |
| `feat/windows-rc-validation-04` | `3c34bf97` | Code (`8a53d40`, `4daf513`) integrated in `7bbe64df`/`0aed1929`; donor doc only differs. |
| `fix/mesh-3node-live-bugs` | `53bef0b0` | All 3 fixes (`flush_outbox_once_fair_window`, `tunnel.rs`, `member_tags.rs`) in `0aed1929`. |
| `feat/peerpact-v03` | `3cfa66b9` | `control_ws.rs`, `events.rs`, `worktree_lease.rs`, `schema_v2..v4.sql` in `0aed1929`. |
| `feat/peerpact-v03-m2-wip` | `3892f5a9` | `control_ws.rs`, `events.rs`, `ScratchIndex`, `worktree_lease.rs`, `schema_v2..v4.sql` in `0aed1929`. |

### 2.3 `SUPERSEDED` (`21` branches — historical CI diagnostics, pre-rebrand chores, replaced WIP backups)
Do NOT merge:

| Branch | HEAD | Category / Rationale |
|---|---:|---|
| `experiment/rc-native-platform-smoke-20261224` | `6fbd621a` | Historical one-off CI workflow branch |
| `experiment/rc-win02-native-gate-20261224` | `6325a0ca` | Historical one-off CI workflow branch |
| `experiment/rc-win03-native-gate-20261224` | `da306e0d` | Historical one-off CI workflow branch |
| `experiment/rc-win03-native-gate-fixed-20261224` | `1e93be49` | Historical one-off CI workflow branch |
| `experiment/rc-win04-macos-gate-20261224` | `81dea040` | Historical one-off CI workflow branch |
| `experiment/rc-win05-macos-15-gate-20261224` | `e2ddd391` | Historical one-off CI workflow branch |
| `experiment/rc-win05-qa03-packages-20261224` | `336ad27a` | Historical one-off CI workflow branch |
| `experiment/replica-writer-native-gate-20261224` | `4de7684c` | Historical one-off CI workflow branch |
| `experiment/replica-writer-native-gate-fixed-20261224` | `629cd91a` | Historical one-off CI workflow branch |
| `experiment/windows-ci-acl-05-gate` | `542ce54c` | Historical one-off CI workflow branch |
| `experiment/windows-ci-acl-05-verify` | `8e12520c` | Historical one-off CI workflow branch |
| `experiment/windows-ci-acl-05-green` | `80306802` | Historical one-off CI workflow branch |
| `experiment/windows-reliability-06-diag` | `83685c98` | Historical one-off CI workflow branch |
| `experiment/windows-reliability-06-qa03` | `e7d4533d` | Historical one-off CI workflow branch |
| `experiment/hosted-renewal-native-gate-20261224` | `09f84e32` | Historical one-off CI workflow branch |
| `chore/add-agents-environment` | `3d290951` | Pre-rebrand `aicomm-node` environment chore |
| `backup/artifact-streaming-wip-20261224` | `419e7a2e` | Raw WIP patch backup; superseded |
| `backup/artifact-bulk-auto-wip-20261224` | `53635d7e` | Superseded by newer `artifact_transfer.rs` in `0aed1929` |
| `experiment/stream-artifacts-v1` | `93c1a915` | Superseded by newer `artifact_transfer.rs` in `0aed1929` |
| `experiment/artifact-bulk-auto-v1` | `8db9ac11` | Superseded by newer `artifact_transfer.rs` in `0aed1929` |
| `fix/windows-ci-acl-05` | `91c8e4af` | `0241783b`+`d665383a` in `0aed1929`; handoff superseded by `PP-WIN-06` |

### 2.4 `TO_INTEGRATE` (`7` branches — selective file/commit cherry-pick ONLY, never blind merge)

| Branch | HEAD | Selective Scope & Conflict Guard |
|---|---:|---|
| `feat/membership-lifetime-ux` | `28c72453` | `docs/membership-lifetime.md`, `crates/peerpact-node/tests/bound_auth.rs` (+78 lines), and invitation-vs-membership UI hints in `plugin/sidecars/peer_ui/index.html` (must preserve `0aed1929`'s `transport-mode`, `conversation-pool-card`, `#open-in-browser`). |
| `fix/windows-reliability-06` | `aef91461` | `tests_e2e/windows_writer_lock/test_writer_lock.py`, `tests_e2e/windows_crosshost_prep/{README.md,prepare_win_client.py}`, `docs/PP-WIN-06-HANDOFF.md` (`win_acl.rs` `2d620d40` already in `0aed1929`). |
| `docs/peerpact-team-rc-plan-20261224` | `5004aa2f` | `docs/PEERPACT_TEAM_RC_PLAN_20261224.md` ONLY (integrated at M0; do not merge older ancestor code). |
| `docs/peerpact-live-progress-20261224` | `f5f1660a` | `docs/PEERPACT_LIVE_HANDOFF.md` ONLY (integrated & link-normalized at M0; historical evidence links point to `f5f1660a`). |
| `test/peerpact-live-acceptance-03` | `453504a3` | `tests_e2e/live_acceptance_03/` harness scripts ONLY; parameterize hardcoded baseline anchor for unified SHA without mutating historical `evidence/`. |
| `test/remote-resilience-qa-02` | `1a004fca` | `tests_e2e/remote_resilience_qa_02/{durable_e2e,mixed_lab,mixed_lab_c7915}` + `docs/PP-REMOTE-QA-02-HANDOFF.md`; parameterize hardcoded SHA pins for unified SHA without mutating historical `evidence/`, and resolve its `outbox` O(N^2) finding via `idx_outbox_pending` in `schema_v7`. |
| `experiment/artifact-2g-stress-fixture` | `e7e43be7` | `crates/peerpact-node/tests/artifact_stress.rs` and `docs/design/artifact-stress-lab.md` ONLY; do not overwrite `0aed1929`'s newer `artifact_transfer.rs` / `server.rs` / `tools.rs`. |

### 2.5 `HOLD` (`2` branches — do not integrate without separate gate & justification)

| Branch | HEAD | Rationale |
|---|---:|---|
| `experiment/artifact-tcp-nodelay-20261224` | `c2a3eaab` | 8/8 A/B trials showed +10.13% on 8 MiB but -5.19% steady rate on 64 MiB; held outside RC. |
| `test/remote-resilience-qa-01` | `07f19ba8` | Superseded by `test/remote-resilience-qa-02`; reference `remote_resilience_qa_01/{artifact,scale50}` harnesses only if needed for G8 50-node/2 GiB runners. |

---

## 3. Parallel Task DAG & Disjoint Ownership

Execution proceeds strictly in dependency order:
`M0` -> `M1.0` (Agent A Foundation, reviewed by Agent F and merged into integration) -> Parallel `M1.B` | `M1.C` | `M1.D` | `M1.E` (each branched from `M1.0` HEAD) -> `M2` (Sequential Agent F independent review + Lead cross-crate integration-wiring pass + full locked verification) -> `M3` (Ordered `G1–G10`) -> `M4` (Real-user dogfood loop & final RC handoff).

### Mandatory Return Status Schema
Every agent report MUST return:
```json
{
  "agent": "<id>",
  "milestone": "<M0|M1.0|M1.B|M1.C|M1.D|M1.E|M2|M3|M4>",
  "worktree_branch": "<branch>",
  "base_sha": "<40-char>",
  "head_sha": "<40-char>",
  "tree_sha": "<40-char>",
  "status": "DONE_WITH_EVIDENCE | BLOCKED | NEEDS_FIX | TIMEOUT | NOT_RUN",
  "commands": [{ "cmd": "...", "exit_code": 0, "duration_s": 0.0, "summary": "..." }],
  "artifacts": [{ "path": "...", "sha256": "..." }],
  "open_risks": []
}
```

### 3.1 Completed Integration Ledger (`M0` -> `M4 / G10`)

| Milestone | Feature Branch | Feature Commit | Integration Merge SHA | Reviewer Sign-off | Status |
|---|---|---|---|---|---|
| **M0** | `feat/m0-inventory-handoff` | `2ab122684109e2a8ff328d1db1742c9aaaf39e08` | `2cda842be0b0d8ab29a6c03f529f45a6386c0268` | Agent F (`1b892e4c`) | Merged & Pushed |
| **M1.0** | `feat/unified-config-schema-v7` | `a25bcd20537c755dcc640686fb096e8127850fff` | `7e5b59fce5c9586dfa8b35296108edc0f30baf98` | Agent F (`1b892e4c`) | Merged & Pushed |
| **M1.C** | `feat/board-graph-wake-unification` | `d964862a541cf30a78b3d9886412bbff27f5eab` | `35e39c33c16d670e81ca75d0de9bcf56426b7764` | Agent F Shard 2 (`5d2c06a2`) | Merged |
| **M1.E** | `feat/cross-os-packaging-and-ci` | `b1f8d4ceb984a6b3a9aad7a365d736e94fff02c5` | `ad4e4e7c533f4f6f07a8d2015b64eb7d79e4a210` | Agent F (`1b892e4c`) | Merged |
| **M1.B** | `feat/membership-and-transport-hardening` | `b474c44a44acaf5b5695d4811dc661f80c024481` | `dde041507f654552aa208cb402b3c7ccdd0e0878` | Agent F (`1b892e4c`) | Merged |
| **M1.D** | `feat/git-team-artifact-unification` | `fde9a35cef6155d0413ec304ca24ebffd27b4538` | `3e73cc3c3a61b1dacdbbf26b1b8f33961c86c624` | Agent F Shard 2 (`5d2c06a2`) | Merged |
| **M2 Wiring** | `feat/m2-integration-wiring` | `395a8cf81d5f399ee0df806ef7a76b4d3ab50cfe` | `5edd09154d4b5022d734d462fd7fb733e40e3350` | Agent F (`1b892e4c`) | Merged |
| **M2 Gate 1 Repairs** | `feat/gate1-e2e-repairs` | `03e5ee611eb379964857693ba8e2d8408c648c20` | `003e10ff73be3f5ce3124e946ba4528007a93464` (`tree aa7a03a3fff8abdd9133f3b853884545f4cd86e6`) | Agent F (`1b892e4c`), Gate 2 (`5d2c06a2` + `40964b77`) | Merged & M2 Pushed (`d944bf7a`) |
| **M4 Dogfood Fixes** | `feat/m4-dogfood-fixes` | `bd5f5c375a733ff3949eca20cdd12a6f751d6de9` | `c7ce2439b284983e3628510a7585ee0ea631c76f` (`tree 74c0cfd9c5352cf3bccf35cc16980da4d2ec7304`) | Agent F (`1b892e4c`), Gate 1 & Gate 2 Delta (`5d2c06a2`), M4 3-node Dogfood (`40964b77`) | Merged & Verified |

### Milestone & Worktree Matrix

| Milestone | Owner | Input SHA | Worktree Branch | Disjoint Owned File / Crate Scope | Dependencies | Budget | Acceptance Criteria |
|---|---|---|---|---|---|---|---|
| **M0** | Lead / M0 Docs Builder | `0aed1929` | `feat/m0-inventory-handoff` | `docs/PEERPACT_TEAM_RC_PLAN_20261224.md`, `docs/PEERPACT_LIVE_HANDOFF.md`, `HANDOFF.md` | None | 30m | 93-branch disposition table & DAG committed & pushed after independent review; zero secrets/SSH keys/private hosts; pre/post protected-asset check PASS. |
| **M1.0** | Agent A | M0 HEAD | `feat/unified-config-schema-v7` | `crates/peerpact-sync/src/{config,env}.rs`, `crates/peerpact-store/src/{lib,schema*}.rs`, `crates/peerpact-store/tests/*`, `peerpact-env.toml`, `deploy/samples/*`, `docs/{CONFIG_AND_SCHEMA,SELF_HOSTING}.md` | M0 | 90m | Existing config/env tests intact; additive `PeerPactConfig` (`schema=1`) with fail-closed ACL checks; `schema_v7` (`idx_outbox_pending`, bounded `Pull` compaction, membership ledger) + `EXPLAIN QUERY PLAN` + downgrade fail-closed PASS; scoped project export/restore primitives; Agent F `APPROVE` & merged BEFORE M1.B–M1.E. |
| **M1.B** | Agent B | M1.0 HEAD | `feat/membership-and-transport-hardening` | `crates/peerpact-proto/src/*`, `crates/peerpact-crypto/src/*`, `crates/peerpact-transport/src/*`, `crates/peerpact-relay-core/src/*`, `crates/peerpact-relay/src/{archive,durable,lib,watermark}.rs`, `crates/peerpact-node/src/{bound_auth,hosted_renewal,inbound_receipt,board_receipt,manual_auth,project_transport_policy,route_set,route_sign,roster}.rs`, `crates/peerpact-node/src/peer/*`, `deploy/cloudflare-*/*`, `docs/membership-lifetime.md` | M1.0 merged | 120m | `cargo test --locked` on proto/crypto/transport/relay-core/relay + node auth/transport/membership suites PASS; 15/30/365d/no-expiry expiry, rollback guard, signed revoke/leave, `28c72453` tests integrated; secret scan PASS; Agent F `APPROVE`. |
| **M1.C** | Agent C | M1.0 HEAD | `feat/board-graph-wake-unification` | `crates/peerpact-node/src/{conversation,direct_wake,events,control_ws,graph,graph_observation,member_tags,node_profile,cli_message}.rs`, `plugin/scripts/{wait-event,wake-wait-mcp,agent-dispatch,coldstart-daemon}.mjs`, `plugin/scripts/lib/{direct-mention-wake,owned-acp-single-wake,event-routing}.mjs`, `plugin/sidecars/peer_ui/*` | M1.0 merged | 120m | `cargo test --locked` on graph/wake/conversation/control_ws + `node --test plugin/scripts/*.test.mjs` PASS; `28c72453` UI hints merged cleanly without regressing `0aed1929` UI; secret scan PASS; Agent F `APPROVE`. |
| **M1.D** | Agent D | M1.0 HEAD | `feat/git-team-artifact-unification` | `crates/peerpact-node/src/{artifact_transfer,blob,checkpoint,checkpoint_scope,git_collab,handoff_capsule,process_lease,task_status,team_scope,worktree_lease,workflow}.rs`, `crates/peerpact-node/tests/{artifact_stress,git_collab,m2_worktree_checkpoint_review,project_checkpoint_scope,project_team_scope,two_node_e2e}.rs`, `tests_e2e/{live_acceptance_03,remote_resilience_qa_02}/*`, `docs/design/artifact-stress-lab.md` | M1.0 merged | 120m | Git/worktree/checkpoint/conflict/artifact crate tests PASS against `schema_v7` + `idx_outbox_pending`; `artifact_stress.rs` builds cleanly; QA02/03 runners parameterized for unified SHA without touching historical `evidence/`; secret scan PASS; Agent F `APPROVE`. |
| **M1.E** | Agent E | M1.0 HEAD | `feat/cross-os-packaging-and-ci` | `crates/peerpact-node/src/win_acl.rs`, `crates/peerpact-node/tests/win_subprocess_git_cache.rs`, `tests_e2e/windows_{writer_lock,crosshost_prep}/*`, `.github/workflows/{ci,release}.yml`, `container/*`, `get.{sh,ps1}`, `plugin/scripts/{install-antigravity,updater}.mjs`, `plugin/scripts/lib/{release-trust,release-state,cluster-transaction}.mjs`, `docs/PP-WIN-06-HANDOFF.md` | M1.0 merged | 90m | `win_acl` defense-in-depth + writer-lock 5/5 + installer/updater/rollback + container compose checks + CI matrix (`ubuntu-latest`, `ubuntu-24.04-arm`, `windows-latest`, `macos-15`, `macos-15-intel`) & secret scan PASS; Agent F `APPROVE`. |
| **M2** | Lead + Agent F | M1.B–M1.E | `integration/peerpact-win06-writer-renewal-20261224` | Cross-crate wiring in `crates/peerpact-node/src/{main,lib,server,tools,mcp}.rs`, `crates/peerpact-relay/src/main.rs` + sequential merges | M1.B–M1.E approved | 90m | Zero unreviewed merges; CLI/API/UI wiring complete; `cargo fmt --check`, strict `clippy`, full `--workspace --all-features --locked` tests, `cargo audit`, `tos_guard`, `mcp_contract`, plugin JS tests, `tests_e2e/run_all.mjs --tier all`, secret scan, and protected-asset check all PASS; pushed with handoff update. |
| **M3** | Agents B–F + Lead | M2 HEAD | `integration/peerpact-win06-writer-renewal-20261224` | `docs/PEERPACT_LIVE_HANDOFF.md`, `HANDOFF.md`, `docs/evidence/*` | M2 | <=90m/gate | Ordered `G1–G10` real-node gates on unified candidate SHA; operator-gated cross-host & live-model reported `BLOCKED` / `NOT_RUN` unless explicitly authorized; pushed per milestone. |
| **M4** | Lead + Agent F | M3 HEAD | `integration/peerpact-win06-writer-renewal-20261224` | `docs/PEERPACT_LIVE_HANDOFF.md`, `HANDOFF.md` | G1–G9 | 90m | Full real-user dogfood loop until zero blockers; final `G10` + protected-asset check PASS; await owner approval before any `main` merge or release. |

---

## 4. Ordered Verification Gates (`G1–G10`, Real Nodes Required)

Canonical locked baseline suite (exact commit, zero relaxed timeouts/ACLs/thresholds or skipped tests):
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
- `cargo test --workspace --all-features --locked`
- `cargo test -p peerpact-node --test tos_guard --test mcp_contract --test win_subprocess_git_cache --test safety_rules_r1_r8 --locked`
- `node --test plugin/scripts/*.test.mjs`
- `PEERPACT_UPDATE_OFFLINE=1 node tests_e2e/run_all.mjs --tier all`
- `PEERPACT_UPDATE_OFFLINE=1 node --test tests_e2e/bound_auth_ui.test.mjs`

| Gate | Scope & Mandatory Real-Node Checks | Operator-Gated / `BLOCKED` Rule |
|---|---|---|
| **G1** | **Auth + Transport (2 real nodes):** Exact unified SHA build; fresh V2 pair/reply, signed Probe, bidirectional message IDs + receipt + correlated reply. | Local 2-node + CI run directly; **Windows↔Linux cross-host test MUST be reported `BLOCKED` / `NOT_RUN`** unless authorized fresh host details are provided. |
| **G2** | **Team Mesh (3+ real nodes):** 3 independent nodes, all 6 directed paths receive Board receipts; role-scoped direct/broadcast; zero private leak. | Local 3+ real processes. |
| **G3** | **Recovery:** Offline receiver -> pending -> restart same identity exact-once; sender/receiver/relay restart; lost ACK dedup; monotonic cursor; P2P/Server/Hybrid route switch + preferred-route recovery. | Real processes + durable relay (`QA03` + `durable_e2e` on unified SHA). |
| **G4** | **Policy + Server + Membership:** `P2pOnly`/`ServerOnly`/`Hybrid` bidirectional enforcement; 15/30/365d/manual membership expiry, signed revoke/leave, clock-rollback guard, wrong project/role/key rejection; hosted credential renewal & lost-response recovery; server archive/export/restore; zero public admin/secret leak. | Real nodes + private relay. |
| **G5** | **Wake:** Sealed Board -> durable trusted projection -> bounded `wake_wait` (`<=120s`) once; normal/broadcast/replay/wrong-grant/busy/kill/revoke blocked. | **Single real-model turn MUST be reported `BLOCKED` / `NOT_RUN`** unless explicit scope is granted (and stop immediately on quota exhaustion/busy). |
| **G6** | **Hierarchy / Graph:** 2 local sessions on same node/repo, multiple conversations & worktrees isolated; 3-node observer metadata-only in real-time Graph; offline/SIGKILL crash replay exact-once; zero raw body or native session ID leak. | Real nodes + PeerUI sidecar verification. |
| **G7** | **Git / Team:** Disjoint task ownership, local/remote lease & writer exclusivity (`test_writer_lock.py` 5/5), dirty/stale-HEAD protection, diff+test bound to exact commit SHA, independent reviewer CI check, permission-gated merge (no auto-merge `main`). | Real git worktrees + nodes. |
| **G8** | **Artifact + Scale:** **2 GiB** artifact transfer interrupted at **60%** -> resume -> BLAKE3 source==dest (`>=10 GiB` free disk, `<2 GiB` RSS for full 2 GiB E2E, `<1 GiB` strict RSS cap in `tests/artifact_stress.rs`, zero O(N^2) slowdown); synthetic **8/50-node** WSS scale with pre-committed latency/CPU/RAM/queue/reconnect thresholds. | Run in an authorized isolated environment without disturbing external QA02 endurance; never equate synthetic scale with real machines/models. |
| **G9** | **Cross-OS Platforms:** Native CI + runtime verification on Linux (`x86_64` / `aarch64`), Windows (`x86_64` MSVC/GNU), macOS (`arm64` & `x86_64`); `get.sh`/`get.ps1`/updater install, migration, update, rollback, `SHA256SUMS` + Ed25519 `.sig`, attestation; record any missing host/runner explicitly. | Hosted GitHub Actions + local native runs. |
| **G10** | **RC & User Dogfood:** Full strict lint/fmt/Clippy/Rust/Node/E2E/`cargo-audit`/secret-scan + independent review on exact unified SHA; real-user dogfood loop (install -> pair -> communicate -> split work -> coordinate -> offline/recover -> handoff); report remaining gaps & await owner approval before `main` merge or release. | Final `main` merge/release `BLOCKED` pending owner approval. |

### 4.1 Verified Candidate Evidence (`c7ce2439b284983e3628510a7585ee0ea631c76f`) & `M3` Baseline (`003e10ff`)

- **Candidate Code SHA:** `c7ce2439b284983e3628510a7585ee0ea631c76f` (`tree 74c0cfd9c5352cf3bccf35cc16980da4d2ec7304`)
- **Release Binaries Built & Tested on `c7ce2439` (`cargo build --workspace --bins --release --locked`):**
  - `target/release/peerpact-node.exe`: SHA-256 `66DBF2E22CD1EA30263F2BE04281E1A067DF79DA880422F438BD4A0CE924110D`
  - `target/release/peerpact-relay.exe`: SHA-256 `82A8252DF839401EDDA290E4C0B42F3837A11E9E4E09F65484007876400BBB87`

#### Gate 1 Full Suite + Gate 2 Delta (Executed Directly on `c7ce2439b284983e3628510a7585ee0ea631c76f`)
- `PEERPACT_UPDATE_OFFLINE=1 node tests_e2e/run_all.mjs --tier all` (using release binaries `66DBF2E2...` / `82A8252D...`): **101/101 PASS** (`350.56s`, `7` files; 1 optional subtest skip in `tier1_area6` without devbox pair)
- `node --test tests_e2e/run_all.meta.test.mjs`: **24/24 PASS** (`0.74s`)
- `PEERPACT_UPDATE_OFFLINE=1 node --test plugin/scripts/*.test.mjs`: **577/577 PASS** (`0` failed, `0` skipped, `160.57s`)
- `cargo test --workspace --all-features --locked --no-fail-fast -- --test-threads=4`: **1246/1246 PASS** (`0` failed, `0` ignored, `520.19s`; clean full run after 2 initial `--test-threads=4` wall-clock contention flakes in `bound_auth::established_membership_outlives_invitation_and_restart` and `realtime_control_ws::p0_ui_long_poll_next_returns_immediate_resync_required_for_stale_cursor`)
- `cargo test -p peerpact-node --lib win_acl:: --locked -- --test-threads=1`: **13/13 PASS** (`42.29s`)
- `cargo test -p peerpact-node --test tos_guard --test mcp_contract --test win_subprocess_git_cache --test safety_rules_r1_r8 --locked`: **55/55 PASS** (`mcp_contract` `14`, `safety_rules_r1_r8` `19`, `tos_guard` `11`, `win_subprocess_git_cache` `11`)
- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: **PASS** (`0` warnings)
- `git diff-tree --check 4b825dc642cb6eb9a060e54bf8d69288fbee4904 HEAD`: **PASS**
- `.github/workflows/ci.yml` `secret-scan` across `0aed1929..HEAD` + `429` tracked files: **PASS** (`0` findings)
- **Gate 2 Holistic Delta (`5d2c06a2`):** **PASS** on `c7ce2439` delta.

#### M4 / Gate G10 Real-User Dogfood Re-Run (Executed Directly on `c7ce2439b284983e3628510a7585ee0ea631c76f`)
3 consecutive real 3-node (`Owner` + `Worker` + `Observer`) end-to-end runs (`install -> config -> PeerUI DOM V2 pair -> 30d signed membership + observer->collaborator/owner upgrade -> Board + @mention + direct_wake + Graph observation + flush_outbox -> disjoint DAG + lease + git worktree + checkpoint -> member tags + #coord + SHA-256 test verification + independent verify -> taskkill /F offline catchup + project-export/restore -> handoff prepare/receive + duplicate 409`) **ALL PASSED** (`0` spurious outbox deletes, `0` `hash_mismatch` events, `0` canary leaks, `main`/`master` untouched). Resolved and regression-tested the 3 prior M4 defects in `bd5f5c37`:
1. `flush_outbox_once` stale `now` / `ClockRollback` silent outbox deletion -> `roster::tests::outbox_check_defers_on_clock_rollback_and_live_checks_serialize` and `timed_membership::multi_peer_flush_outbox_under_concurrent_watermark_updates_drops_zero_rows`
2. `direct_wake::bound_pin` stale pairing-time `local_role` after signed role upgrade -> `direct_wake::tests::timed_membership_role_upgrade_updates_bound_pin_and_insert_board_avoids_sqlite_busy`
3. `direct_wake::insert_board` `SQLITE_BUSY` inside open write tx under active timed membership -> `direct_wake::tests::timed_membership_role_upgrade_updates_bound_pin_and_insert_board_avoids_sqlite_busy`

#### M3 Real-Node Gates G1–G9 Baseline (Executed on `003e10ff73be3f5ce3124e946ba4528007a93464` prior to `bd5f5c37` dogfood repair merge)
- **G1–G2 (Local Real Nodes):** `tier2_tunnel_connect_graph_update` + `bound_auth_ui` (`9/9`), `tier2_backend_graph` (`10/10`), real 2-node V2 + `peerpact_probe` (`200`) + `ref_seq` reply, and 3+1 real-node mesh (`6/6` directed paths, `@role:collaborator` broadcast, `0` outsider leaks) **PASS**.
- **G3 (Local Recovery):** `tests_e2e/live_acceptance_03/run.py --base-ref 003e10ff... --volatile-relay` passed all 4 cases (`matrix` `28`, `lost-peer-ack` `8`, `lost-peer-ack-warm` `8`, `lost-server-ack` `8`).
- **G4 (Policy + Membership + Backup/Restore):** Real-node `p2p-only`/`server-only`/`hybrid` switches, `15d`/`30d`/`365d`/`no-expiry`/`1500ms-expiry` -> `expired`, negative guards, `revoke-local` vs authority `revoke` vs subject `leave`, and `project-export`/`project-restore` **PASS**.
- **G5 (Local Wake):** Real-node `PEERPACT_DIRECT_WAKE_ENABLED=1` `/v1/wake/grant` + `/v1/wake/wait` woke once on `wake_target` and blocked chatter/`@all`/`waitMs>120000`/replay/revoked/kill-switch **PASS**.
- **G6 (Hierarchy / Graph):** `tier1_backend_graph` + `tier3_pairwise` + `tier4_workflows` (`41/41`) + 4-node conversation isolation + `SIGKILL` exact-once catchup + PeerUI `/api/graph` **PASS**.
- **G7 (Git / Team):** `tests_e2e/windows_writer_lock/test_writer_lock.py` (`5/5` gates, `25/25` children reaped, `0` survivors) + real-git `.worktrees/task-g7` lease/checkpoint/self-review refusal/stale-HEAD `409`/R8 independent `task_verify` **PASS**.
- **G8 (Artifact + Scale — Partial):** `16 MiB` (`256`-chunk) real-node transfer + 60% `taskkill /F` (`153/256`) + auto-resume (`BLAKE3` match, `0.1125 MiB/s`, `29.04/25.88 MiB` RSS) **PASS**; real `2 GiB` (`2,147,483,648` B) file `b3check` + `peerpact_artifact_transfer(offer)` (`22.78/22.14 MiB` RSS, `BLAKE3` match) **PASS**; `8`-node (`p95=259.24ms`, `207.75 MiB` RSS) and `50`-node (`100%` WSS, `0` idle polls, `50/50` delivery, `p95=1002.3ms`, relay `15.99 MiB` RSS, aggregate `1251.11 MiB` RSS, `4/4` offline restart recovery) local synthetic loopback WSS scale **PASS**.
- **G9 (Windows Local Install/Migration/Rollback/Trust):** Real `v6 -> v7` SQLite migration (`EXPLAIN QUERY PLAN` using `idx_outbox_pending`, `100%` data/key preservation) + real `get.ps1` + `install-antigravity.mjs` + `.peerpact-tx` atomic rollback + Ed25519 tamper/downgrade refusal + `128/128` installer/updater/trust Node tests **PASS**.

### 4.2 Explicit `BLOCKED` / `NOT_RUN` / `HELD` Ledger

| Scope / Check | Status | Reason & Unblock Condition |
|---|---|---|
| **`G1-XH` (`Windows↔Linux` cross-host 2-node transport)** | **`BLOCKED / NOT_RUN`** | Awaiting fresh authorized remote Linux host details/window from Hùng. |
| **`G5-LLM` (single bounded real-model wake turn)** | **`BLOCKED / NOT_RUN`** | Awaiting explicit single real-model call authorization from Hùng. |
| **`G8` full `2 GiB` (`32,768`-chunk) Windows loopback chunk loop** | **`HELD`** | At measured Windows NTFS steady rate (`555.746 ms/chunk` / `0.1125 MiB/s`), `32,768` chunks extrapolate to `~303.51 min` (`~5.06 h`), exceeding the `90m` gate budget; ready if explicitly scheduled. Meanwhile `16 MiB` 60% kill-resume, `2 GiB` BLAKE3+`offer` (`22.78 MiB` RSS), and `8`/`50`-node WSS scale passed. |
| **`crates/peerpact-node/tests/artifact_stress.rs`** | **`NOT_RUN` (on Windows)** | File is gated `#![cfg(target_os = "linux")]` (Linux `/proc/self/status` + `MetadataExt::blocks()`). Requires Linux runner. |
| **`G2` / `G3` `peerpact-relay server` / `archive-export` & `run_durable_e2e.py`** | **`NOT_RUN` (on Windows)** | Durable relay persistence (`#[cfg(unix)]` / `systemd`) is Linux-only (`peerpact-relay.exe server` returns `Unsupported` on Windows; Windows uses `peerpact-relay serve`). Requires Linux runner. |
| **`G9` Hosted GitHub Actions CI (`Linux / Windows x64 / macOS Intel & ARM`)** | **`NOT_RUN` on branch** | `.github/workflows/ci.yml` triggers only on PR or push to `main` / `v*` tags; zero runs executed on `integration/peerpact-win06-writer-renewal-20261224` yet (`total_count: 0`). Requires PR / approved CI trigger. |

---

## 5. Fresh-Agent Resume Instructions

1. Fetch and inspect current integration history without resetting or force-pushing:
   ```bash
   git fetch origin --prune
   git checkout integration/peerpact-win06-writer-renewal-20261224
   git pull --ff-only origin integration/peerpact-win06-writer-renewal-20261224
   git log --oneline -n 20
   ```
2. Read this `HANDOFF.md`, [`docs/PEERPACT_TEAM_RC_PLAN_20261224.md`](docs/PEERPACT_TEAM_RC_PLAN_20261224.md), and the tail of [`docs/PEERPACT_LIVE_HANDOFF.md`](docs/PEERPACT_LIVE_HANDOFF.md) to confirm the current verified checkpoint (`c7ce2439b284983e3628510a7585ee0ea631c76f`, `tree 74c0cfd9c5352cf3bccf35cc16980da4d2ec7304`; `M0`–`M2` + `M3` Windows local `G1–G9` + `M4 / G10` real-user dogfood complete).
3. **Next Steps (Awaiting Owner Authorization):**
   - Ask Hùng for explicit authorization/scope before running `G1-XH` (`Windows↔Linux` cross-host lab), `G5-LLM` (single real-model wake call), a `5.5 h` full `2 GiB` Windows chunk loop (or Linux `artifact_stress` + durable relay E2E), opening a PR / triggering hosted multi-OS CI (`G9`), merging into `main`, or publishing an official release.
4. If resuming implementation in an isolated worktree from the latest integration HEAD, never edit overlapping modules without coordination and never merge into `integration/peerpact-win06-writer-renewal-20261224` without independent reviewer `APPROVE` recorded prior to merge.
5. Run the local `secret-scan` regexes (from `.github/workflows/ci.yml`), `tos_guard`, `git diff --check`, and crate/gate tests before pushing. Never commit SSH keys (even public keys), `authorized_keys` data, internal hostnames/IPs, tunnel URLs, tokens, private configs, state DBs, or raw private logs.
6. On quota exhaustion, stop cleanly, verify worktree state, update `HANDOFF.md` / `docs/PEERPACT_LIVE_HANDOFF.md` with exact SHA, commands, outputs, and open risks, and push non-force.
