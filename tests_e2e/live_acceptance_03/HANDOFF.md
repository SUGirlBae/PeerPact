# PP-WIN-03 · Bàn giao nghiệm thu hai node

**Chặn nghiệm thu giao tin khi mất ACK trực tiếp.** Bản nền lưu đúng một tin ở B. Sau khi mất phản hồi gửi về A, việc nối lại đường trực tiếp không làm A hết pending trong 30 giây. Lỗi tái hiện cả khi giữ tiến trình và khi khởi động lại. Các ca lấy lại kết nối trước khi bên nhận ghi được tin vẫn qua.

- Nhánh [test/peerpact-live-acceptance-03](https://github.com/SUGirlBae/PeerPact/tree/test/peerpact-live-acceptance-03) xuất phát trực tiếp từ [`fb8e8f4f32b71f421406d30cdbd41e1557c50383`](https://github.com/SUGirlBae/PeerPact/commit/fb8e8f4f32b71f421406d30cdbd41e1557c50383).
- Mã harness [`d1aac3dee8a888faddb76d745bacee192177bf3c`](https://github.com/SUGirlBae/PeerPact/commit/d1aac3dee8a888faddb76d745bacee192177bf3c) chỉ nằm trong `tests_e2e/live_acceptance_03/`. Không thay source sản phẩm, DPAPI, session V2, biên nhận hay main.
- Mốc chạy 24/12/2026 UTC trên Windows x86_64 và Arch Linux x86_64 trong WSL trên **cùng máy**. Đây là hai lần xây dựng và chạy node/relay thật với mạng loopback mô phỏng. Chưa nghiệm thu hai máy, relay công khai, NAT, cấp quyền wake, adapter live hay model.
- Kết quả chỉ áp dụng cho bản nền. Chưa có manifest và bộ RC được phê duyệt. Không suy rộng kết quả này sang RC hoặc dữ liệu ghép cũ. [Hướng dẫn và hợp đồng manifest tạm thời](README.md).

## Bằng chứng

| Ca | Windows | Linux trong WSL | Tiêu chí |
|---|---|---|---|
| P2P, Server, Hybrid | [PASS](evidence/fb8e8f4/windows/matrix.json) | [PASS](evidence/fb8e8f4/linux-wsl/matrix.json) | 12 ID mỗi bên, 3 reply B→A trỏ đúng gốc, 12 khung khớp ACK đã lưu, 0 trùng, 0 pending sau restart cuối, giữ nguyên 2 danh tính và pin |
| Mất ACK peer, restart A và B | [FAIL](evidence/fb8e8f4/windows/lost-peer-ack.json) | [FAIL](evidence/fb8e8f4/linux-wsl/lost-peer-ack.json) | B báo ghi 1 dòng, A vẫn chưa ghi ACK sau 30 giây nối lại |
| Mất ACK peer, giữ tiến trình | [FAIL](evidence/fb8e8f4/windows/lost-peer-ack-warm.json) | [FAIL](evidence/fb8e8f4/linux-wsl/lost-peer-ack-warm.json) | Vẫn một dòng và một sự kiện nhắc. Lỗi không đòi hỏi restart |
| Mất HTTP 200 sau submit, restart hai node | [PASS](evidence/fb8e8f4/windows/lost-server-ack.json) | [PASS](evidence/fb8e8f4/linux-wsl/lost-server-ack.json) | Cùng digest khung, tự phục hồi, B chỉ có 1 dòng |
| Restart relay khi B offline | NOT RUN | PASS | Windows nền chỉ chạy relay trong bộ nhớ. WSL dừng A và relay, khởi động lại với state relay cũ, sau đó B nhận đúng ID |
| Test độc lập | PASS 18/18 | PASS 18/18 | [Các kiểm tra ngoại tuyến](test_acceptance.py) về manifest, file, listener, cách ly, tool được phép và ghi nhận ACK |
| Biên nhận đích có chữ ký, V2, DPAPI, RC, hai máy | BLOCKED | BLOCKED | Cần gói và phép kiểm tra tương ứng. Không có lệnh gọi model |

Tổng cộng **4 PASS và 4 FAIL** cho bốn kịch bản trên hai hệ. Hai ca mất ACK peer ở Windows ghi nhận lần lượt 20 và 18 phản hồi `hash_mismatch` cho bản có restart và giữ tiến trình. Linux có 15 và 16. Số lần thực tế dao động theo lịch retry. Không có lần ghi lại tin, không tăng số sự kiện nhắc khi nối lại. Sau restart, số event tạm bằng 0 trong lúc Board bền vẫn có 1 dòng. Hai ca mất ACK relay đều ghi HTTP 409 rồi 200 cho cùng digest. Tất cả lượt chốt có `first_probe_reliability=PASS`, `children_stopped=true`, `cleanup=PASS`.

[Danh sách SHA‑256 của 8 báo cáo và 2 manifest nền](evidence/fb8e8f4/SHA256SUMS) có SHA‑256 `1e82f58c3c3d0a44f9e2d9c70216e319614e3759b719d41cb5dff4ea33edbade`. Từ thư mục chứa danh sách, có thể dùng `sha256sum -c SHA256SUMS`. Digest để phát hiện thay đổi file. Git commit và kênh nhận file xác lập nguồn. Mỗi ca sử dụng ID ngẫu nhiên mới.

**Kết quả trong quá trình dựng bộ thử.** Có một lượt Linux thiếu ACK probe B ở Server. Một lượt khác có 408, 408, 408, 429 rồi 200. Có lượt Windows thiếu ACK ngay sau đổi policy. Harness hiện đợi đăng ký, drain và hàng đợi ổn định trước khi đổi chế độ, ghi riêng từng probe bất thường. Chưa chứng minh nguyên nhân gốc của các lỗi gián đoạn. Các lỗi nhận dạng target Windows, đọc số dòng `written` như boolean và trùng cổng lab là lỗi của harness đã sửa trước commit chốt. Bộ thử hiện giữ chỗ cổng, so đúng số nguyên và từ chối địa chỉ listener ngoài dự kiến. Không dùng kết quả của các bản dở dang thay cho 8 JSON trên.

### Tại sao pending và Board có thể khác nhau

1. Trong `matrix`, B đã dừng. Khi A gửi, relay trả HTTP 200 và A có `acked_at`. Truy vấn SQLite chỉ đọc ở B trả 0 cho đúng ID. B khởi động lại mới có 1 dòng. So trường `message_id_sha256` của hai bước trong cùng JSON.
2. Trong `lost-peer-ack`, B đã ghi 1 dòng và phát phản hồi thành công. Proxy cắt phản hồi đầu tiên. Cả hai node khởi động lại khi đường bị chặn. Sau khi mở đường, A tự gửi lại đúng cùng digest khung, B trả `hash_mismatch`, không có lần ghi thêm. A vẫn pending. Điều này giải thích **khả năng** có kết quả khác nhau giữa sender và Board. Không thể dùng ca thử để kết luận nguyên nhân của một dòng lịch sử cụ thể.
3. Trong `matrix`, gửi lặp đúng khung sau lần ghi đầu cũng cho phản hồi từ chối, song phản hồi thành công ban đầu đi được về A. Vì thế ca dedup có thể qua trong khi ca mất ACK thất bại. Không biến lỗi xác thực thành ACK. Không nới kiểm tra chống phát lại.
4. Phân tách quan sát wire, `acked_at` trong outbox, Board đích có đúng ID đã lưu, biên nhận đích đã xác minh và hành động thật của agent. Probe 200 chỉ kiểm tra đường hai chiều. Mỗi tin Board cần bằng chứng gắn với ID riêng.

Shiro có thể bắt đầu từ [vòng nhận và phản hồi TCP](../../crates/peerpact-node/src/peer/server.rs#L2031-L2055), [xử lý khung nhận](../../crates/peerpact-node/src/tools.rs#L12572), [ghi ACK sau submit](../../crates/peerpact-node/src/tools.rs#L15174) và [bộ đếm outbox](../../crates/peerpact-store/src/lib.rs#L969-L1004). Các đường dẫn chỉ vị trí kiểm tra trên bản nền. Chưa xác định nguyên nhân sâu hơn hoặc khẳng định RC còn lỗi. Một kết quả an toàn cần xác minh lại bằng chứng gắn với đúng người gửi, đích, project và ID đã lưu bền. Khung giả, sai phạm vi hoặc sai pin phải tiếp tục bị từ chối.

## Hồ sơ build

Rust 1.100.1, Cargo locked, dev profile, `CARGO_INCREMENTAL=0`, `CARGO_PROFILE_DEV_DEBUG=0`. Windows build offline. WSL build từ archive Git của đúng commit nền. Python Windows 3.13 và Linux 3.14. Ruff 0.14.8 kiểm tra năm file Python và định dạng, PASS. Ba cảnh báo dead code từ relay Windows được giữ nguyên. Không phát hành executable.

| Hệ | Tệp | Byte | SHA‑256 |
|---|---|---:|---|
| Windows | peerpact-node.exe | 72 692 832 | `bfde6cbcee25b4b169a779807465064407aa6a83ff7ca478dbd8699157e20e3d` |
| Windows | peerpact-relay.exe | 25 863 120 | `9ac212da879b63c1124e0c1111c0ddd1204ace33ee10b27bdea7c75037a704bd` |
| WSL | peerpact-node | 39 703 672 | `c0dbd64c358befcb72d431f0ecec35991440e48d89c056d26c537baf623e5039` |
| WSL | peerpact-relay | 5 285 560 | `e8a7ad04deba1e24ba464c3d62bcad0203798c27c1d7587d42242a5ef54a8925` |

[Manifest nền Windows](evidence/fb8e8f4/windows/pp-win-03.json) có SHA‑256 `5f7dd85c31c02fb9d3aa133f6fd3ca69d8aa53cad925f330e341b54c358cd9d0`. [Manifest nền Linux](evidence/fb8e8f4/linux-wsl/pp-win-03.json) có SHA‑256 `c15e680f9c13f904288d44f43021a78332b31ee86b4dd0d0b12d6a72e0e1e330`. Cả hai node nền đều thiếu ba marker tĩnh của wake wait. Không có adapter RC nào được nạp. Các hash này chỉ định danh các file đã đo, build ở môi trường khác có thể cho hash khác.

## Giữ bằng chứng cũ

Chỉ ghi quyết định vào báo cáo đối chiếu độc lập, mặc định **HOLD / UNKNOWN**. Không mở trial để thu thập thêm, không tự cho chạy retry, không xóa hoặc chỉnh hàng đợi, đặt lại identity, cấp lại quyền, phát lại, tạo Auth Card hay ghi giả delivered. Chi tiết audit cá nhân và ID của trial được giữ ngoài Git.

| Bằng chứng | Kết luận và hành động |
|---|---|
| Chỉ có lịch thử, attempts, probe, ACK relay hoặc ACK TCP | Ghi đúng loại và thời điểm. Tiếp tục giữ nguyên cả khi pending bằng 0. |
| Có một ID trên Board người nhận, khớp project, tác giả, cặp full pin, ID ổn định, thread và ánh xạ với hàng gửi | Ghi nhận Board đích đã lưu tại lần quan sát. Ghi rõ nguồn kiểm tra chỉ đọc. Tách kết quả này khỏi biên nhận ký và việc agent xử lý. |
| Biên nhận xác thực gắn với đúng phiên, đích và thao tác lưu bền | Chuyển cho chủ sở hữu quy trình biên nhận đối chiếu. Không ghi đè dữ liệu lịch sử bằng công cụ test. |
| Thiếu ánh xạ, không thấy ID, không có quyền, nhiều bản hoặc ràng buộc khác nhau | Giữ UNKNOWN hoặc đánh dấu xung đột ở hồ sơ riêng. Bảo toàn hai nguồn, không suy đoán theo timestamp. Quyết định xử lý cần phê duyệt riêng. |

## Checklist migration owner-only chưa áp dụng

- [ ] Hùng duyệt cửa sổ, tài khoản đích và kế hoạch rollback. Bảo đảm các writer dừng và không có cơ chế tự phát hàng tồn. Thiếu quyền hoặc không chặn được retry thì dừng.
- [ ] Lập danh mục bằng metadata. Xác minh chủ sở hữu NTFS, SID vận hành và DACL hiệu lực riêng biệt. Kiểm tra thư mục cha, file, liên kết và reparse point. Không thay quyền hàng loạt hay lấy quyền sở hữu để vượt chặn.
- [ ] Sau khi có phép, tạo bản sao lưu được bảo vệ, giữ DB với WAL tương ứng, trạng thái mã hóa, identity, pin, quyền và hạn, project, session, watermark, hàng tồn và ACK. Không xuất bí mật dạng rõ. Kiểm chứng tính toàn vẹn và phục hồi trong khu vực cô lập theo [hướng dẫn SQLite về WAL](https://www.sqlite.org/wal.html).
- [ ] Diễn tập trên bản sao riêng. Đích đúng owner, DACL protected, đúng một allow ACE FullControl cho SID vận hành, OI/CI cho thư mục, không thêm IO/NP hoặc ACE ngoài dự kiến. Đối chiếu [bộ kiểm tra Windows tại nền](../../crates/peerpact-node/src/win_acl.rs#L197) và [tài liệu icacls của Microsoft](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/icacls). Kiểm lại file mới tạo, DB/WAL/SHM, log, cấu hình và đường dẫn có thể thay binary.
- [ ] Antigravity xác nhận DPAPI đọc được sau restart đúng tài khoản trong bài test riêng. Shiro đối chiếu V2, full pin hai chiều, tập ID, liên kết reply, trạng thái grant, bộ đếm và biên nhận trước và sau. Giữ nguyên trạng thái hết hạn và thu hồi. Dừng, giữ bằng chứng và chuyển sang rollback được duyệt khi có lệch.
- [ ] Đối chiếu manifest RC thật, đúng OS/arch, số byte, SHA‑256 từng node, relay, adapter trước khi chạy. So marker wait trên node và tool, route trên adapter. Kiểm tra hành vi wake cần phép riêng. Không chạy trial để thử migration.

## Hai máy độc lập

1. Chờ Hùng duyệt hai máy lab riêng với đường mạng riêng đã cho phép, phiên bản RC và phạm vi thử. Dùng cặp đã ghép được chỉ định. Không dùng trial, không cấp thẻ, không mở cổng công khai hoặc thay relay thật. Dừng nếu có hàng đợi chưa rõ nguồn hay pin khác.
2. Tại mỗi máy xác minh cùng commit và hash đúng theo bản cho nền tảng đó, quyền collaborator, project và full pin chéo trong kênh riêng. Chụp số lượng Board/outbox/biên nhận trước thử. Chỉ dùng dữ liệu mới gắn mã lượt thử.
3. Gửi đúng một Board A→B, ghi ID từ A. Tại B khớp chính xác ID, tác giả, đích và số dòng 1 trước khi reply. B trả lời qua seq cục bộ của chính dòng đó. Tại A phân giải reply về ID gốc, xác nhận đúng một ID trả lời. Tách ACK transport, biên nhận đã xác minh và sự kiện người nhận.
4. Đo riêng mất đường trước lúc nộp và mất phản hồi sau commit. Kiểm tra dedup và hàng đợi sau restart từng máy rồi cả hai. Thử P2P, Server, Hybrid với đường bị cắt có chủ đích trong lab đã duyệt. Giữ cùng danh tính, không tự ghép lại hoặc phát lại thủ công.
5. Thử nhắc đúng agent với bộ thu thụ động. Kiểm soát sai địa chỉ, người gửi, conversation, grant hết hạn/thu hồi, text chứa @, @all, nhóm, replay và trạng thái bận. Không coi lọc inbox thường là phép đánh thức. Không chạy `wake_wait` live hay gọi model khi chưa có phê duyệt riêng cho từng bước.
6. Lưu riêng bằng chứng đã lược dữ liệu nhận diện ở hai bên, kiểm tra cleanup và đối chiếu chéo trước khi kết luận. Nếu có lỗi, dừng phạm vi liên quan và bảo toàn dữ liệu.

## Chuyển giao

- **Shiro** có thể lấy riêng thư mục test từ nhánh này. Chạy trước `lost-peer-ack-warm` rồi `lost-peer-ack` để kiểm tra điểm nghẽn, tiếp theo `lost-server-ack` và `matrix`. Khi có manifest chính thức, xác nhận schema và đối chiếu hash độc lập, chạy lại đủ bốn ca trên đúng RC và ghi evidence ở thư mục khác theo commit. Bổ sung xác minh biên nhận ký và khôi phục phiên V2 trong phạm vi tích hợp do Shiro quản lý.
- **Antigravity** cung cấp bằng chứng DPAPI và owner-only trên Windows trong phạm vi công việc riêng. Không thay đổi các phần này từ nhánh thử.
- **Hùng** giữ quyền phê duyệt các bước trên máy thật, migration và live wake/model. Chưa đề nghị merge hoặc phát hành khi còn ca FAIL hay thiếu bằng chứng cần thiết.
