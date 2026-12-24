# PP-WIN-03 · Hai node PeerPact trong mạng thử cục bộ

Bộ thử độc lập, chỉ dùng thư viện chuẩn Python 3.11+ trên Windows hoặc Linux x86_64/aarch64. Các lần chạy có bằng chứng dùng x86_64. Xem [bàn giao và kết quả](HANDOFF.md).

## Ranh giới

- Mỗi lần chạy tạo hai tiến trình node thật, một relay riêng, mạng mô phỏng trên `127.0.0.1` và hai thư mục trạng thái mới. Không có tham số nhận state, địa chỉ đích, port hay thông tin ghép từ bên ngoài. Chỉ chạy từ gói tin cậy.
- Ghép bằng mã tạm một lần trong lab và duyệt hai chiều bằng quyền collaborator. Không tạo Auth Card. Ca `matrix` dùng lại đúng một cặp qua cả ba chế độ. Kiểm tra fingerprint, vai trò và digest toàn bộ pin ở mỗi restart. Mỗi lần gọi khác dùng cặp mới. Chưa kiểm tra phục hồi V2.
- Chỉ dùng MCP loopback của node với danh sách tool giới hạn. Không chạy adapter, gọi `wake_wait`, khởi chạy agent, nạp hook hay gọi model. `peerpact_wait` với timeout 0 là phép lọc sự kiện thông thường. Kết quả này không xác nhận grant, projection, phiên đang hoạt động hay host tiếp tục lượt.
- Các proxy thử nghiệm chỉ chuyển tiếp tới cổng loopback của lab. Ca dedup phát thêm đúng khung Board giả lập vừa nhận trên cùng socket. Ca mất ACK bỏ phản hồi sau khi đầu kia chấp nhận. Sau khi khôi phục đường truyền chỉ node tự xử lý hàng đợi. Không ghi DB, mở khóa nội dung, tạo ACK hoặc biên nhận giả.
- Thu hồi đúng tiến trình con và cổng do lab tạo, xóa state tạm kể cả khi có lỗi. Không dừng theo tên tiến trình. JSON ra stdout, tên bước ra stderr. Mã thoát 1 khi ca thất bại. Xem riêng `first_probe_reliability` vì một probe có thể thành công sau khi thử lại. `release_approval` luôn là `BLOCKED`.

## Chạy trên bản nền

Tại checkout riêng của nhánh này, dùng Rust/Cargo theo repo. Trình build kiểm tra đầu vào theo commit `fb8e8f4f32b71f421406d30cdbd41e1557c50383` và dùng `Cargo.lock`. Dùng `--offline` nếu đã có đủ dependencies.

```sh
python -B -m unittest discover -s tests_e2e/live_acceptance_03 -v
python -B tests_e2e/live_acceptance_03/build_baseline.py --offline
```

Trình build in SHA‑256 của manifest **nền**. Trên Windows PowerShell, thay giá trị mẫu bằng hash của lần build đó và lưu từng JSON vào đường dẫn mới.

```powershell
$lab = 'tests_e2e/live_acceptance_03/run.py'
$manifest = 'target/baseline/debug/pp-win-03.json'
$sha = '<SHA256 nền từ build_baseline.py>'
foreach ($case in 'matrix','lost-peer-ack','lost-peer-ack-warm','lost-server-ack') {
    python -B $lab --baseline --manifest $manifest --manifest-sha256 $sha --volatile-relay --case $case > "target/$case.json"
    Write-Output "$case exit=$LASTEXITCODE"
}
```

Trên Linux dùng `python3` nếu cần. Chạy với relay lưu đĩa mặc định. Bỏ `--offline` khi cần Cargo tải dependency và được phép truy cập registry.

```sh
sha='<SHA256 nền từ build_baseline.py>'
for case_name in matrix lost-peer-ack lost-peer-ack-warm lost-server-ack; do
  python3 -B tests_e2e/live_acceptance_03/run.py --baseline \
    --manifest target/baseline/debug/pp-win-03.json --manifest-sha256 "$sha" \
    --case "$case_name" > "target/$case_name.json"
  echo "$case_name exit=$?"
done
```

Bản nền Windows cần `--volatile-relay`. Chế độ này kiểm tra mailbox khi B khởi động lại và **bỏ qua** độ bền đĩa của server. Dùng relay có lưu đĩa cho ca cần khởi động lại chính relay. Không tự động đổi sang volatile nếu khởi động durable thất bại.

## Điều kiện đạt

| Ca | Quan sát bắt buộc |
|---|---|
| `matrix` | Hai chiều đúng tác giả, nội dung thử, ID, ID gốc của reply. P2P chỉ trực tiếp, Server chỉ qua relay, Hybrid ưu tiên trực tiếp rồi chuyển qua server khi đường trực tiếp hỏng. Mất mạng, khởi động lại và phục hồi không làm đổi pin hoặc khung chờ. Hai Board cuối có cùng 12 ID, không trùng và lưu đủ ACK vận chuyển. |
| Nhắc đích trong `matrix` | B thấy tin không nhắc ai và tin nhắc A trong luồng chung, cả hai bị loại khỏi luồng mentions. Tin chỉ nhắc B xuất hiện đúng một lần dù nhận lại cùng khung. Trả lời từ B liên kết về ID gốc. |
| `lost-peer-ack` | Sau khi B ghi một dòng, cắt phản hồi TCP thật. Khởi động lại hai node trong lúc mất đường. Mở lại, chờ tối đa khoảng 30 giây để A tự nhận ACK, B vẫn một dòng và không có sự kiện nhắc mới. |
| `lost-peer-ack-warm` | Cùng phép thử, giữ nguyên tiến trình khi đường bị cắt nhằm tách ảnh hưởng của restart. |
| `lost-server-ack` | Bỏ phản hồi HTTP 200 của lần nộp qua server. B phải có đúng ID trong khi A vẫn pending. Sau restart hai node và phục hồi đường lên server, kiểm lại cùng khung, ACK và số dòng. |

Khi B dừng trong ca Server của `matrix`, ghi riêng HTTP status, sự hiện diện của `acked_at` và số dòng trong Board của B. Sau khi B hoạt động lại, so ID đầy đủ qua `board_read` và SQLite chỉ đọc, kiểm tra số dòng, tác giả và reply. JSON chỉ có digest ID và khung giả lập, cờ và bộ đếm. ACK TCP, ACK relay, trạng thái outbox, Board đã lưu và biên nhận ký là các mức bằng chứng riêng biệt.

## RC tích hợp và adapter

**Chưa có manifest RC được duyệt.** Không đổi nhãn file nền. Chỉ dùng manifest được Shiro cung cấp qua kênh đã xác thực cùng commit GitHub được phê duyệt và hash từ bên phát hành. Nếu Shiro gửi chính file manifest qua kênh tin cậy, có thể tính digest trên bản gốc đó rồi đối chiếu bản đi kèm gói. Tính lại hash trên một gói chưa biết nguồn không xác nhận xuất xứ.

Đây là cấu trúc đầu vào tạm thời của runner. Khi có manifest chính thức, đối chiếu cấu trúc, tên và đường dẫn thật. Nếu khác, chỉ chỉnh trình đọc và test hợp đồng trước khi chạy. Không tự tạo lại manifest RC, bỏ trường hay thay thế SHA. Tên file phải là `PEERPACT-RC-MANIFEST.json`.

| Trường | Giá trị yêu cầu |
|---|---|
| `schema`, `kind`, `commit` | Số nguyên `1`, chuỗi `rc`, commit GitHub đầy đủ 40 ký tự hex thường, khác nền và trùng `--approved-commit` |
| `os`, `arch` | `windows` hoặc `linux` và `x86_64` hoặc `aarch64`, khớp môi trường và PE/ELF |
| `node`, `relay`, `wake_wait` | Mỗi object có `path` tương đối dùng dấu / trong cùng thư mục gói, `size` số byte, `sha256` 64 ký tự hex thường |
| Tên file | `peerpact-node`, `peerpact-relay` có đuôi `.exe` trên Windows. Adapter có tên `wake-wait-mcp.mjs` và có thể nằm ở `plugin/scripts/` |

Kiểm tra digest của manifest **trước khi parse**, từ chối khóa JSON lặp, sai target, file thiếu, vượt ranh giới, sai kích thước hoặc SHA. Chỉ chạy các bản sao đã xác minh trong thư mục tạm. Kiểm hash node và relay trước các lần start và kiểm lại các artifact khi kết thúc. Yêu cầu dấu hiệu tĩnh `/v1/wake/register-wait`, `/v1/wake/wait`, `wake_wait.v1.` trên node và tên tool cùng đường dẫn wait ở adapter. Các chuỗi này chỉ là sàng lọc, không chứng minh chức năng. Không thực thi adapter.

Mẫu lệnh dành cho gói đã được duyệt và dữ liệu lab mới. Mỗi ca chạy riêng. Chỉ dùng `--volatile-relay` nếu chấp nhận bỏ qua kiểm tra lưu đĩa của server trên môi trường đó.

```sh
python3 -B tests_e2e/live_acceptance_03/run.py \
  --manifest "$approved_package/PEERPACT-RC-MANIFEST.json" \
  --manifest-sha256 "$approved_manifest_sha256" \
  --approved-commit "$approved_github_commit" --case matrix
```

Nếu RC thay đổi ngữ nghĩa ACK, trạng thái outbox hoặc định dạng giao thức, coi assertion không tương thích là vướng mắc cần Shiro xác nhận. Đối chiếu biên nhận đích bằng phép xác minh chính thức tách biệt. Không sửa DB hoặc giảm điều kiện để biến ca lỗi thành PASS.

## Phạm vi hai máy

Không có chế độ nhập địa chỉ máy thật trong runner này. Hai tiến trình trên một Windows hoặc Linux/WSL không đo NAT, mạng liên máy hay khôi phục phiên ghép thật. Các bước cần phê duyệt và bằng chứng cho hai máy độc lập nằm trong [checklist bàn giao](HANDOFF.md#hai-máy-độc-lập). Không trỏ bất kỳ lệnh nào ở đây vào trial.
