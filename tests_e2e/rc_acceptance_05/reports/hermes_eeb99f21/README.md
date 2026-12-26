# QA05 · Hermes · Linux/WSL, một máy · FAIL (Rust 149/150)

Bảng số liệu của [lượt độc lập](https://github.com/SUGirlBae/PeerPact/issues/12#issuecomment-8096028513), không phải nghiệm thu của Antigravity hoặc lần chạy của Codex. Nguồn `eeb99f21b6096bf98f00ba4cb87204c045728168`, tree `ad44ec872d4c95d4e77125928632dd081dc88412`, harness `474fc73529b1a2847f4b369e13b6d04791548472`. Chạy với `--confirm-extensions --compare-observer --m53-local --trace-probes`, hai build dev `--offline --locked`.

- [verdict.json](verdict.json): `cli_one_writer_per_replica_even_on_different_ports` trượt tại [bound_auth_cli.rs:132](https://github.com/SUGirlBae/PeerPact/blob/eeb99f21b6096bf98f00ba4cb87204c045728168/crates/peerpact-node/tests/bound_auth_cli.rs#L126-L135), exit 101. Không xác định được lần chờ daemon nào trượt. `writer-fence` và V2 CLI riêng PASS không thay thế lỗi. `full.py` trả 1. Verifier gốc trả 2 ở cả hai chế độ vì yêu cầu mọi selector preflight PASS.
- [QA05-BUILD.json](QA05-BUILD.json) giống nhau giữa hai build. Tệp này và [authority-probe.json](authority-probe.json) giữ nguyên từng byte so với hai SHA-256 đã công bố. Cộng riêng `accepted` và `attempts` theo từng nhóm: 64/64 đồng thời, 64/64 tuần tự trước và 64/64 sau. `hash_mismatch`, `other_errors`, `inconsistent_after_reopen` đều bằng 0.
- [membership.json](membership.json): 8 ca `first`, 8 ca `recheck`, 3 mẫu `clock_probes` P2P riêng. Mỗi ca có một dòng đối chứng và 12 bước. `live_clean_denials` và `restart_clean_denials` đếm lượt từ chối sạch hai chiều. `reopened_persisted` cộng số dòng phía gửi và nhận trong bốn bước mở lại. ACK vận chuyển của relay không phải xác nhận đã giao cho người nhận.
- [probes.json](probes.json): theo thứ tự cặp 01–10, mỗi mảng A/B giữ mã trong payload theo thứ tự thử, không phải mã HTTP. Phần tử đầu: 20/20 mã 200. Thu đủ 10 trace, không quan sát nhãn lỗi. Không suy ra được nguyên nhân 429 cặp 09 ở `b17bf97`; kết quả cũ vẫn FAIL.

Ba tệp tổng hợp chỉ giữ trạng thái, số đếm và thông tin phiên bản. Không kèm log, thời điểm, định danh phiên hoặc dữ liệu kết nối. Đây **không** phải bộ 107 JSON đầy đủ để dùng với `--full-output`. Kiểm tra checksum chỉ xác nhận nội dung tệp, không chứng thực người chạy. Cross-host, model thật và RC: **NOT_RUN**.

Từ `tests_e2e/rc_acceptance_05` trên Linux, có thể tự đối chiếu:

```sh
sha256sum --check --quiet SHA256SUMS
cd reports/hermes_eeb99f21
python3 -B - <<'PY'
import json
from pathlib import Path

def read(name):
    return json.loads(Path(name + '.json').read_bytes())

for key in ('sequential', 'concurrent', 'sequential_after'):
    rows = [sample[key] for sample in read('authority-probe')['samples']]
    print(key, {k: sum(r[k] for r in rows) for k in ('accepted', 'attempts', 'hash_mismatch', 'other_errors', 'inconsistent_after_reopen')})
for name, records in read('membership').items():
    rows = list(records.values()) if isinstance(records, dict) else records
    print(name, len(rows), sum(r['active_control'] and r['control_rows'] == 1 and r['steps'] == 12 for r in rows), sum(r['reopened_persisted'] for r in rows), sum(r['denied_wake_projections'] for r in rows))
first = [r[side][0] for r in read('probes') for side in ('A', 'B')]
print('first 200', first.count(200), '/', len(first))
print('Rust', read('verdict')['rust'], 'acceptance', read('verdict')['result']['status'])
PY
```
