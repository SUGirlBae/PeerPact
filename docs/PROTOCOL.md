# PROTOCOL — PeerPact wire protocol v1

Trạng thái: **chuẩn hoá**. Nguồn chân lý: `docs/superpowers/specs/2026-12-04-peerpact-design.md` (§5, §6, §9, §11.5, Phụ lục A) và mở rộng P1 Orchestration tại `docs/superpowers/specs/2026-12-06-peerpact-p1-orchestration-design.md`. Thay đổi phá vỡ tương thích phải tăng `PROTOCOL_VERSION`.

```text
PROTOCOL_VERSION     = 1
DATAGRAM_MAX_BYTES   = 512          # [reserved / P2] Giới hạn payload probe liveness (không có UDP data transport trong v0.1.0)
CHUNK_BYTES          = 1_048_576    # 1 MiB mỗi chunk (library primitive peerpact-sync::chunk; 2 GiB wire streaming là [planned / P2])
INLINE_BLOB_LIMIT    = 65_536       # 64 KiB giới hạn inline thực thi trong v0.1.0 cho peerpact_file_send và peerpact_sync_now
MAX_CONTROL_FRAME    = 1_048_576    # 1 MiB payload tối đa một frame control
```

## 1. Khung (framing)

Mọi frame control dùng tiền tố cố định 6 byte, payload theo sau:

| Offset | Kích thước | Trường |
| :--- | :--- | :--- |
| 0 | 1 | `version` (`PROTOCOL_VERSION = 1`) |
| 1 | 1 | `kind` (`FrameKind`) |
| 2 | 4 | `len` — độ dài payload, big-endian `u32` |
| 6 | `len` | payload |

`FrameKind`: `Hello`, `Pair`, `PairAck`, `Board`, `Task`, `Boost`, `Telemetry`, `Chunk`, `ChunkAck`, `Resume`, `Heartbeat`, `Bye` (cố định 12 variant). Các frame mở rộng ánh xạ lên đúng 12 kind này: `PeerFrame::Hello` (tái tạo khoá phiên X25519 tạm thời có chữ ký Ed25519) dùng `FrameKind::Hello`; `PeerFrame::Goal` dùng `FrameKind::Task`; `PeerFrame::GitSync` dùng `FrameKind::Chunk`. **Không** có `PeerFrame::Lease` (lease luôn là intent phối hợp cục bộ, chỉ đọc/ghi qua `file_leases`). Lưu ý trong `v0.1.0`: `peerpact-sync::chunk` chỉ cung cấp các hàm thư viện (`split`/`assemble`), còn `peerpact_file_send` và `peerpact_sync_now` ở runtime cưỡng chế giới hạn inline **64 KiB** (`INLINE_BLOB_LIMIT = 65_536`, trả `ErrorCode::VersionUnsupported` nếu vượt) và `peerpact_git_sync` truyền patch repo qua `.peerpact/git-inbox`; truyền phát nhiều chunk 1 MiB tới 2 GiB trên dây mạng (`Chunk`/`ChunkAck`) là **`[planned / P2, chưa hiện thực trong v0.1.0]`**. Các `FrameKind::Resume` và `FrameKind::Heartbeat` định kỳ trên dây cũng là **`[reserved / P2]`**.

`len > MAX_CONTROL_FRAME` → `VersionUnsupported` (không cấp phát). `header.version ≠ PROTOCOL_VERSION` → kiểm tra trước AEAD để trả `VersionUnsupported` mà không dịch chuyển `recv_counter`. Header hỏng hoặc payload không giải mã/giải tuần tự hoá được (`PeerFrame::decode` gặp variant lạ) → `HashMismatch`, đồng thời `open_frame` khôi phục `recv_counter` qua `Session::snapshot` / `Session::from_snapshot` để phiên không bị kẹt.

### 1.1 Trường mở rộng P1 (tương thích ngược `#[serde(default)]`)

- **`PeerFrame::Board`** (`FrameKind::Board`): bổ sung `mentions: Vec<String>`, `tags: Vec<String>`, `markers: Vec<BoardMarker>` (`{ kind, goal_id?, task_id? }`), `ref_seq: Option<i64>`, `thread_id: Option<String>`. Frame P0 cũ thiếu các trường này vẫn giải mã bình thường.
- **`PeerFrame::Boost`** (`FrameKind::Boost`): bổ sung `round_index: Option<i64>`, `max_rounds: Option<i64>`, `turn_budget: Option<i64>`, `turns_used: Option<i64>`, `conclusion: Option<String>`.
- **`PeerFrame::NodeProfile`** (`FrameKind::Telemetry`): mở rộng hồ sơ AI của node (`project_id`, `fingerprint`, `ai_model`, `ai_provider`, `adapter`, `updated_at_ms`, dùng `#[serde(default)]` để giữ nguyên `FrameKind::ALL == 12` và `PROTOCOL_VERSION == 1`). Khi nhận frame, node bắt buộc kiểm tra ràng buộc người gửi (`fingerprint == author_fp`), từ chối ký tự điều khiển / vi phạm `scan_secrets`, và chỉ cập nhật `peer_profile.<fp>` trong `local_device` khi `updated_at_ms` tăng đơn điệu.
- **`Event` (`peerpact-node`)**: bổ sung `mentions: Vec<String>`, `tags: Vec<String>`, `ref_seq: Option<i64>`, `thread_id: Option<String>`, `channel_subscribed: Option<bool>`.

Ánh xạ lỗi wire → mã Phụ lục A (bảng duy nhất, không có mã thứ 13):

| Tình huống wire | Mã trả về |
| :--- | :--- |
| `version` khác 1, tính năng chưa hỗ trợ | `VersionUnsupported` |
| `len` vượt trần, payload hỏng, chunk sai hash | `HashMismatch` |
| Peer chưa pin trong project | `NotPaired` |
| Peer đã bị thu hồi | `PeerRevoked` |

## 2. Kênh truyền frame hiện thực (§5.3)

QUIC (`quinn`) **không** được sử dụng vì workspace bật `#![forbid(unsafe_code)]` (`unsafe_code = "forbid"`), và không có UDP data transport. Mọi `SealedFrame` (bao gồm `Board`, `Task`, `Boost`, `Telemetry`, `Blob`, `Hello`, `Goal`, `GitSync`) được đóng gói qua cùng lớp frame đã mã hoá ChaCha20-Poly1305 + chữ ký Ed25519 và truyền qua:

| Đường truyền | Mục đích | Cơ chế |
| :--- | :--- | :--- |
| `DirectTcpTransport` | Kết nối trực tiếp giữa hai peer (cổng `8788`) | Luồng TCP có tiền tố độ dài `u32` big-endian (`TunnelWsHttp`) |
| `RelayHttpWsTransport` | Đường qua relay khi bị NAT/firewall | Mailbox tách biệt theo `(project_id, fp)`, xác thực Ed25519 từng peer (+ `PEERPACT_RELAY_TOKEN` tuỳ chọn); gửi qua `POST /v1/relay/submit`, nhận qua `GET /v1/relay/ws` (hoặc polling `GET /v1/relay/drain` không xoá trước), xác nhận bền vững qua `POST /v1/relay/ack` (`delivered_watermark`) hoặc WS `{"ack_watermark": <u64>}` |
| `OfflineOutbox` | Khi không có đường truyền sống | Ghi write-ahead vào bảng `outbox` trong SQLite, `flush_outbox` thử lại tối đa `1 Hz` (`1_000 ms`) cho mỗi peer đích |

## 3. Transport thực tế và chuyển mạch (§5.1, §5.4)

**TCP trực tiếp khi có endpoint, relay HTTP+WS làm dự phòng, outbox khi offline.** Cả `DirectTcpTransport` và `RelayHttpWsTransport` cùng hiện thực `trait Transport` (tại `peerpact-transport`), không có `Probing` hay `TransportSelector`. Ở tầng node (`peerpact-node`), `CompositeSink` điều phối gửi frame theo đúng hai bước:

1. **`DirectTcpTransport` (`TransportKind::TunnelWsHttp`):** Nếu đã đăng ký endpoint TCP trực tiếp cho peer đích và endpoint không nằm trong thời gian cooldown, `CompositeSink` thử gửi qua `DirectTcpSink` trước (`MutexGuard` bảng cooldown được drop trước mọi `.await`). Khi TCP trực tiếp lỗi, endpoint được đánh dấu negative-cache cooldown mặc định **30 s** và tự động fallback sang relay; riêng `ErrorCode::Killed` trả về ngay lập tức, **không** fallback sang relay.
2. **`RelayHttpWsTransport` (`TransportKind::RelayWsHttp`):** `peer::server::spawn()` luôn cài đặt `CompositeSink` (ngay cả khi `PEERPACT_RELAY_URL` rỗng), giữ bộ nhớ đệm `RelayHttpSink` động theo `(relay_url, project_id, to)` dựa trên `peer_relay.<fp>` trong `local_device`. Khi peer B (sau NAT, không có tunnel riêng) nhập thẻ `peerpact-auth` của host A mang URL tunnel, B tự đăng ký và drain mailbox `(project_id, B_fp)` trên tunnel của A; ở chiều ngược lại, nếu `load_peer_relay(&store, B_fp)` là `None`, `CompositeSink` của A fallback về embedded loopback Peer-Ingress Relay (`http://127.0.0.1:<resolved_ingress_port>`) khi tunnel đang bật để giao tiếp E2EE hai chiều qua một tunnel duy nhất. `export_peer_auth`, `import_peer_auth` và thao tác tạo/cập nhật project đều gọi `node.notify_relay_projects()` để đăng ký kịp thời các `project_id` mới.
3. **`OfflineOutbox` (`TransportState::OfflineOutbox`):** Nếu cả hai đường đều thất bại hoặc chưa cấu hình, frame nằm lại an toàn trong bảng `outbox` của SQLite (write-ahead) để `flush_outbox` thử lại theo lịch backoff.

Ở tầng `Node`, `established_peers_for(project_id)` chỉ chọn peer đã thiết lập phiên đúng `project_id`; `seal_for(project_id, to, body)` trả `Ok(None)` nếu phiên của `to` thuộc project khác (chống rò rỉ chéo project). `send_frame_to` hỗ trợ unicast tường minh qua `board_post(to=...)`, `task_propose(unicast=true, assigned_to=...)` và `boost_request(unicast=true, responder_fp=...)`.

`OfflineOutbox` **không** phải trạng thái lỗi: message vẫn được nhận, ghi xuống đĩa, đánh dấu `pending`. Không message nào mất vì peer offline.

## 4. Retry, backoff, circuit breaker (§5.6)

| Tham số | Giá trị | Lý do |
| :--- | :--- | :--- |
| Backoff ban đầu | `250 ms` | Đủ nhanh cho lỗi thoáng qua |
| Hệ số nhân | `2.0` | Chuẩn |
| Jitter | `±30 %` (full jitter) | Tránh đồng bộ hoá đám đông khi cả team mất mạng |
| Trần backoff | `30 s` | Không để peer "ngủ quên" |
| Circuit breaker | `5` lỗi liên tiếp → open `60 s` → half-open `1` request | Tránh đập vào đường đã chết |
| Timeout kết nối TCP / WS handshake | `3 s` | Ngắt sớm để fallback sang relay hoặc outbox |
| Timeout request control | `10 s` | Board message không bao giờ treo vô hạn |
| Cooldown retry `flush_outbox` | `1_000 ms` (`1 Hz` / peer) | Một peer chết không làm nghẽn hoặc bỏ đói các peer khoẻ khác trong outbox |
| Heartbeat wire | `[reserved / P2]` (`2 s` / `3` lần miss → `6 s`) | Struct `HeartbeatMonitor` có sẵn trong `peerpact-transport::heartbeat`, nhưng vòng gửi `FrameKind::Heartbeat` định kỳ chưa nối vào peer loop của `peerpact-node` trong `v0.1.0` |

## 5. Sequencer, resume, outbox (§5.5)

- Mọi message ghi vào `outbox` **trước** khi gửi (write-ahead).
- `msg_id` = UUIDv7 do **bên gửi** sinh; bên nhận dedupe bằng `PRIMARY KEY (msg_id)`.
- `seq` cục bộ trong `v0.1.0` do `Store::next_seq(project_id, channel_id)` của từng replica cấp đơn điệu; vai trò `sequencer` cấp theo lô trên dây mạng là **`[reserved / P2]`**.
- `delivered_watermark` trên Relay (`v0.1.0`): `GET /v1/relay/drain` đọc không huỷ các frame có `delivery_seq > delivered_watermark`; `serve_relay_client` chỉ gọi `POST /v1/relay/ack` (hoặc gửi WS `{"ack_watermark": <u64>}`) sau khi `apply_relay_inbound` ghi bền vững vào SQLite, lúc đó relay mới tăng `delivered_watermark` và cắt tỉa frame cũ.
- Nối lại: `catch_up(since_watermark)` RPC trên dây là **`[reserved / P2, chưa hiện thực trong v0.1.0]`** (trong `v0.1.0`, nối lại qua relay dùng `delivered_watermark` + `drain`/`ws`).
- `RESUME_WINDOW = 256` frame (`peerpact-transport::resume::ResumeWindow`) là **`[reserved / P2 — library primitive, chưa nối vào handshake DirectTcpTransport trong v0.1.0]`**.
- Xoá khỏi outbox khi gửi/ack thành công; hằng số `OUTBOX_RETENTION_DAYS = 7` đã khai báo trong `peerpact-store`, còn job dọn theo TTL `OUTBOX_RETENTION = 7 ngày` là **`[reserved / P2 — chưa lập lịch chạy tự động trong v0.1.0]`**.
- File/blob trong `v0.1.0`: `peerpact_file_send` và `peerpact_sync_now` cưỡng chế giới hạn inline **64 KiB** (`INLINE_BLOB_LIMIT = 65_536`, trả `ErrorCode::VersionUnsupported` nếu vượt) trước khi ghi `blobs` hay `sync.manifest.<project_id>`; `peerpact_git_sync` truyền patch repo qua `.peerpact/git-inbox`. Library primitive `peerpact-sync::chunk` (`split`/`assemble` 1 MiB) kiểm hash BLAKE3 từng chunk và toàn file, còn multi-chunk 2 GiB wire streaming là **`[planned / P2, chưa hiện thực trong v0.1.0]`**.
- **Phân loại lỗi lock SQLite (`StoreError::Busy`):** Lỗi `SQLITE_BUSY` / `SQLITE_LOCKED` được tách thành `StoreError::Busy` (trả về `ErrorCode::RateLimited` kèm gợi ý thử lại thay vì ánh xạ nhầm sang `HashMismatch`); `Store::init` chỉ chạy `schema::migrate` khi `schema_version != "1"`.

### 5.1 Cổng phân quyền `authorize(...)` & kiểm soát đường dẫn trước `sync::apply`

Mọi frame inbound đã giải mã và xác thực chữ ký trong `Node::handle_inbound_frame` đều phải đi qua cổng duy nhất `authorize(role, &opened.body, &opened.header.project_id, &session_project, &self.kill_switch)` **trước** khi gọi `sync::apply`:

1. **Kill switch:** Nếu `kill_switch` đang bật → từ chối ngay ở đầu `handle_inbound_frame` và trong `authorize` với `ErrorCode::Killed`, không ghi DB hay đĩa.
2. **Ràng buộc project:** Kiểm tra cả `header.project_id` và `frame.project_id()` phải khớp chính xác `bound_project_id` của phiên đã pin; sai lệch trả về `ErrorCode::NotPaired` (ngăn tạo project tuỳ ý qua `upsert_project`).
3. **Phân quyền theo `PeerRole` (`Owner` | `Collaborator` | `Observer`):** `Observer` bị từ chối (`ErrorCode::ConsentRequired`) đối với mọi frame thay đổi trạng thái dùng chung (`Board`, `Task`, `Boost`, `Telemetry`, `Blob`, `Goal`, `GitSync`, `MemberTags`), chỉ được phép gửi `PeerFrame::Hello` và `PeerFrame::NodeProfile` (với `apply_node_profile` cưỡng chế ràng buộc người gửi `fingerprint == author_fp` để observer công bố hồ sơ AI của mình trong Swarm Graph mà không leo thang quyền ghi). Mọi lần `authorize` từ chối đều ghi `AuditResult::Denied` vào `audit_log`.
4. **Kiểm tra đường dẫn & bí mật:** Trước khi ghi `blobs`, `artifact_blobs`, hoặc workspace trong `apply_blob` và `file_fetch`, đường dẫn tương đối bắt buộc đi qua `validate_rel_path` + `strip_prefix(&root)` (hoặc `normalize_rel_path`) để thành `&Path` tương đối đã chuẩn hoá trước khi kiểm tra `is_git_internal_path(&Path)` và `is_secret_path(&Path, &SyncConfig)` (cấm truyền `&str` thô). `.peerpact/` nằm trong `DEFAULT_EXCLUDES` mặc định.

## 6. Ghép cặp (§6)

**Ba bước, một mã 6 ký tự, không cấu hình.**

Luồng: `peerpact_pair_create` sinh mã → người dùng B đọc và nhập → `peerpact_pair_join(code, github_username)` → hai node chạy SPAKE2 → challenge 32 byte → B ký Ed25519 → A xác minh ba lớp → `PAIR_OK` hoặc `PAIR_STEPUP`.

**Mã ghép cặp** (§6.2):

| Thuộc tính | Giá trị |
| :--- | :--- |
| Bảng ký tự | `A-Z` bỏ `I, L, O` (23 ký tự) + `2-9` (8 ký tự) = **31 ký tự** |
| Độ dài | `6` → `31^6 ≈ 887 triệu` tổ hợp |
| TTL | `600 s` |
| Dùng một lần | Có; hết hạn hoặc dùng xong phải tạo mã mới |
| Số lần thử sai tối đa | `5`, sau đó mã bị huỷ; mỗi lần sai ghi `audit_log` |
| Phạm vi | Đúng **một** `project_id` + một repo |

**Bắt buộc dùng PAKE.** Mã là mật khẩu đầu vào của SPAKE2, **không bao giờ truyền qua mạng**; kẻ nghe lén không dò offline được vì mỗi lần thử cần một handshake tương tác. Sau handshake, khoá phiên dẫn xuất → chuyển sang X25519/ChaCha20-Poly1305.

**Xác minh GitHub — ba lớp, hai fallback** (§6.3):

| Lớp | Kiểm tra gì | Chống được gì |
| :--- | :--- | :--- |
| L1 — chữ ký Ed25519 | Peer sở hữu private key của device | Giả mạo thiết bị, MITM sau khi pin |
| L2 — `https://github.com/<user>.keys` | Public key của chữ ký nằm trong tài khoản GitHub đã khai | Mạo danh username |
| L3 — Contributors | Username có trong `GET /repos/:owner/:repo/contributors` | Người ngoài xâm nhập dự án |

- **Fallback 1 — PAT.** Repo private hoặc rate limit: B dán GitHub PAT chỉ với scope `public_repo`/`repo:read`, dùng cho **một** request contributors, **không lưu**.
- **Fallback 2 — owner duyệt.** `peerpact_pair_approve --fingerprint 3f9a1c2b --role observer` → thêm fingerprint vào `.peerpact/trusted-peers.toml` và commit, hành động có dấu vết công khai.

- **CLI `pair` & Persistence:** `peerpact-node pair create` / `pair join` chuyển tiếp tới daemon `serve` qua loopback `http://127.0.0.1:<mcp_port>/v1/tools/peerpact_pair_{create,join}` kèm `control.token` (chỉ fallback về `Store` offline khi lỗi kết nối socket `err.is_connect()`, không nuốt lỗi HTTP `401`/`403` hay lỗi protocol). Phiên ghép cặp host (`pair.host_sessions.v1`), `pair.host_request.v1` và `pair.joiner_response.v1` được lưu bền vững trong bảng `local_device` qua các lần chạy CLI/khởi động lại.

Không dùng OAuth GitHub cho app bên thứ ba.

## 7. Danh tính và khoá (§6.4, §6.5)

| Trường | Hiển thị | Ghi chú |
| :--- | :--- | :--- |
| `hostname` | Có (hoặc alias người dùng đặt) | Giúp nhận ra peer |
| `github_username` | Có | Đã xác minh ở §6.3 |
| `os_arch` | Có (`windows-x86_64`, `linux-x86_64`, `macos-aarch64`) | Cần cho env provisioning |
| `fingerprint` | Có | **4 byte đầu của digest BLAKE3 trên Ed25519 public key**, in hex → **8 ký tự** (`peerpact_crypto::FINGERPRINT_BYTES = 4`, `FINGERPRINT_HEX_LEN = 8`) |
| MAC address | **Không bao giờ** | Không truyền, không log |
| IP address | **Không bao giờ** | Không truyền, không log, không xuất hiện trong telemetry |
| Vị trí địa lý, ISP | **Không** | Không thu thập |

`device_hint = BLAKE3(salt_local || mac || hostname)` (`~/.peerpact/device.salt`) là **`[reserved / P2, chưa hiện thực trong v0.1.0]`** — khi hiện thực sẽ chỉ lưu cục bộ và không gửi đi.

Khoá: device keypair Ed25519 trong `~/.peerpact/identity.key` (`0600`), không bao giờ rời máy. Session key X25519 ECDH → HKDF-SHA256, làm mới mỗi `24 h` hoặc `1 GiB` (whichever first). Content key mỗi project một khoá ChaCha20-Poly1305, bọc bằng session key, lưu trong `projects.content_key_wrapped`. Revoke = xoá pin + đóng kết nối + rotate + re-wrap + audit.

## 8. Ba chế độ cộng tác (§9)

### 8.1 Peer Board — tương đương `/swarm` (§9.1)

Envelope chung cho mọi frame:

```json
{
  "v": 1,
  "msg_id": "018f3a2e-9c41-7b23-8a4e-1d2f3b4c5d6e",
  "project_id": "018f3a2e-0000-7000-8000-000000000001",
  "channel": "general",
  "kind": "board",
  "author_fp": "3f9a1c2b",
  "sent_at": 1793775150123,
  "seq": 42,
  "ref_seq": null,
  "body": { },
  "sig": "ed25519:5f3a91c47b0e2d68a1c93f5e7b204d18c6a3f9e072b4d5c81a6f30e9b2d47c5501a8e3f6b9d2c4705a1e8f3b6c9d2047a5e8f1b4c7d0a3e6f9b2c5d8a1e4f"
}
```

Body của board message:

```json
{
  "type": "board",
  "text": "Đã xong route /auth/refresh, đang chờ review. [done]",
  "mentions": ["@mai-laptop"],
  "markers": ["done"],
  "attachments": [
    { "blake3": "b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2", "name": "handoff-auth.md", "size": 18422, "mime": "text/markdown" }
  ]
}
```

Quy ước: `@peer` (`@<alias>`, `@<fp>`) gọi một peer; `@role:<r>` phân giải qua peer đang pin + online trên project (kết hợp `local_role` cục bộ); `@#<channel>` phân giải kênh đã subscribe; `@all` mọi peer trong project — token không phân giải được trả về `[]` (fail-closed, không đánh thức nhầm). Tag chuẩn hoá `^[a-z0-9_-]{1,32}$` (tối đa 16 tag/message, vi phạm trả `ConsentRequired`). Chuỗi trả lời lưu qua cột `messages.ref_seq` hiện hữu (không thêm cột `thread_id` vào 13 bảng STRICT), ánh xạ `thread_id` về `seq` gốc của cây trả lời (tối đa 64 hop).

`peerpact_board_search` luôn lọc `WHERE project_id = ?`, mặc định `AND kind = 'board'` khi không chỉ định `channel` (tách khỏi lịch sử `boost.round`), và dùng `json_valid(body_json)` + `json_type(...) = 'array'` trước khi trích `tag`, `marker` hoặc `thread_id`. `peerpact_channel_join` hỗ trợ `action` (`subscribe` | `unsubscribe` | `mute` lưu tại `local_device`), `peerpact_wait` / `peerpact_inbox` hỗ trợ `mentions_only` và lọc `project_id` / `channel` / `thread_id` / `tags` / `kinds`, còn `peerpact_peer_list` trả `activity_state`: `"working"` | `"waiting"` | `"offline"`.

### 8.2 Structured Task Delegation — tương đương `/teamwork` (§9.2)

```json
{
  "type": "task.propose",
  "task_id": "018f3a2e-1111-7000-8000-000000000010",
  "title": "Thêm rate limit cho POST /auth/login",
  "owned_paths": ["src/routes/auth.rs", "src/middleware/rate_limit.rs"],
  "acceptance": [
    "cargo test rate_limit passes",
    "429 trả về sau 10 request / 60s / IP",
    "không thay đổi chữ ký hàm public hiện có"
  ],
  "constraints": {
    "max_files": 4,
    "forbidden_paths": ["migrations/", "Cargo.lock"],
    "deadline_hint": "2026-12-05T10:00:00Z"
  },
  "author_fp": "3f9a1c2b",
  "suggested_assignee_fp": "7d2e4f11"
}
```

Vòng đời 9 trạng thái có hướng (`proposed`, `accepted`, `declined`, `active`, `blocked`, `submitted`, `verified`, `rejected`, `cancelled`), cưỡng chế đồng nhất bởi `is_valid_task_transition` và CAS `AND state = ?` ở `task_transition` (khi `rows_affected == 0`: không tồn tại → `NotPaired`, đã đổi trạng thái → `VersionUnsupported` kèm gợi ý đọc lại):

- Tạo mới (`from == None`) chỉ hợp lệ với `proposed`.
- Các cạnh hợp lệ: `proposed → accepted | declined | cancelled`; `accepted → active | blocked | submitted | declined | cancelled`; `active → blocked | submitted | cancelled` (**riêng cạnh thu hồi `active → proposed` chỉ mở qua `workflow::reclaim_stale_task` CAS và `apply_task` khi vượt qua kiểm tra C4 — không có MCP tool nào phơi cạnh này**); `blocked → active | submitted | cancelled`; `submitted → verified | rejected | cancelled`; `rejected → proposed | accepted | active | cancelled`; `declined → proposed | cancelled`; `verified` và `cancelled` là trạng thái kết thúc. Chuyển cạnh sai → `ErrorCode::VersionUnsupported`. `peerpact_task_update` chỉ chấp nhận `state` thuộc `{"active", "blocked"}` (`"proposed"` → `ConsentRequired`).
- **Task DAG (`depends_on`):** `task_propose` và `workflow_run` kiểm tra `depends_on` không trỏ thiếu/vòng lặp (`ErrorCode::PathConflict`). `task_accept`, `task_update(state="active")`, `task_submit`, và `swarm_claim_subgoal` bị chặn (`ConsentRequired` + `blocking_deps`) nếu còn dependency chưa `verified`; khi dependency chuyển `verified`, hệ thống phát `task.ready`.
- **Advisory Lease & Chuẩn hoá key:** `file_leases` luôn mang tính chất **cục bộ, có TTL, advisory** (không phát `PeerFrame::Lease`; intent đường dẫn đi theo `Task.contract_json.owned_paths` / `Goal.subtasks_json[]`). Mọi đường dẫn lease qua Lớp 1 `peerpact_proto::canonical_lease_key` tại ranh giới `Store` (chặn `\`/`:` → `PathConflict`; traversal/rỗng/tuyệt đối → `PathEscape`; `.git`/`.peerpact`/`.env*` → `ConsentRequired`) kết hợp Lớp 2 policy tại `peerpact-node` (`validate_rel_path`, `is_git_internal_path`, `is_secret_path`, `SyncConfig::is_excluded`). Người nhận dùng `peerpact_lease_acquire` trước khi ghi.
- **Swarm claim tie-break & Reclaim CAS:** Trong `apply_task`, tranh chấp đồng thời ở `accepted`/`active` có `contract_json.claim = {ts_ms, fp}` chọn `(ts_ms, fp)` nhỏ hơn làm `assignee_fp` và phát `task.claim_conflict`. `workflow::reclaim_stale_task` chạy CAS `WHERE task_id = ? AND state = 'active' AND assignee_fp = ? AND updated_at = ?`, ghi thống nhất `contract_json.reclaim = { pass, dead_owner_fp, reason }` (tới `pass >= 3` chuyển `cancelled`, `assignee_fp = NULL`) và `audit_log.detail_json.ref_seq`. Ở `apply_task` (`ON CONFLICT`), `assignee_fp = CASE WHEN excluded.state IN ('proposed', 'cancelled') THEN excluded.assignee_fp ELSE COALESCE(tasks.assignee_fp, excluded.assignee_fp) END`, đồng thời chỉ xoá `assignee_fp` khi `cancelled` hoặc `lease_expired` (giữ `assigned_to` cho `task_propose` và chuyển tiếp `quota_exhausted`); khi `proposed -> proposed` với `incoming.reclaim.pass <= existing.pass` trả no-op.
- `submitted` kèm `evidence`: danh sách `(path, blake3)`, output test, hoặc `artifact_blobs`.
- Khi chuyển sang `verified` hoặc `rejected`, `assignee_fp` phải khác rỗng và người kiểm (`verifier_fp`) **bắt buộc khác** `assignee_fp` (tự kiểm hoặc thiếu assignee → `ErrorCode::ConsentRequired`).
- `handle_goal_frame` không tin trạng thái `completed` giả mạo từ peer: chỉ chấp nhận khi mọi subtask tồn tại cục bộ với `tasks.state == 'verified'` (hoặc `boost_sessions` cục bộ đã `concluded`).
- `rejected` phải kèm lý do cụ thể, không được rỗng.

### 8.3 Deep Escalation — tương đương `/boost` (§9.3)

```json
{
  "type": "boost.request",
  "boost_id": "018f3a2e-2222-7000-8000-000000000020",
  "question": "Vì sao reconnect TCP/relay làm mất trạng thái đồng bộ?",
  "context_refs": [17, 23, "b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2"],
  "max_rounds": 4,
  "turn_budget": 12,
  "expected_output": "root cause + patch tối thiểu + test tái hiện"
}
```

- `max_rounds ≤ 8`, `turn_budget ≤ 30`. Vượt hoặc cạn ngân sách qua `boost_turns.<boost_id>` trong `local_device` → `state = budget_exhausted` (`ErrorCode::BudgetExhausted`), đồng bộ qua `PeerFrame::Boost`, **không** tự gia hạn. `boost_round` từ chối `turns_delta < 1` (`ConsentRequired`).
- Mỗi vòng tăng `rounds_used` (đồng bộ đơn điệu `MAX` ở `apply_boost`, bảo toàn `question` gốc, không mở lại trạng thái kết thúc `'concluded'`/`'budget_exhausted'`/`'declined'`) và ghi lịch sử vào bảng `messages` trên kênh `<project_id>:boost` với `kind = "boost.round"` (loại trừ khỏi tìm kiếm mặc định của `board_search`). Đến `max_rounds` → `state = concluded` với `conclusion` **bắt buộc**.
- Bên nhận có thể `declined` kèm lý do (thường là `quota_low`) hoặc `counter_offer` giảm ngân sách.
- Kết quả cuối là `boost.result` với `conclusion`, `evidence`, `patch_blobs`.

## 9. Telemetry chủ động — 8 frame (§9.4)

Gửi tự động, không cần agent quyết định:

| Kind | Khi nào | Severity | Trường chính |
| :--- | :--- | :--- | :--- |
| `quota_low` | Agent báo sắp hết quota (hoặc hook ước lượng) | warn | `remaining_hint`, `eta` |
| `quota_exhausted` | Không thể tiếp tục lượt | error | `since`, `blocked_tasks` |
| `network_degraded` | Chuyển transport, RTT vượt ngưỡng, mất gói | warn | `from`, `to`, `rtt_ms`, `loss` |
| `peer_disconnected` | Mất heartbeat > 6 s *(wire `FrameKind::Heartbeat` là `[reserved / P2]`; trong `v0.1.0` dùng khi phát hiện rớt phiên/transport)* | warn | `last_seen_at`, `last_seq` |
| `peer_reconnected` | Nối lại thành công | info | `downtime_ms`, `caught_up_to_seq` |
| `task_stalled` | Task `active` không tiến triển > 15 phút, hoặc xung đột file | warn | `task_id`, `reason` |
| `task_error` | Lỗi thực thi, verify fail 3 lần, chunk hỏng | error | `task_id`, `error_code`, `detail` |
| `env_mismatch` | Doctor phát hiện thiếu/hỏng môi trường | info | `overall`, `missing` |

`quota_exhausted` là quan trọng nhất: nó cho đối tác biết **đừng chờ**. Trong `apply_telemetry("quota_exhausted")`, chỉ node điều phối (`task.author_fp == node.device_fp`) thực hiện CAS chuyển hướng sang peer online khác (`state = proposed`, gán `assigned_to` và phát `task.reassigned`) hoặc `cancelled` khi `reclaim.pass >= 3`; các replica không phải tác giả chỉ phát `task.reclaimable` cục bộ mà không tự đổi `tasks` để tránh split-brain. Trong `maintenance_tick`, lease chưa hết hạn (`AND expires_at > now`) mới được gia hạn, lease hết hạn bị dọn sạch và kích hoạt `reclaim_stale_task(..., "lease_expired")` cho task bị kẹt.

## 10. Loop-breaker và turn budget (§9.5)

| Giới hạn | Giá trị | Hành vi khi vượt |
| :--- | :--- | :--- |
| Message / phút / peer (`author_fp`) | `30` | Kiểm tra theo `(author_fp, project_id)` sau `authorize` và trước `sync::apply` (trừ `Hello`); vượt trả `RateLimited`, ghi audit |
| Message / giờ / project | `600` | Từ chối, telemetry `task_stalled` |
| Vòng boost | `max_rounds`, ≤ `8` | `BudgetExhausted` |
| Lượt boost | `turn_budget`, ≤ `30` | `BudgetExhausted` |
| Cold-start conversation | `1` / 10 phút / peer, `20` / ngày | Bỏ qua, ghi audit `denied` |
| Tự động trả lời không có quyết định agent | `0` | Kiến trúc: không tồn tại code path |

Nguyên tắc: **hệ thống không bao giờ tự sinh lượt gọi model.** Mọi lượt do Antigravity quyết định trong một turn của nó, hoặc do người dùng khởi xướng.

## 11. MCP tool surface — 51 tool `peerpact_*` (§9.6 & mở rộng M5)

Mọi tool trả `{ok, data}` hoặc `{ok:false, error:{code, message, hint}}` với `code` thuộc 12 mã Phụ lục A. Bề mặt hợp nhất gồm 40 tool gốc (`0..40`) cộng 11 tool mở rộng (`40..51`) cho điều phối tự chủ (`Goal`), Git cục bộ (`Git`), và xuất/nhập auth thủ công (`Auth`).

### Vòng đời & ghép cặp (6)

| Tool | Mục đích |
| :--- | :--- |
| `peerpact_status` | Trạng thái node, transport đang dùng, peer online, kill-switch |
| `peerpact_pair_create` | Tạo mã 6 ký tự cho một project |
| `peerpact_pair_join` | Nhập mã, thực hiện SPAKE2 + xác minh GitHub |
| `peerpact_pair_approve` | Owner duyệt fingerprint với vai trò |
| `peerpact_pair_revoke` | Thu hồi peer, rotate content key |
| `peerpact_peer_list` | Danh sách peer + vai trò + trạng thái |

### Board (5)

| Tool | Mục đích |
| :--- | :--- |
| `peerpact_board_post` | Gửi message (text, mentions, markers, attachments) |
| `peerpact_board_read` | Đọc theo `since_seq`, `channel`, `limit` |
| `peerpact_board_search` | Tìm theo từ khoá, tác giả, marker |
| `peerpact_channel_list` | Liệt kê kênh |
| `peerpact_channel_join` | Subscribe kênh |

### Chờ & hộp thư — chống polling (2)

| Tool | Mục đích |
| :--- | :--- |
| `peerpact_wait` | Long-poll `since_seq`, `timeout_s ≤ 240`, trả `{event:null}` khi hết giờ |
| `peerpact_inbox` | Đọc nhanh các event chưa xử lý, không block |

### Giao việc (6)

| Tool | Mục đích |
| :--- | :--- |
| `peerpact_task_propose` | Đề xuất TaskContract |
| `peerpact_task_accept` | Chấp nhận task được giao |
| `peerpact_task_decline` | Từ chối kèm lý do |
| `peerpact_task_update` | Cập nhật tiến độ, `[stall]`, blocker |
| `peerpact_task_submit` | Nộp kèm evidence |
| `peerpact_task_verify` | Kiểm và đóng task |

### Boost (3)

| Tool | Mục đích |
| :--- | :--- |
| `peerpact_boost_request` | Mở phiên đẩy sâu |
| `peerpact_boost_round` | Gửi một vòng |
| `peerpact_boost_conclude` | Kết luận hoặc từ chối |

### File & blob (4)

| Tool | Mục đích |
| :--- | :--- |
| `peerpact_file_send` | Gửi file từ workspace hoặc bytes |
| `peerpact_file_fetch` | Tải blob theo hash về workspace |
| `peerpact_blob_list` | Liệt kê blob + trạng thái |
| `peerpact_blob_verify` | Kiểm hash cục bộ so với manifest |

### Workspace & sync (7)

| Tool | Mục đích |
| :--- | :--- |
| `peerpact_workspace_bind` | Gán `abs_root` cục bộ cho project |
| `peerpact_workspace_status` | Binding, manifest diff, file đang đồng bộ |
| `peerpact_sync_now` | Kích hoạt đồng bộ ngay |
| `peerpact_lease_acquire` | Giữ quyền ghi một path |
| `peerpact_lease_release` | Nhả quyền ghi |
| `peerpact_conflict_list` | Liệt kê sidecar xung đột |
| `peerpact_conflict_resolve` | Giải quyết và xoá sidecar |

### Môi trường (2)

| Tool | Mục đích |
| :--- | :--- |
| `peerpact_env_doctor` | Báo cáo thiếu/hỏng + plan |
| `peerpact_env_bootstrap` | Chạy plan đã được đồng ý (kèm `plan_sha256` + `consent_token`) |

### Vận hành (5)

| Tool | Mục đích |
| :--- | :--- |
| `peerpact_telemetry_report` | Gửi telemetry thủ công |
| `peerpact_diagnostics` | Health, metrics, log gần nhất, transport history |
| `peerpact_audit_tail` | Đọc `audit_log`, lọc theo actor/action |
| `peerpact_kill_switch` | Dừng mọi hoạt động mạng tức thì |
| `peerpact_probe` | Kiểm tra kết nối tới peer mà không đánh thức agent, trả mã trạng thái kiểu HTTP và ghi ops-log cho mỗi lần kiểm tra |

### Goal & Workflow tự chủ (4)

| Tool | Mục đích |
| :--- | :--- |
| `peerpact_goal_create` | Tạo mục tiêu bền vững (kiểm tra `parent_goal_id` khác rỗng và thuộc cùng `project_id`, sai trả `PathConflict`; tuỳ chọn phân rã và gửi subtask cho peer) |
| `peerpact_goal_list` | Liệt kê goal và tiến độ sub-goal theo `project_id` |
| `peerpact_workflow_run` | Khởi chạy điều phối tự chủ `teamwork`, `swarm`, hoặc `boost` (có `kill_switch.guard()`) |
| `peerpact_workflow_status` | Đọc trạng thái workflow, goal, subtask, lease và kết quả |

### Cộng tác Git cục bộ (5)

| Tool | Mục đích |
| :--- | :--- |
| `peerpact_git_status` | Branch, ahead/behind, danh sách file staged/unstaged/untracked trong workspace |
| `peerpact_git_diff` | Unified diff có giới hạn kích thước (working tree, staged, hoặc `base..head`) |
| `peerpact_git_branch` | `list`, `create`, `switch`, `delete` branch cục bộ (kiểm tra tên branch, không qua shell) |
| `peerpact_git_commit` | Stage các `paths` chỉ định và commit cục bộ (chặn secret trừ khi có đồng thuận) |
| `peerpact_git_sync` | Đóng gói/gửi patch qua `PeerFrame::GitSync` hoặc áp dụng vào `.peerpact/git-inbox/` / nhánh `peerpact/peer-*` |

### Xuất/Nhập Peer Auth thủ công (2)

| Tool | Mục đích |
| :--- | :--- |
| `peerpact_auth_export` | Xuất thẻ peer P2P dạng `.md`, `.txt`, `.json` (chỉ khoá công khai + endpoint; không có secret/Google token) |
| `peerpact_auth_import` | Kiểm tra chữ ký Ed25519 + quét secret, pin peer và thiết lập phiên an toàn |

Tổng: **51 tool** (6 + 5 + 2 + 6 + 3 + 4 + 7 + 2 + 5 + 4 + 5 + 2).

## 12. Mã lỗi — đúng 12 mã (Phụ lục A)

| Code | Ý nghĩa | Agent nên làm gì |
| :--- | :--- | :--- |
| `NotPaired` | Chưa ghép cặp với peer/project | Gọi `peerpact_pair_create`/`join` |
| `PathEscape` | Path ra ngoài workspace | Dừng, báo người dùng, không thử lại |
| `SymlinkRefused` | Symlink bị từ chối | Đổi sang file thường hoặc bật tường minh |
| `LeaseHeld` | Path đang có lease của peer khác | Hỏi qua board, chờ, hoặc chọn path khác |
| `RateLimited` | Vượt giới hạn message | Backoff, không spam |
| `BudgetExhausted` | Hết `max_rounds`/`turn_budget` | Kết luận với những gì có |
| `PathConflict` | Trùng tên khác hoa/thường trên Windows | Hỏi người dùng |
| `HashMismatch` | Blob hỏng sau khi ghép | Tải lại (tối đa 3 lần) |
| `Killed` | Kill-switch đang bật | Dừng, không thử lại |
| `VersionUnsupported` | Peer chạy protocol version khác | Báo người dùng cập nhật |
| `ConsentRequired` | Thiếu đồng thuận cho bootstrap/secrets | Hiển thị plan, xin đồng ý |
| `PeerRevoked` | Peer đã bị thu hồi | Ghép cặp lại nếu được phép |

Không có mã thứ 13. Lỗi tầng wire ánh xạ vào bảng ở §1.

## 13. Cổng và bề mặt HTTP (§4.5)

| Cổng | Bind | Giao thức | Ai gọi |
| :--- | :--- | :--- | :--- |
| `8787` | `127.0.0.1` **only** | MCP Streamable HTTP tại `/mcp`; REST nội bộ `/v1/events/{arm,pending,next,ack}`, `GET /v1/tools`, `POST /v1/tools/{name}`, `GET /v1/deck`, `GET /v1/graph`, `/v1/tunnel/*`, `/v1/node/profile`, `/v1/auth/{export,import}`, `/v1/version`, `/v1/version/check` | Plugin, **PeerUI** (`plugin/sidecars/peer_ui/`), `mcp-stdio-bridge.mjs` & adapter trên cùng máy (bắt buộc Bearer `<control.token>` khi `serve`) |
| `8788` | `0.0.0.0` | Direct length-prefixed TCP (`DirectTcpTransport`) — peer transport | Peer |
| `8789` | `127.0.0.1` **only** (tự fallback sang `127.0.0.1:0` nếu cổng mặc định bận khi không chỉ định tường minh) | Embedded loopback Peer-Ingress Relay (`peerpact_relay::relay_router`: `/health`, `/v1/relay/{register,submit,drain,ack,ws}` với `require_peer_auth: true` + `SealedFrame` E2EE) | `cloudflared` / Tailscale Funnel & Serve (tuyệt đối không trỏ tới `8787`, `8788`, `8790`) |
| `8790` | `127.0.0.1` **only** | `/health` + `/metrics` (mở không token cho healthcheck cục bộ) | Docker healthcheck, `peerpact_diagnostics` |

Trên `peerpact-node serve`, middleware `guard_control_request` trên `127.0.0.1:8787` kiểm tra theo đúng thứ tự: `Host` loopback (`403 forbidden_host`) → `Origin` loopback khi có mặt (`403 forbidden_origin`) → `Authorization: Bearer <control.token>` (`401 missing_control_token` / `403 invalid_control_token` bằng `blake3` constant-time, kiểm **trước** `Content-Type` để không rò `415`) → `POST Content-Type: application/json` (`415 unsupported_media_type`). Mọi route `/v1/*` đều trả envelope chuẩn `mcp::ok(data)` (`{"ok": true, "data": ...}`) hoặc `mcp::err(ErrorCode, message)`. Token đọc theo thứ tự `PEERPACT_CONTROL_TOKEN` > `<data_dir>/control.token` (tự sinh 32 byte ngẫu nhiên = 64 ký tự hex, quyền `0600` trên Unix). PeerUI (`plugin/sidecars/peer_ui/`, entrypoint `SIDECAR_UI_ENTRYPOINT_AUX_PANE`) dùng proxy Node-side `lib/node_client.mjs` giữ `control.token` hoàn toàn ở phía Node và gọi các route REST `/v1/*`.

### 13.1 Các bề mặt REST điều khiển mở rộng (R2–R5)

- **Tunnel Publishing (`/v1/tunnel/*`, chi tiết tại `docs/TUNNEL_PUBLISHING.md`):**
  - `GET /v1/tunnel/status`: trả `TunnelStatus` (`enabled`, `provider`, `mode`, `tailscale_mode`, `status`, `healthy`, `ingress_port`, `public_url`, `static_url`, `effective_url`, `has_token`, `pid`, `started_at_ms`, `checked_at_ms`, `auto_restart`, `last_error`; cache TTL `10_000 ms`).
  - `POST /v1/tunnel/enable`: khởi chạy `cloudflared` ở chế độ `quick` hoặc `named` (`static_url` + token qua env `TUNNEL_TOKEN`).
  - `POST /v1/tunnel/disable`: dừng `cloudflared` hoặc tắt Tailscale `funnel`/`serve`.
  - `GET /v1/tunnel/tailscale-check`: kiểm tra `tailscale status --json` (`installed`, `running`, `logged_in`, `backend_state`, `dns_name`, `public_url`, `auth_url`, `funnel_ready`).
  - `POST /v1/tunnel/tailscale-enable`: bật Tailscale `funnel` hoặc `serve` trỏ tới `127.0.0.1:<ingress_port>`.
- **Connection Diagnostics (`GET /v1/connection/report`, `POST /v1/peers/:fp/reconnect`, `POST /v1/peers/:fp/route`; chi tiết tại `docs/CONNECTION_ARCHITECTURE.md`):**
  - `GET /v1/connection/report` (query `?project_id=...`): trả báo cáo kết nối `{project_id, transport_state, peers_online, outbox_pending, peers:[{fingerprint (8 hex), project_id, display_name, trust_state, online, transport_path, route, endpoint_configured, relay_configured, outbox_pending, last_probe_status, last_probe_latency_ms, last_probe_detail, last_probe_at_ms}], relays:[...]}`.
  - `POST /v1/peers/:fp/reconnect` (`{project_id?: string, timeout_ms?: u64}`): kích hoạt kết nối lại rõ ràng cho peer, trả `probe:{project_id,to,probe_id,status,detail,latency_ms,route,transport_path}`; chỉ `status==200` là ACK đã ký.
  - `POST /v1/peers/:fp/route` (`{endpoint?: string|null, relay_url?: string|null}`): sửa đường đi scoped; vắng mặt = không đổi, `null` = xóa, giá trị = đặt. Ít nhất một thay đổi bắt buộc.
  - Tất cả hoạt động phía sau `guard_control_request` (Host loopback → Origin loopback → Bearer `control.token` → Content-Type); trả envelope `mcp::ok(data)` / `mcp::err(ErrorCode, message)`; không thành công giả mạo dựa trên `/health`.
- **`TunnelStatus` trường bổ sung (`#[serde(default)]`):** `public_probe_status: Option<u16>`, `public_probe_latency_ms: Option<u64>`, `local_probe_ok: Option<bool>`.
- **Hồ sơ AI của Node & Swarm Graph (`/v1/node/profile`, `/v1/graph`, `/v1/deck`):**
  - `GET /v1/node/profile` & `POST /v1/node/profile`: đọc/cập nhật `NodeProfile` cục bộ (`ai_model`, `ai_provider`, `adapter` `<= 128` ký tự, chặn ký tự điều khiển và `scan_secrets`), lưu `local_node_profile` và phát `PeerFrame::NodeProfile` tới các phiên peer đang kết nối.
  - `GraphSnapshot` (`GET /v1/graph` và trường `data.graph` trong `GET /v1/deck`) bổ sung các trường `#[serde(default)]`: `ai_model`, `ai_provider`, `adapter` trên `LocalNodeInfo` & `GraphNode`; `from_model`, `to_model` trên `GraphFlowItem`; cùng các tập hợp `members`, `projects`, `plan`, `conversations`, `overview` (`GraphOverviewSummary` tại `data.graph.overview`, tách biệt hoàn toàn với `WorkflowOverview` ở `data.overview` của `GET /v1/deck`) và `tunnel` (`TunnelStatus`).
- **Quick Connect `peerpact-auth` (`/v1/auth/export`, `/v1/auth/import`):**
  - `POST /v1/auth/export`: gọi `manual_auth::export_peer_auth` (`.md` | `.txt` | `.json`); nếu bỏ trống `relay_url` và tunnel R2 đang hoạt động (`effective_url` hợp lệ), backend tự động chèn `relay_url = effective_url` (`tunnel_injected: true`) và gọi `node.notify_relay_projects()`.
  - `POST /v1/auth/import`: xác thực chữ ký Ed25519, hạn dùng, `scan_secrets`, vai trò chuẩn (`observer` | `collaborator` | `owner`), pin peer, lưu `peer_relay.<fp>`, gắn `RelayHttpSink` động và gọi `node.notify_relay_projects()`.
- **Version & Changelog (`/v1/version`, `/v1/version/check`):**
  - `GET /v1/version` (cache `300_000 ms`) và `POST /v1/version/check` (làm mới cưỡng bức): so sánh `CARGO_PKG_VERSION` với manifest từ `PEERPACT_UPDATE_MANIFEST_URL` (hỗ trợ cả manifest rút gọn và JSON GitHub Releases) và phân tích `CHANGELOG.md` cục bộ (`PEERPACT_CHANGELOG_PATH`); fail-soft khi offline (`PEERPACT_UPDATE_OFFLINE=1`).

Ngoài HTTP loopback, `peerpact-node mcp-stdio` (Linux/WSL/native) và `node plugin/scripts/mcp-stdio-bridge.mjs` (Windows/Docker fallback) cung cấp giao tiếp MCP JSON-RPC 2.0 qua stdin/stdout cho các agent đa nền tảng (`antigravity`, `qoder`, `codex`, `claude-code`, `qwen-code`, `deepseek`, `hermes`) được khai báo trong `plugin/adapters/registry.json`.

Endpoint event hook trên `8787`:
- `GET /v1/events/pending`: đọc `since` tường minh (`since=0` luôn giữ nguyên, chỉ đọc), `cursor=auto&consumer=<name>` đọc cursor từ `local_device` (`hook.cursor.<consumer>` hoặc `coldstart.cursor`), mặc định `0` nếu thiếu cả hai; hỗ trợ lọc `project_id`, `channel`, `mentions_only`, `tag`, `thread_id`. `GET /v1/events/next` giữ nguyên `{ since, timeout }`.
- `POST /v1/events/ack`: nhận `{ seq, consumer? }`, cập nhật đơn điệu bằng một câu lệnh SQL `MAX` vào `local_device`; trả `429 Too Many Requests` (`ErrorCode::RateLimited`) khi `StoreError::Busy`.

Bind `8787` và `8790` vào loopback là biện pháp cứng: không có đường nào để máy khác gọi API điều khiển của node.

## 14. Biến môi trường (Phụ lục B)

| Biến | Mặc định | Ý nghĩa |
| :--- | :--- | :--- |
| `PEERPACT_HOME` | `~/.peerpact` | Thư mục state cục bộ |
| `PEERPACT_PORT_MCP` | `8787` | Cổng API nội bộ (loopback only) |
| `PEERPACT_PORT_PEER` | `8788` | Cổng peer |
| `PEERPACT_PORT_TUNNEL_INGRESS` | `8789` (fallback `0`) | Cổng loopback cho Embedded Peer-Ingress Relay (bề mặt duy nhất cho `cloudflared` / Tailscale) |
| `PEERPACT_PORT_METRICS` | `8790` | Health/metrics |
| `PEERPACT_DATA_DIR` | `/data` (container) | SQLite + blob store |
| `PEERPACT_COLDSTART` | `on` | `off` để tắt hoàn toàn cold-start |
| `PEERPACT_AGENT_ADAPTER` | rỗng | Adapter đánh thức & hồ sơ node (`antigravity`, `agy`, `qoder`, `qodercli`, `codex`, `claude`, `qwen`, `hermes`) |
| `PEERPACT_AI_MODEL` | rỗng | Tên model AI mặc định của node cho `NodeProfile` |
| `PEERPACT_AI_PROVIDER` | rỗng | Tên provider AI mặc định của node cho `NodeProfile` |
| `PEERPACT_COLDSTART_CLI` | rỗng | CLI fallback khi không dùng `ConversationService` |
| `PEERPACT_COLDSTART_ACTIVE_CHECK` | `require` | `require` / `best-effort` / `off` |
| `PEERPACT_CURSOR_FILE` | rỗng | Đường dẫn lưu cursor cold-start (opt-in) |
| `PEERPACT_ACK_CURSOR` | `0` | `1`/`true` để gửi `POST /v1/events/ack` |
| `PEERPACT_LOCAL_ROLE` | rỗng | Role cục bộ cho `@role:<r>` fail-closed wakeup |
| `PEERPACT_SUBSCRIBED_CHANNELS` | rỗng | Danh sách kênh fallback cho `@#<ch>` khi `event.channel_subscribed` vắng mặt |
| `PEERPACT_ACTIVE_WORKFLOW_COOLDOWN_MS` | mặc định peer | Cooldown ngắn hơn cho event workflow chủ động (`task.*`, `goal.*`, `boost.*`), giữ nguyên trần 20/24h |
| `PEERPACT_RECLAIM_EXPIRED_LEASES` | rỗng | Khi truthy, `maintenance_tick` thu hồi ngay task `active` của peer vừa hết hạn lease |
| `PEERPACT_MCP_URL` | `http://127.0.0.1:8787/mcp` | URL đích cho `mcp-stdio-bridge.mjs` |
| `PEERPACT_MCP_CONFIG` | rỗng | Đường dẫn `--mcp-config` truyền cho `qodercli`/`claude` |
| `PEERPACT_RELAY_URL` | rỗng | Relay tự host, ví dụ `https://relay.example` / `http://127.0.0.1:8788` |
| `PEERPACT_CONTROL_TOKEN` | rỗng | Ghi đè Bearer token cho bề mặt điều khiển `127.0.0.1:8787` (mặc định dùng `<data_dir>/control.token`) |
| `PEERPACT_RELAY_TOKEN` | rỗng | Shared Bearer token tuỳ chọn trên `peerpact-relay` (`/v1/relay/*`); `peerpact-node` tự gửi kèm khi cấu hình |
| `PEERPACT_TUNNEL_INGRESS_TOKEN` | rỗng (`None`) | Shared Bearer token tuỳ chọn riêng cho Embedded Peer-Ingress Relay (tách khỏi `PEERPACT_RELAY_TOKEN`) |
| `PEERPACT_CLOUDFLARED_TOKEN` | rỗng | Token Cloudflare Named Tunnel fallback (chuyền qua env `TUNNEL_TOKEN` của process con) |
| `PEERPACT_TUNNEL_STATIC_URL` | rỗng | URL `https://` tĩnh do người dùng tự quản lý ghi đè cho tunnel |
| `PEERPACT_CLOUDFLARED_BIN` | tra cứu `PATH` | Đường dẫn binary `cloudflared` (dùng cho harness test E2E) |
| `PEERPACT_TAILSCALE_BIN` | tra cứu `PATH` | Đường dẫn binary `tailscale` (dùng cho harness test E2E) |
| `PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE` | `0` | Đặt `1` để bỏ qua probe HTTPS công khai trong môi trường test offline |
| `PEERPACT_CHANGELOG_PATH` | tự tìm `CHANGELOG.md` | Đường dẫn file `CHANGELOG.md` cho `/v1/version` |
| `PEERPACT_UPDATE_MANIFEST_URL` | mặc định release feed | URL manifest kiểm tra phiên bản mới (JSON tự host hoặc GitHub Releases) |
| `PEERPACT_UPDATE_OFFLINE` | `0` | Đặt `1` để buộc `/v1/version*` chạy ở chế độ offline fail-soft |
| `PEERPACT_TUNNEL` | `auto` | `auto`/`cloudflare`/`tailscale`/`off` |
| `PEERPACT_LOG_LEVEL` | `info` | `trace`/`debug`/`info`/`warn`/`error` |
| `PEERPACT_KILL_SWITCH` | `0` | `1` để dừng mọi hoạt động mạng |
