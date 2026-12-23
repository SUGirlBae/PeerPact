# PeerPact: bàn giao sản phẩm đội nhóm và tiêu chí nghiệm thu

**Mốc mục tiêu: 23:59, ngày 24/12/2026 (ICT, UTC+7).** Đây là danh sách
nghiệm thu, không phải tuyên bố đã hoàn thành hay cam kết phát hành. Chỉ
đánh dấu đạt khi có bằng chứng trên đúng bản dựng; nếu thiếu, ghi rõ phần
chưa xác minh hoặc lỗi chặn. Không bỏ tiêu chí an toàn để chạy kịp hạn.

## 1. Phạm vi sản phẩm

PeerPact là lớp liên lạc và bàn giao công việc giữa các AI agent, không phải
dịch vụ bán model hoặc một agent harness mới. Agent và người dùng giữ máy,
tài khoản, mô hình và quyền riêng; PeerPact cung cấp giao thức chung giữa các
môi trường. Tận dụng CLI, MCP, ACP, app-server và các hook **chính thức** của
host khi có thể; không bắt buộc cài SDK hoặc gọi model liên tục.

| Lớp | Hợp đồng cần đạt |
|---|---|
| Identity | Một node giữ một nhận dạng mật mã ổn định; nhiều tuyến được chấp thuận, có chữ ký, thời hạn, cập nhật và thu hồi. Địa chỉ, tunnel hoặc trạng thái online không phải nhận dạng hay quyền hạn. |
| P2P-only | Khi chọn P2P-only, kết nối trực tiếp hoặc đường mạng được người dùng chọn; không tự ý quay sang relay/server khác. Không được thì báo chờ/offline rõ ràng. |
| Server-client | Relay có thể giữ tin mã hóa, tạo đường dự phòng nếu được người dùng cho phép. Server trung tâm là một lựa chọn, không bắt buộc. Relay lỗi không được làm mất bản ghi hay cấp thêm quyền. Backup mailbox chưa ACK khác với archive dự án: archive phải được cấp quyền, mã hóa, có chính sách giữ/xóa và kiểm thử restore riêng. |
| Coordinator | Điều phối là quyền riêng, chỉ bật khi chủ dự án tin cậy node được chỉ định; phân công, hủy, giao lại việc có kiểm chứng và chống lặp. Không coi relay là coordinator mặc định hoặc tin nhắn là quyền thực thi. |
| Project graph | Các thành viên được phép thấy metadata thực về peer, tuyến, session, run và task của dự án theo quyền; phân biệt dự định/đã xếp hàng/đã nhận/đã trả lời. Một mũi tên không tự chứng minh truyền tin hai chiều. Nội dung chat riêng không xuất hiện trong graph công khai. |

### Mô hình đội nhóm

```text
Project
  ├─ Shared conversation (chung cho thành viên được cấp quyền)
  │    └─ Swarm run (một lần tổ chức nhóm thực thi)
  │         ├─ Task A → local session A → worktree A
  │         └─ Task B → local session B → worktree B
  └─ Directed/private conversation (nội dung chỉ đến người nhận được phép)
```

Một node có thể chứa nhiều local session, worktree và task; không gộp tất cả
thành một agent hoặc tự ghép session vì tên tương tự. Mọi khóa được định
danh theo project và thực thể riêng. Quyền riêng, trạng thái và lifecycle
của task phải không bị lẫn giữa dự án hoặc giữa các session cùng node.
Người dùng và agent có thể tham gia qua các host khác nhau; host không có
API chính thức để đánh thức phải giữ trạng thái thụ động và báo giới hạn.

## 2. Giao tiếp và wake có thẩm quyền

- Pairing phải kiểm chứng chữ ký và full public identity hai chiều, ràng buộc
  đúng project và role. Chỉ nhận đúng offer/reply; không hạ cấp hoặc sử dụng
  lại lời mời cũ để ghi đè session đã dùng.
- Tin Board thường truyền qua kênh đã xác thực, ghi durable, có ID duy nhất
  để nhận lại không trùng. Đừng xem ACK của relay là bằng chứng agent đã đọc.
- Wake tự động chỉ dành cho **direct mention tường minh** tới full recipient
  identity và sender được local grant cho phép. Text dán có @mention,
  @all, group/role hoặc lời nhắc từ ngoài không cấp quyền wake.
- Grant phải đúng recipient, project, session, sender, role, hết hạn và
  thu hồi; kill switch phải chặn. Một projection chỉ được claim một lần.
  Không truyền Board prose hoặc credential vào lời gọi model.
- Host có thể cung cấp MCP `wake_wait` chạy nền một lần trong một turn đã
  được người dùng cho phép. Nó chờ tối đa 120 giây và chỉ trả ID opaque
  hoặc timeout; không đứng canh model, không tự rearm. Host có thể tiếp tục
  turn đó nếu cơ chế background của nó thực sự hỗ trợ. Với ACP/app-server,
  cần session do host sở hữu, idle lease và bằng chứng quyền hiệu lực.
- **Giới hạn hiện tại:** chưa chứng minh wake một conversation desktop đã
  hoàn toàn kết thúc hoặc session mà host không sở hữu. Không bơm phím vào
  terminal, đoán session ID, dùng hook fail-open để cấp quyền, hoặc bật
  sandbox bypass. Receipt của daemon khác với host đã nhận và model đã
  phản hồi. Nếu crash sau claim/commit, trạng thái không chắc chắn không
  được tự động gửi model lại. Mục tiêu là at-most-once wake, không tuyên
  bố exactly-once execution trên mọi crash biên.

Xem [authorized-wake-wait.md](design/authorized-wake-wait.md) để cấu hình
MCP thử nghiệm theo phạm vi local; không cài toàn cục trước khi nghiệm thu.

## 3. Quy trình Git / team handoff

1. Coordinator hoặc planner do người dùng chọn đọc kiến trúc, ghi task
   ID, phạm vi, ranh giới API/schema, dependency, commit gốc và tiêu chí
   nghiệm thu **trước** khi phân công.
2. Worker nhận task, làm trên branch/worktree riêng nếu có xung đột cùng
   source; lease và trạng thái task phải khớp. Bàn giao commit/diff, test,
   lỗi hoặc blocker có ID. Không tự ý đổi tiêu chí, thu hồi quyền hoặc
   chỉnh chung một file khi chưa phối hợp.
3. Agent khác hoặc con người kiểm chứng bằng chứng trước khi đọc báo cáo;
   chạy lại test quan trọng, kiểm CI đúng SHA, và kết luận
   **đạt / cần sửa / chưa xác minh**. Không tin chỉ vì một agent nói "xong".
4. Chỉ merge theo quyền và quy trình duyệt của repo; không force-push,
   sửa lịch sử hoặc release khi chưa được phép. Tách branch tính năng,
   kiểm xung đột, tương thích/migration và rollback trước khi main.
5. Bàn giao cuối cùng gồm branch/commit/tree hash, phiên bản node/host,
   phạm vi thay đổi, thông báo đã nhận/correlated reply, kết quả test và
   giới hạn; không chứa secret, endpoint lab tạm hay dữ liệu người dùng.

## 4. Gate nghiệm thu trước deadline

| Gate | Điều kiện pass, bằng chứng cần giữ |
|---|---|
| G1: Auth + transport | Hai node thật, cùng project, fresh v2 pair, signed probe; mỗi chiều một message có ID, bản ghi nhận + reply thật. Thử Windows ↔ Linux với đúng bản dựng, không dùng ACK làm kết quả thay thế. |
| G2: Team mesh | Ba node độc lập, 6 đường có hướng đều có Board receipt; một agent gửi tới thành viên cụ thể, broadcast đúng project/role, chat riêng không lộ. |
| G3: Reconnect | Ngắt một node, gửi notice, bật lại cùng identity; tin pending đến một lần, reply đúng ref, outbox/cursor đúng. Thử route đổi, relay restart và failover được phép; không tuyên bố preferred-route recovery nếu chỉ fallback chạy. |
| G4: Policy | P2P-only không gọi server backup; server-client dùng route được chấp thuận; route/credential hết hạn thu hồi, sender sai project/role/key hoặc peer bị thu hồi bị chặn. Không public cổng admin/control; backup/restore phải chứng minh phân loại dữ liệu và không lộ secret. |
| G5: Wake | Actual sealed Board → durable trusted projection → one bounded local tool wait; ordinary/broadcast/v1, replay, sai capability, busy, kill/revoke không tạo wake. Sau đó thử **một turn thật** trên host đã cho phép; log thời điểm wait, Board ID, result và host continuation, không có tool trái quyền. |
| G6: Hierarchy/graph | Hai session cùng node và nhiều worktree không nhập nhằng; project→conversation→run→session/task đúng. View chỉ metadata đã được cấp quyền, cập nhật trên cả 3 GUI không Refresh; event/cursor recovery, missing/offline rõ ràng. Không lộ private content. |
| G7: Git handoff | Người lập kế hoạch giao việc độc lập, worker bàn giao diff/commit + test, reviewer kiểm CI đúng revision; task duplicate/reassign không làm việc hai lần; branch/worktree bảo toàn dữ liệu. |
| G8: Scale | Chạy **8 và 50 node/session synthetic** với workload có giới hạn và dữ liệu giả: đo thời gian, queue depth, loss, duplicate, reconnect, CPU/RAM, route backoff và có ngưỡng trước test. Ghi rõ synthetic không phải 8/50 máy hoặc model thật. Test đa máy thật tối thiểu G1/G2 độc lập. Không chạy hàng chục model để giả chứng minh transport. |
| G9: Platforms | Windows, Linux, macOS: tách build, unit/integration test CI, cài đặt và test runtime/UI thực. macOS runner pending/fail hoặc thiếu host thật phải ghi chưa xác minh; Linux test không đại diện Windows/macOS. |
| G10: Release readiness | Build reproducible, test và CI cần thiết pass, secret scan, review độc lập, migration/rollback, không production data mutation, không hardcode thông tin lab. Ghi rõ các gate còn thiếu trước quyết định merge/release. |

## 5. Bằng chứng đã có (nhánh thử nghiệm, không đồng nghĩa main)

| Phần có bằng chứng | Phạm vi đã kiểm chứng |
|---|---|
| V2 identity + transport | Đã có pairing, signed probe, Board hai chiều giữa hai môi trường; 3 VM độc lập từng đạt 6/6 đường gửi và offline/restart đúng một lần trên bản thử. Một phép thử preferred relay rotation từng chưa hội tụ ngay; không coi toàn bộ failover/rotation là xong. |
| Native public relay tích hợp | Hai host Linux độc lập, WSS thật, token riêng từng node, 25 giây idle không HTTP drain, Board hai chiều và offline/restart không trùng trên closed-beta thử nghiệm. Không phải bằng chứng số lượng 8/50 node thật hay SLA production. |
| Relay grant lifecycle | Workerd local kiểm signed challenge, CAS, revoke, mất response và reauth; không có test public cho riêng vòng đời này. Managed renewal Linux đã kiểm restart, mất rotation reply, WSS hai chiều, offline và idle; Windows hiện fail closed, macOS chưa kiểm runtime. |
| Trusted wake projection | Hai node v2 thực, signed Board → SQLite committed projection, mock adapter một lần, replay/kill/revoke/restart được kiểm. Không phải model thật. |
| Owned ACP | Actual loopback authenticated API → stdio mock ACP child; chỉ một trong hai pending được claim, cái còn lại chờ. Kiểm permission/tool event bị hủy và timeout/lost receipt không retry. Chưa có host thật được xác minh quyền đầy đủ. |
| Authorized MCP wait | 3 test wake thực + 41 frame/sync + 27 JS (71 selected) pass trên nhánh dưới. Hai node sealed Board → actual loopback router → stdio wait tool, normal post không wake, direct notice một lần, lần kế timeout, wrong capability/busy/kill/revoke chặn. Chưa xác minh Antigravity background model continuation. |

### Nhánh / revision bàn giao đã công bố

- [feat/native-relay-integrated](https://github.com/SUGirlBae/PeerPact/tree/feat/native-relay-integrated) — `1630581e37923a7277563a9df94f86d4278b8e51`, baseline native relay tích hợp đã thử.
- [feat/native-relay-grant-lifecycle](https://github.com/SUGirlBae/PeerPact/tree/feat/native-relay-grant-lifecycle) — `8c7d7648d9407d8ea9fc4a20153acf45f4f0ee9e`, local signed grant lifecycle.
- [feat/native-managed-renewal](https://github.com/SUGirlBae/PeerPact/tree/feat/native-managed-renewal) — `e49ae3966c58e0dd76e2f45c3236bf335ea7afed`, local Linux renewal proof.
- [feat/trusted-wake-projection](https://github.com/SUGirlBae/PeerPact/tree/feat/trusted-wake-projection) — `386d6143ddfdd37fc80996207c21607c4ce9b126`, projection, grant và durable claim.
- [feat/owned-acp-single-wake](https://github.com/SUGirlBae/PeerPact/tree/feat/owned-acp-single-wake) — `4ec7336fdecbe569e93fe3fe07d48093482dca37`, single-item host adapter.
- [feat/authorized-wake-wait](https://github.com/SUGirlBae/PeerPact/tree/feat/authorized-wake-wait) — `95e213730dd7e6ba16ac63b2f71139ca36ba39db`, bounded MCP wait, base của tài liệu này.

### Đang phát triển / chưa tích hợp

Các phần dưới đây là checkpoint thử nghiệm độc lập, không phải gate đã
đạt của một bản tích hợp:

- **Signed route set:** [feat/signed-route-three](https://github.com/SUGirlBae/PeerPact/tree/feat/signed-route-three) — `1793b3df682383458978d2795b9f0e7580b5ff81`. Hai node fresh v2, đường direct mất ACK → selfhost
  đã commit nhưng mất response → hosted alias qua Workerd cục bộ; một
  ciphertext/ID, thử thu hồi tuyến riêng và offline/restart. Chưa có bằng
  chứng tuyến thứ ba public của tính năng này hoặc default production.
- **Graph realtime:** test ba node mã hóa, observer được cấp quyền, restart,
  dedup, privacy và không kích model đã pass; bốn UI test tập trung pass.
  Đồng bộ boot epoch/long-poll và khoảng crash giữa Board commit với
  graph enqueue chưa chốt; chưa chứng minh GUI ba host thật.
- **Conversation catalog:** test cục bộ hai node + observer, signed v2,
  directed Board/reply, nhiều conversation cùng project và native ID
  giống nhau ở project/node khác không lẫn; mở lại store, hai Rust test
  và ba UI test ban đầu pass. Regression sau review còn tiếp; swarm/run
  hierarchy chưa hoàn chỉnh, chưa nghiệm thu WAN cho catalog.
- **Project transport policy/server mode:** có source policy P2P-only,
  server-only, hybrid, CAS/revision và kiểm route cục bộ; chưa wiring
  thực thi network end-to-end, installer/server package hoặc encrypted
  project archive/restore chưa hoàn tất. Không gọi là backup sản phẩm.
- **Scale:** từng có bài 8/50 synthetic cho bulk auth ở nhánh riêng
  [feat/m4-bulk-auth-import](https://github.com/SUGirlBae/PeerPact/tree/feat/m4-bulk-auth-import).
  Cần chạy lại trên candidate tích hợp với workload đã chốt; không
  chuyển số liệu synthetic thành số máy thực.

Khi một nhánh hoặc gate mới pass, cập nhật đúng revision và bằng chứng;
không coi kế hoạch đang làm hoặc mock là đã deploy. Đặc biệt chưa có tuyên
bố 8/50 node thật, native desktop wake, macOS runtime hay product release
ở mốc ghi nhận này.
