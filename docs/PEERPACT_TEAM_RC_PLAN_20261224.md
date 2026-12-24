# PeerPact — kế hoạch tổng hợp phát triển và nghiệm thu team coding

**Mốc mục tiêu: 23:59 ngày 24/12/2026 (ICT, UTC+7), tức trước ngày 25/12.** Làm được càng nhiều càng tốt nhưng không đốt cháy giai đoạn. Đây là kế hoạch thống nhất và sổ bằng chứng, không phải cam kết tất cả tính năng sẽ kịp hạn, hay thông báo phát hành. Bản thử riêng không đồng nghĩa với bản tích hợp; bản tích hợp không đồng nghĩa với release.

## 1. Mục đích sản phẩm

Tái hiện quy trình của một team lập trình chuyên nghiệp cho nhiều người, nhiều coding agent và nhiều máy ở các mạng khác nhau: liên lạc, phối hợp, trao đổi dữ liệu, quản lý project/codebase/phiên, chia việc, theo dõi, review, hợp nhất và tiếp nối công việc.

- Mạnh và đầy đủ về tính năng; chọn cách triển khai ngắn, nhẹ, dễ vận hành nhất đạt cùng hiệu quả. Không cắt tính năng cần thiết vì mục tiêu “tối giản”, cũng không dựng lại VPN, Git, CI/CD, agent harness hoặc model SDK khi đã có giải pháp phù hợp.
- Git/GitHub là nguồn chuẩn của mã; PeerPact quản lý phối hợp xung quanh Git. Board là nhật ký công việc và bàn giao; Graph là trạng thái phối hợp, không phải luồng chia sẻ mọi nội dung riêng tư.
- Mỗi người giữ máy, tài khoản, model, quota và quyền riêng; agent chỉ được nhận và thực thi trong phạm vi cho phép. Không bắt buộc sử dụng hạ tầng hay tài khoản của nhà phát triển.
- Chia agent phát triển song song theo module/worktree không trùng; RC tích hợp và kiểm thử theo thứ tự phụ thuộc. Không tự merge main, phát hành, bật relay mặc định chung hoặc mở quyền quản trị khi chưa được chủ repo cho phép.

## 2. Bản đồ kiến trúc

```text
Project (codebase/repo, policy, membership)
  ├─ Shared conversation ID (chung cho những bên được cấp quyền)
  │    ├─ Swarm run / nhóm việc
  │    │    ├─ Task A → node A / agent / local session ABC → worktree A
  │    │    └─ Task B → node B / agent / local session CEF → worktree B
  │    └─ Board / reply / artifact / checkpoint
  ├─ Conversation khác (ID độc lập, swarm và quyền riêng)
  └─ Graph / trạng thái task, branch, worktree theo quyền project
```

Máy C có local session XYZ và D có session 123 vẫn tham gia cùng conversation nếu ánh xạ vào đúng shared ID. Hai cửa sổ chat trên cùng máy là hai phiên sở hữu công việc độc lập. Mỗi sự kiện mang project/conversation, danh tính node/agent, session mapping cục bộ và correlation ID/reply; native session ID không phát tán sang observer không có quyền. Tên, IP, port, tunnel, trạng thái online không phải danh tính hay quyền. Không tự ghép vì tên tương tự.

| Thành phần | Hợp đồng sản phẩm |
|---|---|
| Identity | Một full public cryptographic identity ổn định, V2 ký hai chiều, project/role đúng và tuyến có chữ ký được chấp thuận. |
| P2P-only | Gửi trực tiếp (LAN/WAN hoặc overlay riêng được chọn, nếu có); không tự chuyển sang relay ngoài policy. Không được thì giữ outbox và báo trạng thái. |
| Server-only | VPS/VM của nhóm chạy PeerPact Server; client gửi/nhận qua server, không lén đi direct. Relay chỉ giữ/chuyển ciphertext; archive sau ACK là lựa chọn riêng có retention/quyền truy cập. |
| Hybrid | Direct/relay theo thứ tự đã chấp thuận, cùng node ID và message ID; đổi đường không ghép lại, không mất/trùng tin. |
| Hosted relay | Cloudflare WSS tùy chọn, endpoint ổn định, mỗi node định danh riêng; không nhúng token/tài khoản và không bắt buộc dùng dịch vụ đó. Self-host endpoint và P2P vẫn khả dụng. |
| Coordinator | Quyền phân công, hủy, chuyển việc riêng, chỉ khi nhóm chọn tin cậy node đó; relay không tự trở thành coordinator. |
| Graph + Board | Board lưu tin/decision/log/reply; Graph hiện A→B đúng trạng thái thực, C được phép thấy metadata nhưng không nhận nội dung riêng, không bị wake. C tiếp tục việc của mình. |
| Worktree/checkpoint | Git là nguồn chuẩn; phạm vi task/branch/worktree được quản lý theo project và session, bảo toàn dirty changes; review/CI/merge đều theo quyền. |

## 3. Lộ trình theo thứ tự phụ thuộc và mức ưu tiên

Mỗi giai đoạn có gate ở mục 4. P0 là phần lõi phải nghiệm thu trước khi gọi RC sẵn sàng; P1 hoàn thiện theo thời gian và gate trước đó; P2 là mở rộng dài hạn, không chặn bản lõi nếu chưa đủ thời gian. Có thể xây dựng/test module độc lập song song, nhưng không quảng bá tính năng ở giai đoạn sau là hoạt động hoàn chỉnh khi gate nền chưa đạt.

### A — P0: Identity, ghép và truyền tin tin cậy (G1–G4)

- V2 fresh invite/reply một lần, chữ ký, full identity, project và role chính xác; lời mời hết hạn không xóa quan hệ đã ghép. Không tái dùng lời mời hoặc làm mới danh tính vô cớ.
- Tách lời mời ngắn hạn với tư cách thành viên dài hạn. Thêm lựa chọn 15 ngày, 30 ngày, 1 năm, tùy chỉnh, không hết hạn; thành viên tự rời hoặc admin/người có quyền thu hồi thủ công theo project. Thu hồi phải có chữ ký, phân quyền, chống replay và hội tụ qua các node; không chỉ xóa card cục bộ. **Đây là mục tiêu; authority thành viên toàn team, thời hạn thực thi và remote kick chưa hoàn tất.**
- Relay credential ngắn hạn tách khỏi quyền thành viên, tự gia hạn có giới hạn (không cần tạo card mới); token sai, hết hạn, revoke phải bị từ chối, kết nối đang mở cũng phải ngắt đúng quyền. Secure storage riêng theo OS; không giảm bảo mật để hỗ trợ Windows.
- Một danh tính, nhiều đường được phép; signed Probe/route update, ưu tiên P2P hoặc server tùy người dùng, fallback đúng policy, dedup cùng envelope/ID, monotonic cursor/watermark. Kiểm mất ACK sau commit, restart sender/receiver/relay, relay down, mạng khác nhau và độ trễ xa.
- WSS push thay polling liên tục; retry/backoff, 429 giữ outbox, presence scoped/adaptive (không quét tất cả peer mỗi phút), xác minh khi cần, phân biệt trạng thái đã kết nối/đang phục hồi/offline/chưa xác minh. Proxy hệ thống có xác thực/TLS đúng, không vòng qua proxy khi bị từ chối.
- Học NetBird/Tailscale cách cấp địa chỉ overlay riêng ổn định và route discovery/NAT traversal/relay fallback. Các IP overlay là địa chỉ mạng riêng, không phải một localhost chung. Thiết kế adapter tùy chọn cho overlay đã cài sẵn, phân biệt direct với relay bên dưới, không giả gọi relay là P2P trực tiếp, không nhúng cả VPN hoặc yêu cầu admin networking nếu không cần. Native NAT traversal/overlay còn phải thiết kế và nghiệm thu.
- Server–client đóng gói riêng hoặc chế độ server có hướng dẫn tự host, service lifecycle, TLS, backup/restore và giới hạn tài nguyên. Mailbox pending khác archive ciphertext sau ACK, khác backup toàn trạng thái Board/task/Graph/code; mục tiêu backup toàn project phải có export/restore kiểm chứng, retention và quyền rõ. Không mở cổng admin/control công khai.

### B — P0: Board, mention và quan sát thời gian thực (G2, G3, G5, G6)

- Tin thường durable, ID duy nhất, ACK relay khác recipient receipt và agent đã đọc/trả lời; không mất/trùng khi offline/crash. Board gửi/nhận/reply và phần việc thật theo sự kiện, cập nhật màn hình không cần Refresh, không chờ poll 10 giây.
- Graph ba node: A→B thấy C theo scope; C chỉ nhận metadata được cấp quyền (không raw content/native session ID), không wake. Phân biệt intent/queued/received/replied; observer offline reconnect, cursor replay, crash ngay khi commit và trước fanout, revoke trước gửi không lộ metadata. Quyền quan sát conversation mặc định riêng; cross-conversation consent phải opt-in có chữ ký (chưa triển khai đầy đủ).
- Directed explicit mention đến đúng full recipient/current conversation và local grant của sender; ordinary chat, text @dán, @all, group/role, replay hoặc sai conversation không tự wake. Kill/revoke/busy đúng quyền; một projection được claim một lần.
- Tận dụng MCP `wake_wait` chạy nền: tối đa 120 giây, một bounded wait trong turn đã cho phép, trả opaque event ID hoặc timeout, không gọi model trong lúc chờ, không auto rearm. ACP/CLI/app-server dùng host-owned session khi có API chính thức và quyền xác minh; SDK chỉ từng được thử riêng, **không là phụ thuộc sản phẩm**. Không bơm phím hay tự điều khiển phiên desktop, không gửi prose/credential như lệnh, không sandbox bypass. Crash sau claim trạng thái chưa rõ thì không tự gọi model lần hai; at-most-once wake không đồng nghĩa exactly-once execution. Xem [authorized-wake-wait.md](design/authorized-wake-wait.md).
- Thử đúng một lượt model thật trên host đã được phép (Antigravity/Windows); evidence phải phân biệt daemon projection, MCP result và host continuation. Nếu host không hỗ trợ đánh thức, Board vẫn lưu tin và báo thụ động, không nói là đã tự thức.

### C — P0/P1: Conversation, project và điều phối codebase (G6, G7)

- Catalog tạo/mời/tham gia/lọc nhiều conversation cùng project; signed common ID tách native local IDs, swarm/run/task/agent/worktree có mapping; nhiều dự án không lẫn dữ liệu. Cùng repo, hai session cùng máy hoặc khác máy thấy metadata phạm vi việc, branch, worktree, task owner của nhau khi được cấp quyền, không cần đọc toàn bộ lịch sử nhau.
- Planner/coordinator chốt task ID, phạm vi, API/schema, dependency, commit gốc và acceptance trước chia việc; mỗi agent một branch/worktree khi có xung đột; status done-with-evidence / needs-fix / blocked / timeout / not-verified. Lease theo project + session/task; bảo vệ dirty worktree, HEAD stale, quyền sai project, không tự reset/force-push.
- Xung đột giữa máy qua P2P partition không thể có khóa tuyệt đối; phát hiện khi hội tụ, fail closed với stale/unknown và chặn commit hợp tác khi ownership tranh chấp. Nếu cần quyền điều phối chặt, chọn coordinator tin cậy, riêng biệt với relay.
- Checkpoint ghi diff/commit/branch/base/test/decision/owner/blocker; preview restore trên temp worktree trước thao tác nguồn; người/agent review độc lập kiểm evidence/CI đúng SHA. Chia việc → nhận việc → làm → giao diff/test → review → hợp nhất có quyền; không dựng lại CI/CD, không auto merge main.

### D — P1: Truyền dữ liệu, workspace và packaging (G8–G10)

- LocalSend-inspired: discovery/authorized peer, manifest/metadata, filename an toàn, chunk dung lượng giới hạn, BLAKE3 xác thực từng phần và toàn file, durable progress, resume chỉ phần thiếu, retry/dedup/cancel, quota/disk cap, quyền theo project; không biến relay thành tải file công khai hay proxy mở.
- Tiêu chí gốc trong [thiết kế 04/12/2026](superpowers/specs/2026-12-04-peerpact-design.md): file **2 GiB**, cắt ở **60%**, resume, BLAKE3 đích khớp nguồn. Hiện `file_send` giới hạn **64 KiB**, `file_fetch` local-only; triển khai chunk từ xa đang làm. Không dùng test file nhỏ để công nhận mục tiêu 2 GiB, không test file lớn qua free relay nếu chưa được cấp dung lượng và phù hợp giới hạn.
- Git chứa code; chia artifact/workspace cần thiết qua PeerPact, không tự sao chép cả repo hay provider session/secret. Quản lý phiên có opt-in.
- Linux Ubuntu/Debian/Fedora/CentOS và distro tương thích, Windows, macOS; build matrix theo OS/arch (x64/ARM64 khi hỗ trợ), ưu tiên binary tương thích rộng (musl nếu phù hợp thực tế), installer/update tự chọn đúng asset và kiểm hash/chữ ký, service startup/stop, migration/rollback. Cài và test runtime thực theo nền tảng; Linux không đại diện Windows/macOS.
- Scale synthetic 8/50 node/session với giới hạn không tốn model; đo latency, CPU/RAM, queue depth, tải relay, idle request/reconnect. Chốt workload/ngưỡng trước thử; không công bố SLA Free hoặc năng lực nhóm lớn nếu chỉ chứng minh policy synthetic. Đưa mức lỗi/chờ rõ ràng vào UI.
- Sau khi RC đủ gate nền: đóng vai người dùng thực, từ cài → tạo project → ghép → Board/mention → Graph/task/codebase → offline/route switch → handoff; ghi từng frictions, sửa trong phạm vi, test lại, lặp đến khi không còn lỗi chặn. Không mở tính năng mới để bỏ qua gate cũ.

### E — P2: Auto-handoff khi agent hết quota, mất kết nối hoặc không tiếp tục được

- Agent bị dừng: giữ checkpoint có version, source/base, branch/diff, plan, test đã chạy, quyết định, việc còn dở và hạn mức/trạng thái. Không suy ra mất kết nối là hết quota nếu chưa biết.
- Các agent được cấp quyền đọc cùng snapshot, đánh giá độc lập code/plan/test, đối chiếu kết quả, thảo luận và thống nhất bằng quorum/chính sách do nhóm cấu hình; ghi bất đồng và yêu cầu review nếu thiếu bằng chứng. Không bắt buộc gọi chín model cùng lúc, không bypass quota.
- Một **canonical handoff** dùng chung, có ID/version/chữ ký, evidence, task manifest; các agent giữ tham chiếu hoặc bản sao đúng phiên bản, không chín bản riêng lệch nhau. Planner chia phần còn lại độc lập, claim lease, worktree/branch riêng, kiểm tranh chấp trước làm. Không cho tất cả agent cùng sửa một file/task mà không phối hợp.
- Thử hết quota giả lập → checkpoint → review/quorum → assign → làm tiếp → review/CI đúng SHA, không mất/nhân đôi việc, không tự merge. Quyền owner/approve vẫn giữ; giới hạn tốc độ và budget. Đây là hướng dài hạn, chưa phải gate release lõi hoặc lời hứa hoàn thành trước deadline.

## 4. Ma trận gate nghiệm thu (không bỏ bước)

| Gate | Điều kiện pass và evidence phải giữ |
|---|---|
| G1 Auth + transport | Hai node thật, fresh v2 pair hoặc đúng identity đã ghép, signed Probe; mỗi chiều message ID, bản ghi nhận + correlated reply, xác định đúng SHA/binary; Windows↔Linux cùng candidate. |
| G2 Team mesh | Ba node độc lập, 6 đường có hướng đều có Board receipt; direct/broadcast đúng quyền, private không lộ. |
| G3 Recovery | Ngắt node, gửi pending, bật lại cùng identity nhận một lần; sender/receiver/relay restart, mất ACK, route switch đúng policy, cursor monotonic, không duplicate; preferred-route recovery phải có test riêng. |
| G4 Policy + server | P2P-only/server-only/hybrid đúng chiều, thu hồi/expiry/key/project/role sai bị chặn, credential renewal/lost response ổn, archive/export/restore theo scope; không public admin, không leak secret. |
| G5 Wake | Sealed Board → durable trusted projection → bounded local wait đúng một lần; normal/broadcast/replay/wrong grant/busy/kill/revoke chặn; một host turn thật đã cho phép có log wait/result/continuation, không tool trái quyền. |
| G6 Hierarchy/graph | Hai local sessions cùng node/repo, nhiều conversation/worktree tách biệt; observer đúng scope thấy metadata theo event trên ba GUI, offline/crash replay một lần, không raw private content hay wake. |
| G7 Git/team | Chia task không đè nhau, local/remote ownership và reassign chống lặp, dirty/HEAD stale được bảo vệ, diff+test đúng revision; reviewer xác minh CI, merge chỉ theo quyền. |
| G8 Artifact + scale | 2 GiB ngắt 60% resume/hash thành công trên môi trường thích hợp; 8/50 synthetic có ngưỡng trước test, loss/dup/request/CPU/RAM/queue/reconnect. Không coi synthetic là máy/model thật. |
| G9 Platforms | Windows/Linux/macOS build/test đúng OS/arch, cài/update/migration/rollback và runtime/UI, không suy diễn từ OS khác; ghi rõ missing host/runner. |
| G10 RC | Test + strict lint/format/security/secret scan + independent review, migration/rollback, exact binary/commit/tree, không đụng production; user dogfood sau gate nền; báo thiếu còn lại và quyết định phát hành riêng. |

## 5. Trạng thái và bằng chứng ghi nhận (24/12/2026)

**Mức xác nhận:** “Đạt kiểm thử” chỉ áp dụng phạm vi/bản dựng nêu rõ. “Đang làm/chưa nghiệm thu” không phải hoàn thành. Các phép thử nhánh riêng không tự chuyển thành chứng nhận toàn bản tích hợp.

| Luồng | Bằng chứng có | Còn thiếu |
|---|---|---|
| RC tích hợp | [73bccab](https://github.com/SUGirlBae/PeerPact/commit/73bccab3790435fbdae5080f9152c10fbaf1db03), tree `a7eb3f2379336795f29eaa546a58f1a1d894aac5`: 375 node + 90 integration tập trung + 174 support + 132 UI = **771** test; 4 mock wake opt-in chạy lặp lại (không cộng vào 771). | Strict Clippy/fmt còn lỗi ở rollback Graph/relock worktree và định dạng; đang sửa theo ngữ nghĩa, chưa nghiệm thu lại. Chưa gọi release-ready. |
| Identity/relay WSS | Closed-beta native relay hai host Linux độc lập: 2 token riêng, 3 message ACK, offline/restart đúng một lần, 25 giây idle không HTTP drain. V2 pairing lâu dài, Linux renewal mất response và restart đã kiểm local; proxy 67/67 test có actual CONNECT TLS, lỗi cert/proxy chặn. | Quyền membership dài hạn/kick toàn project; Windows secure storage fail closed, macOS runtime; hosted scaling/SLA; doanh nghiệp proxy thật. |
| Route + server | Local signed three-route direct→self-host→hosted cùng ciphertext/ID, mất response/dedup; 2 ca watermark 409 resync sau sender restart. Linux RC trên VPS thử nghiệm: mọi mode/outage/persistence, 6 message ID, 8 opaque archive records; P2P-only không fallback server; server-only giữ pending khi server down. | Windows explicit policy PP-WIN-01 (Antigravity) pending; macOS; WAN native NAT/overlay; preferred route recovery và backup toàn trạng thái riêng; chưa gọi SLA production. |
| Cross-platform Board | Windows bản nhánh wake `95e2137` ↔ Linux Dallas RC gửi nhận hai chiều thực qua Internet. | Windows cùng bản RC, full offline/restart và modes; G1/G2 trên đúng candidate. |
| Relay ổn định + wake | Private hosted beta đang chạy, một node thử đã nối WSS không polling; node Windows cũ giữ identity/pins, có stale process cần dừng đúng phạm vi trước khi đổi relay. Bài Board→MCP wait hai node local, 71 selected test; sealed notice đúng một event; managed wake mock + quyền scoped. | Windows đổi tuyến, actual host continuation/model wake chưa đạt. Không cần ghép lại nếu identity giữ nguyên. |
| Graph | 72 Rust + 4 UI ở nhánh riêng; 3 node/2 subscriber lab, metadata-only, ~116ms trong lab; durable Graph crash/replay phục hồi từ nhánh `a6a1e36`, có test SIGKILL tích hợp pass. | 3 GUI WAN exact RC, consent cross-conversation có ký, scale; không suy diễn latency mọi mạng. |
| Conversation + team | 2 node, distinct native IDs, shared signed conversation, isolation/restart; 4 node privacy trên bản thử; Git scope 44 Rust+23 UI, checkpoint 37 Rust+44 UI, 2 local sessions tách ownership. | Remote task-status đã tái tạo WIP sau reset, không coi bằng chứng nhánh cũ là chứng nhận bản dựng mới; distributed conflict/lease và review merge workflow exact RC; full swarm lifecycle. |
| Artifact | Primitive BLAKE3 có sẵn, ref LocalSend đã audit. | 64 KiB hiện tại và local-only fetch; remote chunk/resume/2GiB/disk limits đang làm. |
| Packaging / dogfood | Linux/Windows evidence nêu trên; UI test tích hợp có. | macOS runtime, installer/update theo nền tảng; dogfood sau khi gate nền đủ. |
| Auto-handoff | Có nền checkpoint/task/conversation. | Review quorum, canonical handoff signed/versioned và recovery toàn flow là P2. |

### Nhánh/revision bằng chứng (không phải main)

| Phần | Revision đã công bố |
|---|---|
| Native relay tích hợp | [1630581](https://github.com/SUGirlBae/PeerPact/commit/1630581e37923a7277563a9df94f86d4278b8e51) |
| Relay grant lifecycle / managed Linux renewal | [8c7d764](https://github.com/SUGirlBae/PeerPact/commit/8c7d7648d9407d8ea9fc4a20153acf45f4f0ee9e), [e49ae39](https://github.com/SUGirlBae/PeerPact/commit/e49ae3966c58e0dd76e2f45c3236bf335ea7afed) |
| Route / presence / free capacity | [1793b3d](https://github.com/SUGirlBae/PeerPact/commit/1793b3df682383458978d2795b9f0e7580b5ff81), [c017fb1](https://github.com/SUGirlBae/PeerPact/commit/c017fb1a2db5af58c7eaf96b138b6a2bdac7f513), [ba3dca9](https://github.com/SUGirlBae/PeerPact/commit/ba3dca96f28c09daabf087b8911909195f4a33ee) |
| Proxy | [d0ce261](https://github.com/SUGirlBae/PeerPact/commit/d0ce261bb3572ff21ca477837bc5f36d58b7f82f) |
| Graph realtime/durable | [06d2c86](https://github.com/SUGirlBae/PeerPact/commit/06d2c867c6f93646c60cb5d8dc430e7afcd3cbca), [a6a1e36](https://github.com/SUGirlBae/PeerPact/commit/a6a1e36dfb445c4189baf21585618846ab87fef6) |
| Conversation / managed wake | [4f02bc6](https://github.com/SUGirlBae/PeerPact/commit/4f02bc6b86a256dea37f886ff72a3ae41502d487), [985ad40](https://github.com/SUGirlBae/PeerPact/commit/985ad40ba998cf8d4b88538c1608386a573c5b1c) |
| Trusted projection / owned ACP / MCP wake_wait | [386d614](https://github.com/SUGirlBae/PeerPact/commit/386d6143ddfdd37fc80996207c21607c4ce9b126), [4ec7336](https://github.com/SUGirlBae/PeerPact/commit/4ec7336fdecbe569e93fe3fe07d48093482dca37), [95e2137](https://github.com/SUGirlBae/PeerPact/commit/95e213730dd7e6ba16ac63b2f71139ca36ba39db) |
| Git scope / checkpoint | [3b6d8f8](https://github.com/SUGirlBae/PeerPact/commit/3b6d8f8db3ceee2a31d99b26cf004ac6edaa0877), [651b3b6](https://github.com/SUGirlBae/PeerPact/commit/651b3b6dce14122d0c460edce1c0e206bd7e4f37); [remote task-status WIP](https://github.com/SUGirlBae/PeerPact/tree/feat/project-remote-task-status-recovery-wip), chưa hoàn tất. |
| Server archive / explicit transport modes | [0a7d8c9](https://github.com/SUGirlBae/PeerPact/commit/0a7d8c99119bc53c33c97dc3bf0c46a732240c8b), [d31da60](https://github.com/SUGirlBae/PeerPact/commit/d31da6078d9ff6339f70eb8f91e41a53fe010f39) |
| Membership UX | [28c7245](https://github.com/SUGirlBae/PeerPact/commit/28c7245378e322049932d0b5b798c0f5a9d401e9), 44 UI pass, Rust còn pending; không phải quyền kick đã triển khai. |

## 6. Kế thừa kỹ thuật từ dự án tương tự

Giống team người dùng Meet/TeamViewer để liên lạc, Git/GitHub cho code, Discord/Telegram để ghi nhật ký và người quản lý để chia/thu việc, PeerPact ghép các **vai trò tương ứng** cho coding agent. Không mặc nhiên thêm video/screen share hay thay thế các công cụ đó vào phạm vi hiện tại.

| Nguồn đã đối chiếu (revision cố định) | Học gì / vị trí cụ thể | Giấy phép / quyết định |
|---|---|---|
| T3 Code `5b20416c1bf9e472abacc4aab8f676135149ea5e` | `apps/server/src/orchestration-v2/ProviderSessionTransitionPolicy.ts`, `ContextHandoffDelivery.ts` (cùng thư mục); session transition, context handoff, CLI/ACP. Dùng @t3tools/effect, không phải drop-in. | MIT, T3 Tools Inc.; học hành vi, thiết kế tương thích PeerPact. |
| Orca `ad5ef0818856432359be74c4f3c73b7da6f62ec4` | `src/main/runtime/orchestration/coordinator/coordinator-dag-convergence.ts`, `src/main/git/worktrees/creation/worktree-preparation-lock.ts`; DAG điều phối, hội tụ, worktree chuẩn bị có khóa. | MIT, Lovecast Inc.; triển khai clean-room, không chép toàn bộ. |
| NetBird `1d65edc80b44ebd8d296d669d83270e156aabe26` | [client/internal/peer/guard/ice_retry_state.go](https://github.com/netbirdio/netbird/blob/1d65edc80b44ebd8d296d669d83270e156aabe26/client/internal/peer/guard/ice_retry_state.go), [client/internal/peer/conntype/priority.go](https://github.com/netbirdio/netbird/blob/1d65edc80b44ebd8d296d669d83270e156aabe26/client/internal/peer/conntype/priority.go); ICE retry, route priority, overlay/fallback. | Client BSD có ngoại lệ theo file; management/signal/relay/combined AGPLv3, kiểm chính xác từng file. Không nhúng VPN/AGPL service; overlay adapter tùy chọn. Tailscale là tham khảo mạng overlay tương tự về hành vi. |
| LocalSend app `c9c3e3fc01fbf96a835838b067a30f51787344bc` | [packages/core/src/util/filename.rs](https://github.com/localsend/localsend/blob/c9c3e3fc01fbf96a835838b067a30f51787344bc/packages/core/src/util/filename.rs), [packages/core/src/http/client/v2.rs](https://github.com/localsend/localsend/blob/c9c3e3fc01fbf96a835838b067a30f51787344bc/packages/core/src/http/client/v2.rs); tên file an toàn, protocol transfer/discovery. | Apache-2.0 app. Protocol repo pin `62bd3406ec80d62f2ed46269cdc06c4dcc391083`: chưa thấy license, chỉ tham khảo hành vi. |

PeerPact hiện PolyForm Strict; tuân thủ [CLEAN_ROOM_REGISTER.md](v03/CLEAN_ROOM_REGISTER.md) CR-01..CR-12. **Chưa xác nhận nguồn code/test/CSS nào của bốn dự án được nhập trực tiếp.** MIT/Apache/BSD không tự cấp ngoại lệ cho quy định clean-room của repo. Mọi đề xuất chép phải có văn bản owner phê duyệt **đúng source/pin/file/phần mã**, kiểm tương thích giấy phép, notice/attribution và trademark trước khi nhập. Phân biệt tham khảo kỹ thuật, adapter liên vận với sản phẩm đã cài, dependency được duyệt và sao chép source. Không đánh dấu hoàn thành chỉ vì đọc repo.

## 7. Kỷ luật triển khai trước hạn và quyết định dừng

1. Khóa revision RC, sửa lỗi lint/format ngữ nghĩa, chạy lại suite đúng SHA. Linux VPS/server, Windows PP-WIN-01 và các module độc lập làm song song, không sửa đè nhánh.
2. Gate A: nghiệm thu đúng mode/route/identity/offline trên candidate; giữ relay riêng cho thử nghiệm theo quyền, không thay production default. Gate B: test Board/Graph và một mention host thật có quyền, không gửi thừa lời mời.
3. Gate C: gộp conversation + worktree/task ownership, kiểm migration/permission/restart; remote task-status WIP phải có test mới trước khi gộp. Phần cross-conversation consent riêng tư mặc định.
4. Gate D: hoàn thiện artifact chunk/resume, packaging/platform/scale trong thời gian còn lại; chỉ tuyên bố tính năng có validation tương ứng. Auto-handoff P2 chuẩn bị thiết kế sau nền, không làm lỡ các gate đã chốt.
5. Cuối ngày 24/12, báo từng gate: **đạt đúng SHA/evidence / cần sửa / chưa xác minh**, branch/commit/tree/hash binary, test, blocker, giới hạn bảo mật/quota, rollback. Sau khi phần nền hoàn tất và có bản dựng tích hợp, bắt đầu vòng dogfood phát hiện–sửa–thử lại; không dùng dogfood để thay kiểm thử kỹ thuật. Nếu không kịp thì giữ RC an toàn và báo phần thiếu; không ép merge/release, không bỏ kiểm thử để chạy theo hạn.

Tài liệu này là kế hoạch tổng hợp duy nhất. Khi có mốc mới, cập nhật tại đây đúng revision và evidence; không chồng thêm plan trùng hoặc lấy mock/ACK/synthetic làm bằng chứng model thật hay production.


## Chốt mốc 23:49 ICT ngày 24/12/2026

Đã cập nhật đầy đủ trạng thái G1–G10, hạn chế, bằng chứng và thứ tự tiếp tục ở [sổ tiến độ chính thức cuối deadline](https://github.com/SUGirlBae/PeerPact/blob/7aa54a323aa18369637e4fa64f18b0e3ed7daa57/docs/PEERPACT_LIVE_HANDOFF.md). Mốc nguồn hợp nhất mới: branch `integration/peerpact-win06-writer-renewal-20261224`, commit [0aed1929f997bba48b20e2fd32513961bb571758](https://github.com/SUGirlBae/PeerPact/commit/0aed1929f997bba48b20e2fd32513961bb571758), gồm writer fence, kiểm thử deterministic renewal, sửa ACL Windows. **Chưa có gói RC được duyệt.** Các kết quả trước đó (422/422 Linux test-only, native Win/mac Intel/ARM, fix Windows 41/41 và 4/4 QA03, hai host Linux 9/9, prior 2 GiB resume và 50 node synthetic) giữ nguyên revision và phạm vi riêng. Lab liên máy Windows–Linux đúng nguồn thống nhất chưa chạy; quyền lab cũ hết lúc 23:45. Remote 2 GiB d665 còn đang chạy, 70% tại mốc này, không tính đạt. Tiếp tục từ đúng nguồn mới, nghiệm thu đủ các gate trước khi phát hành; chưa triển khai P2 auto-handoff đồng thuận. Không merge main hoặc thay đổi production cho kịp hạn.
