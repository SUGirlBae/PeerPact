# Shiro · xác minh độc lập integration eeb99f21 · 26/12/2026 ICT

Antigravity giữ vai trò lead. HEAD được đối chiếu tại `eeb99f21b6096bf98f00ba4cb87204c045728168`, tree `ad44ec872d4c95d4e77125928632dd081dc88412`. Hai PR #13 và #14 đã merge. Blob roster `ebeb6e994b5805240dcb1043145b0905fc955f65` khớp donor 5d0ba164; blob tools `851f60274f03badc13d79eed65d1b96f9b062a43` khớp donor 5ffd1c9e.

## CI trên đúng HEAD

- [Run 51961020425](https://github.com/SUGirlBae/PeerPact/actions/runs/51961020425): terminal SUCCESS, 23/23 job PASS.
- Đã đọc log thật trên Ubuntu x64/ARM64, Windows, macOS ARM/Intel. Bốn test authority (writer-first, WAL 517 control, orphan/corrupt rejection, rollback watermark, concurrent pins) 20/20 PASS; controlled peer-lock contention 5/5 PASS. Không dùng controlled contention để kết luận nguyên nhân 429 cặp 09.
- QA05 harness riêng `474fc73529b1a2847f4b369e13b6d04791548472` được Shiro kiểm tra độc lập: 63/63 unittest và 414/414 checksum PASS; verifier mặc định exit 0 nhưng acceptance b17bf97 FAIL; require-pass exit 1 và đòi trace trên recording cũ exit 2. Không thay dữ liệu cũ.

## Artifact chính xác và smoke Linux local

[Artifact CI 17917391468](https://github.com/SUGirlBae/PeerPact/actions/runs/51961020425/artifacts/17917391468), 19,419,675 byte; SHA-256 `480cf1fb4250eb7b17099eaa90e7fcab5541aca19043b2f13cf05491935801b0`. Đối chiếu và lưu bản sao riêng, byte-for-byte PASS. Hạn artifact 27/12 14:31:54 UTC.

- node SHA-256 `8b9023cf51fcff28c1371c45933d85d1a2a42cd309a5e03418e634e35e760c89`.
- relay SHA-256 `b953ede7791375105b40de4bd4b00d80bd05d566d0041fb1de211b4c61392e36`.

Linux x86_64, Node.js v24.24.0. Checkout mới đúng SHA/tree; env tách biệt, thư mục lab mới, không có credential hoặc dữ liệu dự án thật. Bản sao harness local riêng được sửa duy nhất để bind peer và relay 127.0.0.1, tắt coldstart/update online; relay chạy `serve --port <ephemeral> --bind 127.0.0.1`. Không thay binary, test assertion hay gate; không push harness local. Dùng đúng hai file test `tests_e2e/bound_auth_ui.test.mjs` và `tests_e2e/tier3_pairwise.test.mjs` và pattern bốn ca sau:

| Ca | Kết quả |
|---|---|
| real bound v2 manual PeerUI exchange and bidirectional Board | PASS |
| tier3_tags_graph_peerui_tag_mutation_round_trip_across_two_live_nodes | PASS |
| tier3_relay_routed_pairing_syncs_tags_and_graph_reports_relay_transport_path | PASS |
| tier3_offline_peer_graph_shows_outbox_then_message_delivered_after_peer_restart | PASS |

Exit 0, 4/4 PASS, 0 fail/skipped/cancelled, 3.740 s. SHA256SUMS node/relay trước và sau PASS; 0 thư mục lab và 0 tiến trình artifact còn lại. SHA-256 log riêng `82f1b20295389ece61a847123b392cd7edc0fc2e4edd5630cf016ac78ebc7d81`.

## Gate

QA05 replay trên exact SHA/tree: NOT_RUN tại thời điểm kiểm tra; cần Antigravity chốt và chạy trên lab độc lập. #11 FAIL lịch sử được giữ, nguyên nhân 429 gốc UNKNOWN. G1-XH và 5 máy thật BLOCKED/NOT_RUN; không có kết nối đã xác thực. G5-LLM NOT_RUN. Không release, merge main, hoặc thay gate. Đây là tài liệu xác minh độc lập trên nhánh riêng, không phải tuyên bố RC PASS.
