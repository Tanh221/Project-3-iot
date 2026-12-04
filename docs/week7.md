# Tuần 7 – Xác thực hai chiều và thiết lập khóa phiên giữa hai thiết bị

## 1. Mục tiêu

Hai thiết bị (device-a, device-b) xác thực lẫn nhau bằng chứng thư do CA cấp ở tuần 5–6, sau đó thỏa thuận được khóa phiên chung. Bản tin bắt tay đi qua MQTT broker (kết nối tới broker vẫn là mTLS). Có cơ chế chống replay.

**Kết quả:** hai thiết bị bắt tay thành công, in ra cùng fingerprint khóa phiên; các kịch bản tấn công đều bị chặn (mục 6, 7).

## 2. Thành phần đã cài đặt

| File | Vai trò |
|---|---|
| `device/handshake.py` | Logic mật mã thuần (không phụ thuộc MQTT/Docker): kiểm tra chứng thư, ký/xác minh, X25519, HKDF, chống replay |
| `device/test_handshake.py` | 10 unit test, gồm các kịch bản tấn công |
| `device/d2d_client.py` | Truyền 3 bản tin bắt tay qua MQTT; vai `init` (device-b) và `resp` (device-a) |
| `docker-compose.yml` | Đổi `command` của hai thiết bị sang `d2d_client.py` |
| `device/Dockerfile` | Thêm `handshake.py`, `d2d_client.py` vào image |
| `scripts/replay_demo.py` | Demo tấn công replay |

## 3. Giao thức bắt tay (3 bản tin)

Chữ ký dùng ECDSA P-256 với khóa riêng tương ứng chứng thư của thiết bị.

```
A (device-b, init)                                   B (device-a, resp)
  | -- HELLO  {id, cert_A, epk_A, nonce_A, ts, sig_A} -->  |
  |                          kiểm tra ts/nonce, cert_A (CA, hạn, CN), sig_A
  | <-- REPLY {id, cert_B, epk_B, nonce_B, ts, sig_B} ---  |   (sig_B ký cả nonce_A)
  | kiểm tra ts/nonce, cert_B, sig_B                       |
  | -- FINISH {id, sig_A2} ------------------------------> |   (sig_A2 ký cả nonce_B)
  |                       kiểm tra sig_A2                  |
  |  shared = X25519(esk, epk_peer) ; HKDF -> k_a2b, k_b2a |
```

- `epk`: khóa công khai X25519 tạm, sinh mới mỗi lần bắt tay.
- Challenge–response: sig_B ký `nonce_A` (A thách B); sig_A2 ký `nonce_B` (B thách A). Mỗi bên chứng minh sở hữu khóa riêng và bản tin là mới.
- Chữ ký bao phủ toàn bộ transcript (id hai bên, `epk`, nonce, ts), mỗi bản tin có nhãn riêng (`HS1`, `HS2`, `HS3`) và các trường có tiền tố độ dài. Nhờ vậy bên thứ ba không thể thay `epk`, không thể phản chiếu bản tin về cho bên gửi.

## 4. Dẫn xuất khóa phiên

```
shared  = X25519(esk_local, epk_peer)
okm     = HKDF-SHA256(shared, salt = nonce_A || nonce_B,
                      info = "p3-session-v1" | id_A | id_B, length = 64)
k_a2b   = okm[0:32]     # A gửi, B nhận
k_b2a   = okm[32:64]    # B gửi, A nhận
```

Mỗi chiều dùng một khóa riêng (tránh dùng cùng khóa/nonce hai chiều khi sang AEAD ở tuần 8). Khóa tạm nên có **forward secrecy**: log cho thấy hai lần bắt tay liên tiếp cho hai fingerprint khác nhau (`16718fac157e5a62`, `8759b65b0150b592`). Fingerprint = 16 ký tự hex đầu của SHA-256 trên hai khóa, chỉ dùng để so sánh, không lộ khóa.

## 5. Chống replay (hai lớp)

1. **Timestamp:** chấp nhận lệch tối đa ±30 giây (`TS_WINDOW_S`).
2. **Cache nonce:** nonce đã thấy trong cửa sổ bị từ chối; nonce hết hạn được dọn khỏi cache.

Cert hết hạn, cert của CA lạ, sai CN (giả danh) đều bị từ chối trước khi kiểm tra chữ ký. Vị trí kiểm tra thu hồi chứng thư (CRL) đã để sẵn trong `verify_peer_cert` cho tuần 9.

## 6. Kiểm thử

`pytest -v device/test_handshake.py` → **10/10 pass**.

| Test | Kịch bản | Kết quả |
|---|---|---|
| happy_path_same_keys | bắt tay bình thường | hai bên cùng khóa, khóa hai chiều khác nhau |
| sessions_differ_each_time | hai phiên liên tiếp | khóa khác nhau (forward secrecy) |
| replay_hello_rejected | phát lại hello | từ chối: nonce đã dùng |
| old_timestamp_rejected | hello có ts cũ 1 giờ | từ chối |
| cert_from_other_ca_rejected | cert do CA lạ ký | từ chối |
| impersonation_cn_mismatch | cert hợp lệ nhưng giả id khác | từ chối: CN không khớp |
| stolen_cert_without_key_rejected | có cert nhưng không có khóa riêng | từ chối: chữ ký sai |
| tampered_ephemeral_key_rejected | MITM thay `epk` | từ chối: chữ ký sai |
| expired_cert_rejected | cert hết hạn | từ chối |
| replayed_reply_from_old_session_rejected | phát lại reply của phiên cũ | từ chối |

## 7. Chạy thực tế trong Docker và demo replay

Log bắt tay (`docker compose logs`):

```
[device-b] gửi hello (lần 1/5) tới device-a
[device-a] hello từ device-b hợp lệ -> gửi reply
[device-b] BẮT TAY XONG với device-a, fingerprint khóa phiên = 16718fac157e5a62
[device-a] BẮT TAY XONG với device-b, fingerprint khóa phiên = 16718fac157e5a62
```

Demo replay (`scripts/replay_demo.py`): attacker nghe topic `hs/device-a/hello`, bắt hello thật khi `device-b` khởi động lại, rồi phát lại hai lần. Log `device-a`:

```
[device-a] TỪ CHỐI bản tin 'hello': nonce da dung (replay)
[device-a] TỪ CHỐI bản tin 'hello': timestamp ngoai cua so (co the replay/lech gio)
```

- Lần 1 (phát lại ngay): timestamp còn trong cửa sổ nhưng nonce đã dùng → chặn bởi cache nonce.
- Lần 2 (sau 35 giây): timestamp quá hạn → chặn bởi cửa sổ thời gian.

*(Chèn ảnh chụp hai terminal tại đây.)*

## 8. Ánh xạ mối đe dọa → cơ chế (cập nhật threat model)

| Mối đe dọa | Cơ chế phòng thủ |
|---|---|
| Replay hello/reply | Timestamp + cache nonce + chữ ký bao phủ nonce hai phía |
| Giả danh thiết bị | Chứng thư do CA ký + CN phải khớp id + chữ ký bằng khóa riêng |
| Đánh cắp chứng thư (không có khóa riêng) | Challenge–response: phải ký nonce mới |
| MITM thay khóa trao đổi | Chữ ký bao phủ `epk` hai bên |
| Lộ khóa dài hạn về sau | Khóa X25519 tạm → forward secrecy |
| Chứng thư bị thu hồi | Chưa làm – tuần 9 |
