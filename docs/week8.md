# Tuần 8 – Mã hóa nhẹ AEAD và ký số cho dữ liệu giữa hai thiết bị

## 1. Mục tiêu

Dùng khóa phiên từ tuần 7 để truyền dữ liệu cảm biến mã hóa và xác thực end-to-end giữa device-b (gửi) và device-a (nhận) qua MQTT; ký số các bản tin quan trọng; so sánh ASCON với AES-GCM và ChaCha20-Poly1305 trên cùng một giao diện.

**Kết quả:** dữ liệu truyền ở dạng bản mã, bên nhận giải mã và xác minh được, các kịch bản tấn công vào gói dữ liệu đều bị chặn (mục 6, 7).

## 2. Thành phần đã cài đặt

| File | Vai trò |
|---|---|
| `device/aead.py` | Giao diện AEAD thống nhất cho ASCON-AEAD128, AES-128-GCM, ChaCha20-Poly1305 |
| `device/ascon.py` | Bản tham chiếu Ascon-AEAD128 theo NIST SP 800-232 (nhóm tác giả ASCON, CC0) |
| `device/secure_channel.py` | Định dạng gói, số thứ tự, cửa sổ chống replay, ký bản tin quan trọng |
| `device/test_secure_channel.py` | 24 unit test mới (tổng 34 cùng test tuần 7) |
| `device/handshake.py` | `Session` giữ thêm `peer_cert` để xác minh chữ ký |
| `device/d2d_client.py` | Sau bắt tay: device-b gửi 10 gói cảm biến, gói thứ 5 là bản tin ký số |
| `device/Dockerfile` | Thêm các module mới vào image |
| `scripts/data_attack_demo.py` | Demo nghe lén, replay, sửa gói |

## 3. Thiết kế

**Dẫn xuất khóa theo thuật toán.** Khóa phiên 32 byte (mỗi chiều một khóa, từ tuần 7) được đưa qua HKDF-Expand với nhãn `p3-aead|<tên thuật toán>`: ASCON và AES-128 dùng 16 byte, ChaCha20 dùng 32 byte. Các thuật toán không dùng chung khóa.

**Nonce** là số thứ tự gói `seq` (8 byte, đệm 0 phía trước cho đủ 12 hoặc 16 byte). Vì mỗi chiều có khóa riêng và `seq` chỉ tăng nên nonce không bao giờ lặp với cùng một khóa.

**Định dạng gói** (header 11 byte, được xác thực qua AAD):

```
ver(1)=1 | alg(1) | type(1) | seq(8) | ciphertext || tag(16)
AAD = header || id người gửi || id người nhận
```

AAD gắn gói với đúng cặp thiết bị và đúng hướng nên không thể sửa header hay phản chiếu gói về người gửi. Kích thước gói: dữ liệu + 11 byte header + 16 byte tag (ví dụ 16 byte dữ liệu → gói 43 byte).

**Chống replay tầng dữ liệu.** Cửa sổ trượt 64 gói: gói trùng bị từ chối, gói đến lệch thứ tự nhẹ vẫn được nhận, gói quá cũ bị từ chối. Cửa sổ chỉ cập nhật sau khi gói xác thực thành công nên gói giả không làm mất `seq` của gói thật.

**Bản tin quan trọng (type 1).** Người gửi ký ECDSA P-256 trên `AAD || payload` bằng khóa riêng của thiết bị rồi mới mã hóa (ký-rồi-mã-hóa); bên nhận giải mã rồi xác minh bằng chứng thư của bên gửi. Ngoài bảo vệ toàn vẹn của AEAD, chữ ký chứng minh nguồn gốc gắn với chứng thư của thiết bị (không chỉ người biết khóa phiên).

## 4. Kiểm thử đơn vị

`pytest -v device/` → **34 passed** (10 test tuần 7 + 24 test tuần 8). Các kịch bản gồm: đi-về hai chiều cho cả 3 thuật toán, payload rỗng và dài, bản mã khác nhau ở mỗi gói, sửa bản mã, sửa header, replay gói trùng, gói đến sai thứ tự, gói quá cũ, gói lỗi không làm mất `seq`, phản chiếu gói, gói từ phiên khác, bản tin ký hợp lệ, chữ ký giả, sai khóa/AAD/nonce.

## 5. Chạy trong Docker

```
[device-b] BẮT TAY XONG với device-a, fingerprint khóa phiên = 0facce5f56da5400, kênh AEAD = ascon-aead128
[device-b] gửi: temp=21.5C seq=1  ->  gói 43 byte: 010100000000000000000055da3c5263...
[device-a] nhận (giải mã OK): temp=21.5C seq=1
...
[device-b] gửi (ký số): ALERT temp=85.0C  ->  gói 117 byte: 0101010000000000...
[device-a] nhận (giải mã OK) [CHỮ KÝ HỢP LỆ]: ALERT temp=85.0C
```

Đổi thuật toán bằng biến môi trường `D2D_ALG` (`ascon-aead128`, `aes128-gcm`, `chacha20-poly1305`).

## 6. Demo tấn công vào dữ liệu

`scripts/data_attack_demo.py` bắt một gói trên broker rồi tấn công. Log `device-a`:

| Kịch bản | Kết quả |
|---|---|
| Nghe lén | Gói chỉ chứa bản mã; không thấy chuỗi `temp` trong gói |
| Phát lại nguyên gói | `TỪ CHỐI gói dữ liệu: seq đã nhận (replay)` |
| Sửa 1 bit bản mã (seq mới) | `TỪ CHỐI ...: xác thực thất bại (tag sai)` |
| Sửa `seq` trong header | `TỪ CHỐI ...: xác thực thất bại (tag sai)` |
| Cắt ngắn gói | `TỪ CHỐI ...: gói quá ngắn` |

Trong khi đó dữ liệu thật vẫn được nhận bình thường. *(Chèn ảnh chụp hai terminal tại đây.)*

Lưu ý khi thiết kế demo: gói giữ nguyên `seq` cũ bị chặn ở lớp replay trước khi tới bước kiểm tra tag, nên các case sửa gói dùng `seq` mới chưa gặp để kiểm tra đúng cơ chế xác thực.

## 7. Ánh xạ mối đe dọa → cơ chế (cập nhật)

| Mối đe dọa | Cơ chế phòng thủ |
|---|---|
| Nghe lén dữ liệu | AEAD (bản mã), khóa phiên riêng từng chiều |
| Sửa dữ liệu trên đường truyền | Tag AEAD bao phủ bản mã và AAD (header, id hai bên) |
| Replay gói dữ liệu | `seq` trong nonce/AAD + cửa sổ trượt 64 gói |
| Phản chiếu gói về người gửi | Khóa khác nhau theo hướng + id người gửi/nhận trong AAD |
| Giả mạo bản tin quan trọng | Chữ ký ECDSA bằng khóa riêng của thiết bị, xác minh bằng chứng thư |
| Chứng thư bị thu hồi | Chưa làm – tuần 9 |

## 8. Hạn chế và việc tiếp theo

- `ascon.py` là bản tham chiếu Python thuần: chậm và so sánh tag không theo thời gian hằng, chấp nhận được cho mô phỏng nhưng không phản ánh hiệu năng thật. Benchmark tuần 10 sẽ dùng C native để so sánh công bằng ASCON, AES-GCM và ChaCha20-Poly1305.
- Chưa có đổi khóa định kỳ (rekey); mỗi phiên dùng `seq` 64 bit nên không lo tràn, phiên mới được tạo lại bằng bắt tay.
- Cửa sổ replay chỉ nằm trong bộ nhớ: khởi động lại thiết bị thì bắt tay lại và tạo khóa mới, nên gói cũ không dùng lại được.
- Tuần 9: thu hồi chứng thư (CRL), hết hạn và gia hạn, xử lý lỗi, chạy lại toàn bộ luồng.