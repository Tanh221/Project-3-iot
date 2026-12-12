# Tuần 9 – Thu hồi, hết hạn và gia hạn chứng thư

## 1. Mục tiêu

Hoàn thiện vòng đời chứng thư: CA thu hồi chứng thư và công bố CRL có chữ ký; thiết bị tải CRL và từ chối đối tác có chứng thư bị thu hồi; chứng thư sắp hết hạn được gia hạn bằng khóa mới; chạy lại toàn bộ luồng và bổ sung unit test.

**Kết quả:** thu hồi có hiệu lực ngay trên các thiết bị đang chạy (phiên bị đóng), gia hạn thành công và chứng thư cũ bị thu hồi tự động; 78 test đạt.

## 2. Thành phần đã cài đặt

| File | Vai trò |
|---|---|
| `ca/app/db.py` | Thêm cột `reason`, bảng `crl_state` (CRLNumber), hàm thu hồi và thay thế; tự di trú DB cũ |
| `ca/app/crl.py` | Tạo CRL (RFC 5280) do CA ký |
| `ca/app/main.py` | Thêm `/cert/revoke`, `/cert/crl`, `/cert/status/<serial>`, `/cert/renew` |
| `ca/provision.py` | Cấp lại thiết bị thì thu hồi chứng thư cũ (superseded) |
| `device/revocation.py` | Tải và kiểm tra CRL phía thiết bị |
| `device/handshake.py` | Móc kiểm tra thu hồi (`revocation_check`) ở cả hai chiều bắt tay |
| `device/pki_client.py`, `device/entrypoint.py` | Gia hạn chứng thư khi khởi động |
| `device/d2d_client.py` | Tải CRL định kỳ, đóng phiên khi đối tác bị thu hồi, cảnh báo sắp hết hạn |
| `scripts/reprovision.sh` | Giữ nguyên `.env`, nhận tham số chọn thiết bị |
| `ca/tests/test_revoke.py`, `ca/tests/test_renew.py`, `device/test_revocation.py` | Test mới |

## 3. Thu hồi chứng thư và CRL (phía CA)

- `POST /cert/revoke` chỉ dành cho quản trị viên (header `X-Admin-Token`, so sánh hằng thời gian); thu hồi theo `serial` hoặc `device_id`; lý do theo RFC 5280 (`unspecified`, `keyCompromise`, `superseded`, `cessationOfOperation`). Gọi lặp lại là idempotent và giữ nguyên lý do/thời điểm ban đầu.
- `GET /cert/crl` trả CRL PEM do CA ký: `CRLNumber` tăng dần, `nextUpdate` sau 1 giờ (`CRL_VALID_HOURS`), có Authority Key Identifier.
- `GET /cert/status/<serial>` tra trạng thái một chứng thư.

Kiểm tra bằng `openssl crl -CAfile certs/ca.crt -noout -text`: `verify OK`; CRL trống (`No Revoked Certificates`, CRL #2) rồi sau khi thu hồi hiện đủ serial kèm `Key Compromise` (CRL #3).

## 4. Kiểm tra thu hồi phía thiết bị

Chính sách trong `revocation.py`:

| Tình huống | Xử lý |
|---|---|
| CRL không do root CA đã ghim ký, sai issuer, `lastUpdate` ở tương lai, quá `nextUpdate` | Từ chối bản CRL đó |
| CRL có `CRLNumber` nhỏ hơn bản đang giữ | Bỏ qua (chống rollback: không thể phát lại CRL cũ chưa liệt kê chứng thư mới bị thu hồi) |
| Tải CRL mới lỗi nhưng bản đang giữ còn hạn | Vẫn dùng bản đang giữ (soft-fail có giới hạn) |
| Chưa có CRL hợp lệ, hoặc bản đang giữ đã hết hạn | Từ chối bắt tay (fail-closed) |

Kiểm tra được gọi ở cả hai chiều bắt tay (bên đáp kiểm tra chứng thư bên khởi tạo, và ngược lại). Thiết bị tải lại CRL mỗi 15 giây; nếu chứng thư của đối tác trong phiên đang mở bị thu hồi thì đóng phiên ngay.

**Chạy trên Docker:** hai thiết bị tải CRL lúc khởi động (`CRL #4, 4 chứng thư bị thu hồi`), bắt tay và truyền dữ liệu bình thường. Thu hồi device-b khi đang chạy thì device-a nhận CRL mới và in:

```
[device-a] CRL: CRL #36, 6 chứng thư bị thu hồi
[device-a] THU HỒI: chứng thư của device-b đã bị thu hồi -> ĐÓNG PHIÊN
```

Việc từ chối hello mang chứng thư đã thu hồi được kiểm chứng bằng unit test (`test_responder_rejects_revoked_initiator`, `test_initiator_rejects_revoked_responder`).

*(Chèn ảnh chụp log và kết quả `openssl crl` tại đây.)*

## 5. Hết hạn và gia hạn

`POST /cert/renew` nhận chứng thư hiện tại, CSR với **khóa mới**, timestamp và chữ ký bằng **khóa cũ** trên `RENEW|<serial>|<ts>|<csr>`. CA kiểm tra theo thứ tự: chứng thư do CA ký, còn hạn, timestamp trong ±120 giây, chứng thư còn `ACTIVE` trong DB, chữ ký đúng, CSR hợp lệ (CN khớp), khóa mới khác khóa cũ. Sau đó cấp chứng thư mới và thu hồi chứng thư cũ (`superseded`) trong cùng một giao dịch; vì chứng thư cũ không còn ACTIVE nên một yêu cầu gia hạn không dùng lại được.

Phía thiết bị, `entrypoint.py` gia hạn khi chứng thư còn ít hơn `RENEW_BEFORE_S` (mặc định 7 ngày; chứng thư có hạn 30 ngày). File khóa và chứng thư mới được ghi sau khi mọi kiểm tra đã qua, mỗi file thay thế nguyên tử, khóa giữ quyền 0600. Khi đang chạy, `d2d_client.py` chỉ ghi cảnh báo `SẮP HẾT HẠN`.

**Chạy trên Docker** (ép bằng `RENEW_BEFORE_S=99999999`):

```
[device-b] chứng thư còn 30.0 ngày -> gia hạn
[device-b] gia hạn thành công, serial mới=4c4ceda8ee7f… (serial cũ 5483cce2be87… đã bị thay thế)
[device-b] BẮT TAY XONG với device-a ...
```

Trạng thái trong CA sau đó: các chứng thư cũ của device-b đều `REVOKED` (hai bản `keyCompromise` từ demo thu hồi, hai bản `superseded`), duy nhất chứng thư mới `4c4ceda8ee7f…` là `ACTIVE`.

## 6. Kiểm thử

- CA: `python -m pytest -q` trong `ca/` → **31 passed** (8 test enroll cũ, 11 test thu hồi/CRL, 12 test gia hạn).
- Thiết bị: `python -m pytest -q device/` → **47 passed** (34 test tuần 7–8, 13 test thu hồi).

| Nhóm | Kịch bản được kiểm tra |
|---|---|
| Thu hồi/CRL | CRL trống hợp lệ; thu hồi theo serial và theo device_id; lý do trong CRL; thiếu/sai admin token; ADMIN_TOKEN chưa cấu hình; idempotent; CRLNumber tăng; tra trạng thái; di trú DB cũ |
| Gia hạn | Gia hạn thành công; chứng thư cũ vào CRL; gia hạn nhiều lần liên tiếp; phát lại yêu cầu; chữ ký sai khóa; timestamp cũ; chứng thư đã thu hồi; chứng thư CA lạ; chứng thư hết hạn; trùng khóa cũ; CSR của thiết bị khác; khóa Ed25519 |
| Thiết bị | CRL hợp lệ; CRL CA lạ/hết hạn/ở tương lai/rác; chặn thiết bị bị thu hồi; fail-closed; soft-fail rồi hết hạn; rollback; bắt tay bị chặn ở cả hai chiều; tương thích khi không có checker |

## 7. Vấn đề phát hiện và cách xử lý

- Sau nhiều lần cấp lại, device-a có 4 chứng thư cũ vẫn `ACTIVE` vì `provision` không thu hồi chứng thư cũ → `provision.py` thu hồi (`superseded`) mỗi lần cấp lại.
- `reprovision.sh` ghi đè toàn bộ `.env`, làm mất `CA_ADMIN_TOKEN` nên endpoint thu hồi báo chưa cấu hình → script chỉ thay dòng token thiết bị.
- `pytest` chạy trần không thấy package `app` trong `ca/` → chạy `python -m pytest` (hoặc thêm `pytest.ini` với `pythonpath = .`).

## 8. Ánh xạ mối đe dọa → cơ chế (cập nhật)

| Mối đe dọa | Cơ chế phòng thủ |
|---|---|
| Dùng chứng thư đã thu hồi (khóa bị lộ) | CRL do CA ký, kiểm tra khi bắt tay và định kỳ trong phiên, đóng phiên khi bị thu hồi |
| Phát lại CRL cũ để che thu hồi mới | Chống rollback theo `CRLNumber`, kiểm tra `nextUpdate` |
| Chặn/làm CA không truy cập được để tránh bị thu hồi | Fail-closed khi CRL hết hạn |
| Chiếm chứng thư để gia hạn | Phải ký bằng khóa riêng cũ; timestamp; chứng thư cũ bị thu hồi sau gia hạn |
| Phát lại yêu cầu gia hạn | Chứng thư cũ không còn ACTIVE |
| Chứng thư cũ còn sót sau khi cấp lại | `provision.py` thu hồi chứng thư cũ |

## 9. Hạn chế và việc tiếp theo

- Gia hạn chỉ thực hiện khi container khởi động; khi đang chạy chỉ có cảnh báo. Gia hạn nóng cần nạp lại chứng thư và kết nối lại broker.
- Hai file khóa/chứng thư được thay thế lần lượt: nếu thiết bị mất điện đúng giữa hai lần ghi thì cặp khóa/chứng thư lệch và phải cấp lại.
- CRL tải qua HTTP không mã hóa; tính toàn vẹn do chữ ký CA đảm bảo, nhưng kẻ tấn công có thể chặn không cho tải (đã xử lý bằng fail-closed).
- CRL được sinh mới ở mỗi lần tải (đủ cho quy mô thí nghiệm); hệ thống lớn cần cache hoặc delta CRL/OCSP.
- Tuần 10: benchmark (C native cho ASCON, AES-GCM, ChaCha20; handshake trong Docker giới hạn tài nguyên). Tuần 11: phân tích bảo mật và demo tấn công/phòng thủ.