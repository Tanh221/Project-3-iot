# Tuần 10 – Đánh giá hiệu năng (benchmark)

Giai đoạn D1: đo chi phí của ASCON-AEAD128 so với AES-128-GCM và ChaCha20-Poly1305, chi phí các phép khóa công khai, và hiệu năng
handshake/kênh dữ liệu khi container bị giới hạn CPU/RAM.

## 1. Phương pháp

Hai tầng đo tách biệt, vì Python che khuất chi phí thật của thuật toán:

| Tầng | Công cụ | Đo gì |
|---|---|---|
| C native | `bench/bench_aead.c`, `bench_pk.c` (ascon-c ghim commit `446347f2`, OpenSSL EVP) | thời gian mỗi gói (ns), MB/s, kích thước mã |
| Python (hệ thống thật) | `device/bench_handshake.py` trong Docker | handshake, kích thước bản tin, seal/open, RAM đỉnh |

- AEAD: payload 16/64/256/1024/4096 B, AAD 11 B, khởi tạo key và nonce cho **từng gói** (đúng cách hệ thống dùng), lấy trung vị của nhiều lần lặp.
- Không có AES-NI: `OPENSSL_ia32cap='~0x200000200000000'` (tắt AES-NI và PCLMULQDQ).
- Docker: `docker run --cpus C --memory M --memory-swap M`, 6 cấu hình, 200 handshake mỗi cấu hình.
- Máy đo: AMD Ryzen 5 5600U, WSL2 (Ubuntu), gcc 15.2, OpenSSL 3.5.5, Python 3.12.

## 2. Cách chạy lại

```bash
cd bench && make setup && make run && cd ..         # C native -> bench/results/*.csv
bash bench/run_docker.sh                             # handshake + kênh trong Docker
pip install matplotlib && python bench/plot_results.py   # biểu đồ -> bench/results/figs/
python -m pytest -v device/test_ascon_kat.py         # 1089 vector chuẩn của ASCON
```

## 3. Kết quả C native (trung vị, ns mỗi gói, mã hóa)

Có AES-NI:

| Kích thước | ASCON ref | ASCON opt64 | AES-128-GCM | ChaCha20-Poly1305 |
|---|---|---|---|---|
| 16 B | 169 | 154 | 325 | 488 |
| 64 B | 278 | 229 | 350 | 497 |
| 256 B | 729 | 549 | 395 | 619 |
| 1024 B | 2480 | 1798 | 542 | 835 |
| 4096 B | 9491 | 6815 | 1101 | 1932 |

Tắt AES-NI:

| Kích thước | ASCON ref | ASCON opt64 | AES-128-GCM | ChaCha20-Poly1305 |
|---|---|---|---|---|
| 16 B | 169 | 158 | 658 | 502 |
| 64 B | 278 | 231 | 962 | 501 |
| 256 B | 724 | 544 | 1292 | 655 |
| 1024 B | 2471 | 1798 | 3338 | 1153 |
| 4096 B | 9486 | 6820 | 11576 | 3116 |

Khóa công khai (µs): ECDSA P-256 ký 20,1 / xác minh 55,8; Ed25519 ký 36,1 / xác minh 93,6; X25519 sinh khóa 33,8 / dẫn xuất 29,4; ECDH P-256 sinh khóa 14,2 / dẫn xuất 46,4.

Kích thước mã ASCON (x86-64, byte text): ref `-Os` 3024, ref `-O2` 14000, opt64 `-Os` 18011, opt64 `-O2` 18694.

## 4. Kết quả trong Docker (Python)

| Cấu hình | Handshake trung vị (ms) | Handshake/giây | RAM đỉnh (MiB) |
|---|---|---|---|
| 2 CPU / 512 MiB | 0,80 | 1187 | 33,8 |
| 1 CPU / 256 MiB | 0,80 | 1149 | 34,6 |
| 0,5 CPU / 128 MiB | 0,77 | 630 | 34,4 |
| 0,25 CPU / 64 MiB | 0,78 | 287 | 34,6 |
| 0,1 CPU / 64 MiB | 0,82 | 111 | 34,7 |
| 0,25 CPU / 32 MiB | 0,80 | 286 | 34,4 |

Bản tin handshake (JSON): HELLO 756 B, REPLY 756 B, FINISH 161 B, tổng 1673 B (dao động vài byte do chữ ký DER có độ dài biến đổi).

Kênh dữ liệu ở tầng Python (cấu hình 1 CPU, µs mỗi gói, seal / open): ASCON Python thuần 214 / 238 (16 B), 2441 / 2399 (1024 B);
AES-GCM 1,5 / 2,1 (16 B), 2,0 / 2,6 (1024 B); ChaCha20 1,6 / 2,2 (16 B), 2,2 / 2,9 (1024 B). Gói ký số 16 B thêm khoảng 27 µs khi ký và 65 µs khi xác minh (ECDSA).

## 5. Phân tích

1. **Gói nhỏ:** với payload 16–64 B (cỡ bản tin cảm biến), ASCON nhanh hơn AES-GCM khoảng 1,3 đến 2 lần dù máy có AES-NI, vì ASCON không có chi phí khởi tạo ngữ cảnh. Phần lớn thời gian AES-GCM và ChaCha20 ở gói 16 B là chi phí khởi tạo `EVP`, không phải mã hóa.
2. **Gói lớn:** có AES-NI thì AES-GCM thắng rõ từ 256 B (4096 B: nhanh hơn ASCON ref khoảng 8,6 lần). Điểm hòa vốn nằm giữa 64 và 256 B.
3. **Không có AES-NI** (gần với thiết bị IoT không có phần cứng AES hơn): ASCON nhanh hơn AES-GCM ở mọi kích thước, nhưng ChaCha20 nhanh hơn ASCON từ 256 B (và từ 1 KB với bản opt64). Lợi thế của ASCON tập trung ở gói nhỏ, đúng với kiểu dữ liệu của dự án.
4. **Chi phí handshake** do phép xác minh chữ ký chi phối (hai lần xác minh ECDSA khoảng 112 µs trong tổng khoảng 200 µs mật mã), phần còn lại là Python. Thời gian một lần bắt tay không đổi theo hạn mức CPU (hạn mức chỉ làm tiến trình tạm dừng khi hết quota), nhưng số handshake mỗi giây tỉ lệ theo hạn mức (111 /s ở 0,1 CPU so với khoảng 1150 /s ở 1 CPU). Tiến trình đơn luồng nên 2 CPU không nhanh hơn 1 CPU.
5. **Kích thước:** HELLO và REPLY chiếm phần lớn băng thông handshake vì mang chứng thư PEM trong JSON (ước tính đa số là chứng thư). Mã hóa nhị phân (DER thay cho PEM) sẽ giảm đáng kể nếu cần tiết kiệm băng thông.
6. **RAM:** đỉnh khoảng 34,7 MiB, trong đó khoảng 31 MiB là Python và thư viện `cryptography` nạp lúc khởi động; handshake và kênh dữ liệu thêm chưa đến 4 MiB.
7. **Tầng Python:** ASCON Python thuần chậm hơn AES-GCM của thư viện C hàng trăm lần (230 µs so với 1,5 µs ở 16 B), nên triển khai Python chỉ là bản tham chiếu chức năng. Với tần suất vài bản tin mỗi giây của cảm biến, chi phí này vẫn không đáng kể (khoảng 0,05 % CPU ở 1 bản tin mỗi giây).

## 6. Hạn chế

- Một máy duy nhất chạy trong WSL2 (có ảo hóa); số tuyệt đối thay đổi theo máy, các tỉ lệ ổn định hơn.
- Chưa đo trên vi điều khiển thật. `--cpus` chỉ giới hạn thời gian CPU, không làm CPU yếu đi hay đổi tập lệnh. Mã ASCON đo ở x86-64, không phải Thumb hay RISC-V.
- Mặt nạ `OPENSSL_ia32cap` còn làm ChaCha20 chậm khoảng 1,6 lần, nên số ChaCha ở nhánh không có AES-NI chỉ mang tính tham khảo.
- Benchmark handshake chạy trong một tiến trình, không có độ trễ mạng và MQTT.
- RSS tính cả các trang file có thể thu hồi, nên cấu hình 32 MiB vẫn chạy dù RSS đo được 34 MiB; chưa xác định được mức RAM tối thiểu thật sự.

## 7. Việc tiếp theo (tuần 11)

Phân tích bảo mật: bảng mối đe dọa, demo nghe lén bằng Wireshark, replay, giả mạo thiết bị, dùng chứng thư đã thu hồi; viết Chương 6 từ số liệu trên.