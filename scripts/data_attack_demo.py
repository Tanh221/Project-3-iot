"""Demo tấn công vào gói dữ liệu AEAD: nghe lén, replay, sửa gói.

Chạy trên máy host (WSL), từ thư mục gốc project3, khi docker compose đang chạy:
  python scripts/data_attack_demo.py
Khi script báo "đang nghe", mở terminal khác chạy:  docker compose restart device-b
(device-b bắt tay lại rồi gửi dữ liệu). Sau đó xem:  docker compose logs --tail 15 device-a
"""
import ssl
import threading
import time
from pathlib import Path

import paho.mqtt.client as mqtt

CERTS = Path(__file__).resolve().parent.parent / "certs"
TOPIC = "d2d/device-a/data"

captured = []
got = threading.Event()


def on_connect(client, userdata, flags, reason_code, properties):
    client.subscribe(TOPIC, qos=1)
    print("[attacker] đang nghe... hãy chạy: docker compose restart device-b", flush=True)


def on_message(client, userdata, msg):
    captured.append(msg.payload)
    if len(captured) == 1:
        got.set()


c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="attacker")
c.on_connect, c.on_message = on_connect, on_message
c.tls_set(
    ca_certs=str(CERTS / "ca.crt"),
    certfile=str(CERTS / "device-b.crt"),
    keyfile=str(CERTS / "device-b.key"),
    tls_version=ssl.PROTOCOL_TLS_CLIENT,
)
c.connect("localhost", 8883)
c.loop_start()

if not got.wait(180):
    raise SystemExit("không bắt được gói dữ liệu trong 180s")

time.sleep(3)   # để device-a nhận xong các gói thật
pkt = captured[0]

print(f"[attacker] 1) NGHE LÉN: bắt được gói {len(pkt)} byte: {pkt.hex()}", flush=True)
print(f"[attacker]    thấy 'temp' trong gói không? {b'temp' in pkt}  (kỳ vọng: False)", flush=True)


def send(label, data):
    c.publish(TOPIC, data, qos=1).wait_for_publish()
    print(f"[attacker] {label}", flush=True)
    time.sleep(1.5)


send("2) REPLAY nguyên gói đã bắt -> kỳ vọng: seq đã nhận (replay)", pkt)

# Gói cũ giữ nguyên seq sẽ bị chặn ở lớp replay trước khi tới kiểm tra tag, nên các
# case 3-4 đều đổi seq sang số chưa dùng để thử đúng cơ chế xác thực (tag).
t = bytearray(pkt)
t[12] ^= 0x01                 # sửa 1 bit bản mã
t[10] = (t[10] + 50) % 256    # và dùng seq mới
send("3) SỬA 1 bit bản mã (seq mới) -> kỳ vọng: xác thực thất bại (tag sai)", bytes(t))

t = bytearray(pkt)
t[10] = (t[10] + 51) % 256    # chỉ đổi seq trong header, bản mã nguyên vẹn
send("4) SỬA seq trong header (số mới, chưa dùng) -> kỳ vọng: xác thực thất bại (tag sai)", bytes(t))

send("5) CẮT NGẮN gói -> kỳ vọng: gói quá ngắn", pkt[:20])

c.loop_stop()
c.disconnect()
print("[attacker] xong. Xem: docker compose logs --tail 15 device-a")