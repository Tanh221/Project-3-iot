"""Demo tấn công replay: bắt 1 bản tin hello thật trên broker rồi phát lại.

Chạy trên máy host (WSL), từ thư mục gốc project3, khi docker compose đang chạy:
  python scripts/replay_demo.py
Khi script báo "đang nghe", mở terminal khác chạy:  docker compose restart device-b
Sau đó xem kết quả:  docker compose logs --tail 10 device-a
"""
import ssl
import threading
import time
from pathlib import Path

import paho.mqtt.client as mqtt

CERTS = Path(__file__).resolve().parent.parent / "certs"
TOPIC = "hs/device-a/hello"
WINDOW_S = 30           # trùng TS_WINDOW_S trong handshake.py

captured = {}
got = threading.Event()


def on_connect(client, userdata, flags, reason_code, properties):
    client.subscribe(TOPIC, qos=1)
    print("[attacker] đang nghe... hãy chạy: docker compose restart device-b", flush=True)


def on_message(client, userdata, msg):
    if "hello" not in captured:
        captured["hello"] = msg.payload
        print(f"[attacker] đã bắt được hello ({len(msg.payload)} byte)", flush=True)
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
    raise SystemExit("không bắt được hello trong 180s")

time.sleep(2)
c.publish(TOPIC, captured["hello"], qos=1).wait_for_publish()
print("[attacker] replay #1 (ngay lập tức) -> kỳ vọng: nonce đã dùng", flush=True)

print(f"[attacker] chờ {WINDOW_S + 5}s để timestamp quá hạn...", flush=True)
time.sleep(WINDOW_S + 5)
c.publish(TOPIC, captured["hello"], qos=1).wait_for_publish()
print("[attacker] replay #2 (sau cửa sổ) -> kỳ vọng: timestamp ngoài cửa sổ", flush=True)

time.sleep(1)
c.loop_stop()
c.disconnect()
print("[attacker] xong. Xem: docker compose logs --tail 10 device-a")