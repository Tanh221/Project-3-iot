"""Tuần 7: bắt tay xác thực hai chiều + khóa phiên giữa 2 thiết bị, đi qua MQTT (mTLS tới broker).
Chạy:  python d2d_client.py <my_id> <peer_id> <init|resp>
  device-a: python d2d_client.py device-a device-b resp   (đợi hello)
  device-b: python d2d_client.py device-b device-a init   (chủ động gửi hello)

Topic bắt tay:  hs/<người nhận>/<hello|reply|finish>
Biến môi trường: BROKER_HOST (mặc định localhost), CERT_DIR hoặc DATA_DIR (chứa
<id>.key, <id>.crt, ca.crt do entrypoint/pki_client tạo; mặc định /data).
"""
import os
import ssl
import sys
import threading
import time
from pathlib import Path

import paho.mqtt.client as mqtt
from cryptography.hazmat.primitives import serialization

from handshake import Handshake, HandshakeError, ReplayGuard, decode, encode

if len(sys.argv) != 4 or sys.argv[3] not in ("init", "resp"):
    sys.exit("cách dùng: python d2d_client.py <my_id> <peer_id> <init|resp>")
my_id, peer_id, role = sys.argv[1:4]

HOST = os.getenv("BROKER_HOST", "localhost")
DATA = Path(os.getenv("CERT_DIR") or os.getenv("DATA_DIR", "/data"))
PORT = 8883
ATTEMPTS, ATTEMPT_TIMEOUT_S = 5, 5

key = serialization.load_pem_private_key((DATA / f"{my_id}.key").read_bytes(), None)
cert_pem = (DATA / f"{my_id}.crt").read_bytes()
ca_pem = (DATA / "ca.crt").read_bytes()

guard = ReplayGuard()            # dùng chung giữa các lần bắt tay (chống replay hello)
pending: dict[str, Handshake] = {}   # bên resp: handshake đang dở, theo id peer
current: Handshake | None = None     # bên init: handshake hiện tại
done = threading.Event()
session = None                       # Session sau khi bắt tay xong (tuần 8 dùng để AEAD)


def log(msg: str) -> None:
    print(f"[{my_id}] {msg}", flush=True)


def new_hs() -> Handshake:
    return Handshake(my_id, key, cert_pem, ca_pem, guard)


def send(client, to: str, kind: str, msg: dict) -> None:
    client.publish(f"hs/{to}/{kind}", encode(msg), qos=1)


def on_connect(client, userdata, flags, reason_code, properties):
    log(f"kết nối broker: {reason_code}")
    client.subscribe(f"hs/{my_id}/#", qos=1)


def on_message(client, userdata, msg):
    global session
    kind = msg.topic.rsplit("/", 1)[-1]
    try:
        m = decode(msg.payload)
        if role == "resp" and kind == "hello":
            hs = new_hs()
            reply = hs.on_hello(m)        # id chỉ được tin sau khi cert + chữ ký hợp lệ
            pending[m["id"]] = hs
            log(f"hello từ {m['id']} hợp lệ -> gửi reply")
            send(client, m["id"], "reply", reply)
        elif role == "resp" and kind == "finish":
            hs = pending.pop(m.get("id"), None)
            if hs is None:
                raise HandshakeError("finish không có handshake đang chờ")
            hs.on_finish(m)
            session = hs.session
            log(f"BẮT TAY XONG với {session.peer_id}, fingerprint khóa phiên = {session.fingerprint()}")
            done.set()
        elif role == "init" and kind == "reply":
            if current is None:
                raise HandshakeError("reply nhưng chưa gửi hello")
            fin = current.on_reply(m)
            send(client, peer_id, "finish", fin)
            session = current.session
            log(f"BẮT TAY XONG với {session.peer_id}, fingerprint khóa phiên = {session.fingerprint()}")
            done.set()
        else:
            log(f"bỏ qua bản tin '{kind}' không phù hợp vai trò {role}")
    except HandshakeError as e:
        log(f"TỪ CHỐI bản tin '{kind}': {e}")
    except Exception as e:                     # JSON hỏng, thiếu trường...
        log(f"bản tin '{kind}' không hợp lệ: {type(e).__name__}: {e}")


client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=my_id)
client.on_connect = on_connect
client.on_message = on_message
client.tls_set(
    ca_certs=str(DATA / "ca.crt"),
    certfile=str(DATA / f"{my_id}.crt"),
    keyfile=str(DATA / f"{my_id}.key"),
    tls_version=ssl.PROTOCOL_TLS_CLIENT,
)

for _ in range(30):
    try:
        client.connect(HOST, PORT)
        break
    except OSError as e:
        log(f"chờ broker ({e})")
        time.sleep(1)
else:
    sys.exit(f"[{my_id}] không kết nối được broker {HOST}:{PORT}")

client.loop_start()

if role == "init":
    time.sleep(2)  # chờ bên resp subscribe xong
    for attempt in range(1, ATTEMPTS + 1):
        current = new_hs()                     # mỗi lần thử: khóa tạm + nonce mới
        log(f"gửi hello (lần {attempt}/{ATTEMPTS}) tới {peer_id}")
        send(client, peer_id, "hello", current.start(peer_id))
        if done.wait(ATTEMPT_TIMEOUT_S):
            break
    else:
        sys.exit(f"[{my_id}] bắt tay thất bại sau {ATTEMPTS} lần")

# Tuần 8: dùng `session.k_send` / `session.k_recv` để mã hóa AEAD dữ liệu cảm biến.
threading.Event().wait()   # giữ container sống để xem log