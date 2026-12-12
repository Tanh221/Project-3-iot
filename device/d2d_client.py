"""Tuần 7-9: bắt tay xác thực hai chiều (7), truyền dữ liệu qua kênh AEAD (8), kiểm tra thu hồi bằng CRL (9).

Chạy:  python d2d_client.py <my_id> <peer_id> <init|resp>
  device-a: python d2d_client.py device-a device-b resp   (đợi hello, rồi nhận và giải mã dữ liệu)
  device-b: python d2d_client.py device-b device-a init   (bắt tay, rồi gửi dữ liệu mã hóa)

Topic bắt tay:  hs/<người nhận>/<hello|reply|finish>
Topic dữ liệu:  d2d/<người nhận>/data   (payload là gói nhị phân của SecureChannel)
Biến môi trường:
  BROKER_HOST  mặc định localhost
  CERT_DIR / DATA_DIR  thư mục chứa <id>.key, <id>.crt, ca.crt (mặc định /data)
  D2D_ALG      ascon-aead128 (mặc định) | aes128-gcm | chacha20-poly1305
  D2D_COUNT    số gói dữ liệu bên init gửi (mặc định 10); gói thứ 5 là bản tin quan trọng có chữ ký
  CA_URL       địa chỉ CA để tải CRL (mặc định http://ca:8000)
  CRL_REFRESH_S  chu kỳ tải lại CRL, giây (mặc định 15)
  RENEW_BEFORE_S  cảnh báo khi chứng thư của mình còn ít hơn số giây này (mặc định 7 ngày);
                  việc gia hạn do entrypoint.py thực hiện khi container khởi động
"""
import os
import ssl
import sys
import threading
import time
from pathlib import Path

import paho.mqtt.client as mqtt
from cryptography.hazmat.primitives import serialization

from aead import BY_NAME, NAMES
from pki_client import cert_remaining_s
from handshake import Handshake, HandshakeError, ReplayGuard, decode, encode
from revocation import RevocationChecker, http_fetch
from secure_channel import ChannelError, SecureChannel

if len(sys.argv) != 4 or sys.argv[3] not in ("init", "resp"):
    sys.exit("cách dùng: python d2d_client.py <my_id> <peer_id> <init|resp>")
my_id, peer_id, role = sys.argv[1:4]

HOST = os.getenv("BROKER_HOST", "localhost")
DATA = Path(os.getenv("CERT_DIR") or os.getenv("DATA_DIR", "/data"))
PORT = 8883
ATTEMPTS, ATTEMPT_TIMEOUT_S = 5, 5
ALG_NAME = os.getenv("D2D_ALG", "ascon-aead128")
COUNT = int(os.getenv("D2D_COUNT", "10"))
SIGNED_AT = 5   # gói thứ mấy là bản tin quan trọng (ký số)
if ALG_NAME not in BY_NAME:
    sys.exit(f"D2D_ALG không hợp lệ: {ALG_NAME}; chọn một trong {list(BY_NAME)}")
ALG = BY_NAME[ALG_NAME]
CA_URL = os.getenv("CA_URL", "http://ca:8000")
CRL_REFRESH_S = float(os.getenv("CRL_REFRESH_S", "15"))
RENEW_BEFORE_S = float(os.getenv("RENEW_BEFORE_S", str(7 * 86400)))

key = serialization.load_pem_private_key((DATA / f"{my_id}.key").read_bytes(), None)
cert_pem = (DATA / f"{my_id}.crt").read_bytes()
ca_pem = (DATA / "ca.crt").read_bytes()

revocation = RevocationChecker(ca_pem, lambda: http_fetch(CA_URL))
guard = ReplayGuard()                # dùng chung giữa các lần bắt tay (chống replay hello)
pending: dict[str, Handshake] = {}   # bên resp: handshake đang dở, theo id peer
current: Handshake | None = None     # bên init: handshake hiện tại
done = threading.Event()
session = None
channel: SecureChannel | None = None   # kênh AEAD, tạo sau khi bắt tay xong


def log(msg: str) -> None:
    print(f"[{my_id}] {msg}", flush=True)


def new_hs() -> Handshake:
    return Handshake(my_id, key, cert_pem, ca_pem, guard, revocation_check=revocation.check)


def send(client, to: str, kind: str, msg: dict) -> None:
    client.publish(f"hs/{to}/{kind}", encode(msg), qos=1)


def start_channel(hs: Handshake) -> None:
    global session, channel
    session = hs.session
    channel = SecureChannel(session, my_id, key, ALG)
    log(f"BẮT TAY XONG với {session.peer_id}, fingerprint khóa phiên = {session.fingerprint()}, "
        f"kênh AEAD = {NAMES[ALG]}")


def on_connect(client, userdata, flags, reason_code, properties):
    log(f"kết nối broker: {reason_code}")
    client.subscribe([(f"hs/{my_id}/#", 1), (f"d2d/{my_id}/data", 1)])


def on_data(payload: bytes) -> None:
    if channel is None:
        log("nhận gói dữ liệu nhưng chưa bắt tay xong -> bỏ qua")
        return
    try:
        body, verified = channel.open(payload)
    except ChannelError as e:
        log(f"TỪ CHỐI gói dữ liệu: {e}")
        return
    tag = " [CHỮ KÝ HỢP LỆ]" if verified else ""
    log(f"nhận (giải mã OK){tag}: {body.decode(errors='replace')}")


def on_message(client, userdata, msg):
    kind = msg.topic.rsplit("/", 1)[-1]
    try:
        if kind == "data":
            on_data(msg.payload)
            return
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
            start_channel(hs)
            done.set()
        elif role == "init" and kind == "reply":
            if current is None:
                raise HandshakeError("reply nhưng chưa gửi hello")
            fin = current.on_reply(m)
            send(client, peer_id, "finish", fin)
            start_channel(current)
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


def crl_loop() -> None:
    """Tải CRL định kỳ; nếu đối tác của phiên đang mở bị thu hồi thì đóng phiên ngay."""
    global session, channel
    last, warned = None, False
    while True:
        if not warned and cert_remaining_s(cert_pem) < RENEW_BEFORE_S:
            log("SẮP HẾT HẠN: chứng thư của thiết bị sắp hết hạn -> khởi động lại container để gia hạn")
            warned = True
        ok = revocation.refresh()
        key = ("ok", revocation.info.revoked) if ok else ("err", revocation.last_error)
        if key != last:          # chỉ ghi log khi danh sách thu hồi hoặc trạng thái tải thay đổi
            log(f"CRL: {revocation.summary()}" if ok
                else f"CRL: không tải được bản mới ({revocation.last_error})")
            last = key
        sess = session
        if channel is not None and sess is not None and sess.peer_cert is not None:
            try:
                if revocation.is_revoked(sess.peer_cert):
                    log(f"THU HỒI: chứng thư của {sess.peer_id} đã bị thu hồi -> ĐÓNG PHIÊN")
                    channel, session = None, None
            except HandshakeError as e:
                log(f"CRL không còn hợp lệ ({e}) -> ĐÓNG PHIÊN")
                channel, session = None, None
        time.sleep(CRL_REFRESH_S)


for _ in range(30):                 # cần có CRL hợp lệ trước khi bắt tay (fail-closed)
    if revocation.refresh():
        break
    log(f"chờ CRL từ CA ({revocation.last_error})")
    time.sleep(1)
log(f"CRL: {revocation.summary()}; chứng thư của mình còn {cert_remaining_s(cert_pem) / 86400:.1f} ngày")
threading.Thread(target=crl_loop, daemon=True).start()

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

    time.sleep(1)   # để bên resp xử lý xong finish
    for i in range(1, COUNT + 1):
        signed = (i == SIGNED_AT)
        text = "ALERT temp=85.0C" if signed else f"temp={20 + i}.5C seq={i}"
        ch = channel          # luồng CRL có thể đóng kênh bất cứ lúc nào
        if ch is None:
            log("phiên đã đóng (đối tác bị thu hồi) -> dừng gửi")
            break
        pkt = ch.seal(text.encode(), signed=signed)
        client.publish(f"d2d/{peer_id}/data", pkt, qos=1).wait_for_publish()
        log(f"gửi{' (ký số)' if signed else ''}: {text}  ->  gói {len(pkt)} byte: {pkt.hex()[:48]}...")
        time.sleep(1)
    log("gửi xong dữ liệu")

threading.Event().wait()   # giữ container sống để xem log