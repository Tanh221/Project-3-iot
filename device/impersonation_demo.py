"""Tuan 11 - Demo gia mao thiet bi: gui 3 ban tin HELLO gia mao toi device-a va quan sat
device-a tu choi ca ba (xem log: docker compose logs -f device-a).

Chay tu may host (khong can vao container), dung cong 1883 (khong ma hoa, allow_anonymous true),
nen ke tan cong KHONG can chung thu mTLS hop le de gui ban tin toi topic bat tay.

Chay:  python w11/impersonation_demo.py
Yeu cau: thu muc chua ca.crt, device-a.crt/.key, device-b.crt/.key (vi du copy tu volume cua CA/thiet bi),
         hoac dat bien moi truong tuong ung (xem DATA_DIR, DATA_DIR_B duoi day).
"""
import datetime as dt
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "w9", "device"))

import paho.mqtt.client as mqtt  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from handshake import NONCE_LEN, _b64, _pack, _sign, encode, X25519PrivateKey, _raw_pub  # noqa: E402

HOST = os.getenv("BROKER_HOST", "localhost")
PORT = 1883
TARGET = "device-a"                       # responder dang chay, dang doi hello
DATA_DIR = os.getenv("DATA_DIR", "./pki-copy")   # noi dat ca.crt va device-b.crt/.key (de muon lam attacker)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def rogue_ca_and_cert(cn):
    """Tu tao mot CA GIA (khong lien quan CA that) va cap chung thu CN=cn tu CA gia nay."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    ca_cert = (x509.CertificateBuilder().subject_name(_name("rogue-ca")).issuer_name(_name("rogue-ca"))
               .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
               .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
               .sign(ca_key, hashes.SHA256()))
    dev_key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(ca_cert.subject)
            .public_key(dev_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
            .sign(ca_key, hashes.SHA256()))
    return dev_key, cert.public_bytes(serialization.Encoding.PEM)


def forge_hello(claim_id, to_id, signer_key, cert_pem):
    """Dung ham ky goc cua handshake.py de tao ban tin HELLO voi id (claim_id) va chu ky
    deu do KE TAN CONG tu lam (giong het Handshake.start lam), chi khac la cert co the
    khong khop voi claim_id hoac khong khop khoa ky."""
    esk = X25519PrivateKey.generate()
    epk = _raw_pub(esk.public_key())
    nonce = os.urandom(NONCE_LEN)
    ts = time.time()
    sig = _sign(signer_key, _pack(b"HS1", claim_id.encode(), to_id.encode(), epk, nonce, str(ts).encode()))
    return {"type": "hello", "id": claim_id, "to": to_id,
            "cert": cert_pem.decode(), "epk": _b64(epk), "nonce": _b64(nonce),
            "ts": ts, "sig": _b64(sig)}


def send(client, to, kind, msg):
    client.publish(f"hs/{to}/{kind}", encode(msg), qos=1)


def main():
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="attacker")
    client.connect(HOST, PORT)
    client.loop_start()
    time.sleep(1)

    print("=== Kich ban 1: chung thu do mot CA GIA MAO cap (khong phai CA duoc pin) ===")
    k1, cert1 = rogue_ca_and_cert("device-b")
    send(client, TARGET, "hello", forge_hello("device-b", TARGET, k1, cert1))
    time.sleep(2)

    print("=== Kich ban 2: chung thu that cua device-a nhung GIA DANH la device-b (CN khong khop) ===")
    key_a = serialization.load_pem_private_key(open(f"{DATA_DIR}/device-a.key", "rb").read(), None)
    cert_a = open(f"{DATA_DIR}/device-a.crt", "rb").read()
    send(client, TARGET, "hello", forge_hello("device-b", TARGET, key_a, cert_a))
    time.sleep(2)

    print("=== Kich ban 3: chung thu THAT cua device-b nhung KHONG CO khoa rieng (ky bang khoa khac) ===")
    cert_b_real = open(f"{DATA_DIR}/device-b.crt", "rb").read()
    fake_key = ec.generate_private_key(ec.SECP256R1())   # ke tan cong khong co khoa rieng that cua device-b
    send(client, TARGET, "hello", forge_hello("device-b", TARGET, fake_key, cert_b_real))
    time.sleep(2)

    client.loop_stop()
    client.disconnect()
    print("\nXong 3 kich ban. Xem 'docker compose logs --since 1m device-a' de thay ca ba bi TU CHOI.")


if __name__ == "__main__":
    main()