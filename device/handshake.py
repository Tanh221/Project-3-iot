"""Tuan 7 - Xac thuc hai chieu + khoa phien giua 2 thiet bi.

Module thuan crypto: KHONG phu thuoc MQTT/Docker -> test duoc tren may.

Luong 3 ban tin (SIGMA-like, ky bang khoa ECDSA P-256 trong chung thu):
  1. A -> B : HELLO   {id_a, cert_a, epk_a, nonce_a, ts_a, sig_a}
  2. B -> A : REPLY   {id_b, cert_b, epk_b, nonce_b, ts_b, sig_b}   (sig_b ky ca nonce_a)
  3. A -> B : FINISH  {id_a, sig_a2}                                 (sig_a2 ky ca nonce_b)
Sau do:  shared = X25519(epk) ; HKDF-SHA256 -> k_a2b, k_b2a (moi chieu 1 khoa).
"""
import base64
import json
import os
import struct
import time
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

TS_WINDOW_S = 30        # chap nhan lech dong ho toi da +-30s
NONCE_LEN = 16
KDF_INFO = b"p3-session-v1"


class HandshakeError(Exception):
    """Moi loi xac thuc/handshake deu nem loi nay."""


# ---------- tien ich ----------
def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode())


def _pack(*parts: bytes) -> bytes:
    """Noi cac truong co tien to do dai -> khong nhap nhang khi ky."""
    return b"".join(struct.pack(">I", len(p)) + p for p in parts)


def _raw_pub(pub: X25519PublicKey) -> bytes:
    return pub.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _sign(key: ec.EllipticCurvePrivateKey, data: bytes) -> bytes:
    return key.sign(data, ec.ECDSA(hashes.SHA256()))


# ---------- chong replay ----------
class ReplayGuard:
    """Kiem tra timestamp trong cua so + nonce chua tung thay."""

    def __init__(self, window_s: int = TS_WINDOW_S, now=time.time):
        self.window = window_s
        self.now = now
        self._seen: dict[bytes, float] = {}

    def check(self, nonce: bytes, ts: float) -> None:
        t = self.now()
        if abs(t - ts) > self.window:
            raise HandshakeError("timestamp ngoai cua so (co the replay/lech gio)")
        # don nonce cu
        self._seen = {n: exp for n, exp in self._seen.items() if exp > t}
        if nonce in self._seen:
            raise HandshakeError("nonce da dung (replay)")
        self._seen[nonce] = t + 2 * self.window


# ---------- chung thu ----------
def verify_peer_cert(cert_pem: bytes, ca_pem: bytes, expected_id: str,
                     now=time.time, revocation_check=None) -> x509.Certificate:
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
        ca = x509.load_pem_x509_certificate(ca_pem)
        cert.verify_directly_issued_by(ca)          # chuoi tin cay (1 cap)
    except Exception as e:
        raise HandshakeError(f"chung thu khong hop le: {e}")
    t = now()
    nb = cert.not_valid_before_utc.timestamp()
    na = cert.not_valid_after_utc.timestamp()
    if not (nb <= t <= na):
        raise HandshakeError("chung thu het han / chua hieu luc")
    cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    if not cn or cn[0].value != expected_id:
        raise HandshakeError("CN chung thu khong khop id thiet bi")
    if revocation_check is not None:       # tuan 9: kiem tra thu hoi (CRL); nem HandshakeError
        revocation_check(cert)
    return cert


def _verify_sig(cert: x509.Certificate, sig: bytes, data: bytes) -> None:
    try:
        cert.public_key().verify(sig, data, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise HandshakeError("chu ky sai")


@dataclass
class Session:
    peer_id: str
    k_send: bytes
    k_recv: bytes
    peer_cert: x509.Certificate | None = None   # tuần 8: xác minh chữ ký bản tin quan trọng

    def fingerprint(self) -> str:
        """Dau van de in log/so sanh (KHONG in khoa that)."""
        d = hashes.Hash(hashes.SHA256())
        d.update(min(self.k_send, self.k_recv) + max(self.k_send, self.k_recv))
        return d.finalize().hex()[:16]


# ---------- handshake ----------
class Handshake:
    """1 doi tuong = 1 lan bat tay. Dung chung ReplayGuard giua cac lan."""

    def __init__(self, my_id: str, my_key: ec.EllipticCurvePrivateKey,
                 my_cert_pem: bytes, ca_pem: bytes,
                 guard: ReplayGuard | None = None, revocation_check=None):
        self.my_id = my_id
        self.key = my_key
        self.cert_pem = my_cert_pem
        self.ca_pem = ca_pem
        self.guard = guard or ReplayGuard()
        self.revocation_check = revocation_check
        self._esk = X25519PrivateKey.generate()
        self._epk = _raw_pub(self._esk.public_key())
        self.session: Session | None = None
        self._peer_id = None
        self._peer_cert = None
        self._nonce_a = self._nonce_b = b""
        self._epk_a = self._epk_b = b""
        self._role = None

    # --- ben khoi tao (A) ---
    def start(self, peer_id: str) -> dict:
        self._role, self._peer_id = "A", peer_id
        self._nonce_a, self._epk_a = os.urandom(NONCE_LEN), self._epk
        ts = time.time()
        sig = _sign(self.key, _pack(b"HS1", self.my_id.encode(), peer_id.encode(),
                                    self._epk_a, self._nonce_a, str(ts).encode()))
        return {"type": "hello", "id": self.my_id, "to": peer_id,
                "cert": self.cert_pem.decode(), "epk": _b64(self._epk_a),
                "nonce": _b64(self._nonce_a), "ts": ts, "sig": _b64(sig)}

    # --- ben dap (B) ---
    def on_hello(self, m: dict) -> dict:
        try:
            if m.get("to") != self.my_id:
                raise HandshakeError("hello khong danh cho thiet bi nay")
            a_id = m["id"]
            nonce_a, epk_a = _unb64(m["nonce"]), _unb64(m["epk"])
            self.guard.check(nonce_a, m["ts"])
            cert = verify_peer_cert(m["cert"].encode(), self.ca_pem, a_id,
                                    revocation_check=self.revocation_check)
            _verify_sig(cert, _unb64(m["sig"]),
                        _pack(b"HS1", a_id.encode(), self.my_id.encode(),
                              epk_a, nonce_a, str(m["ts"]).encode()))
        except KeyError as e:
            raise HandshakeError(f"thieu truong {e}")
        self._role, self._peer_id, self._peer_cert = "B", a_id, cert
        self._nonce_a, self._epk_a = nonce_a, epk_a
        self._nonce_b, self._epk_b = os.urandom(NONCE_LEN), self._epk
        ts = time.time()
        sig = _sign(self.key, _pack(b"HS2", self.my_id.encode(), a_id.encode(),
                                    self._epk_b, self._epk_a,
                                    self._nonce_b, self._nonce_a, str(ts).encode()))
        return {"type": "reply", "id": self.my_id, "to": a_id,
                "cert": self.cert_pem.decode(), "epk": _b64(self._epk_b),
                "nonce": _b64(self._nonce_b), "ts": ts, "sig": _b64(sig)}

    # --- A nhan reply, gui finish ---
    def on_reply(self, m: dict) -> dict:
        try:
            if self._role != "A" or m.get("id") != self._peer_id or m.get("to") != self.my_id:
                raise HandshakeError("reply khong khop phien")
            nonce_b, epk_b = _unb64(m["nonce"]), _unb64(m["epk"])
            self.guard.check(nonce_b, m["ts"])
            cert = verify_peer_cert(m["cert"].encode(), self.ca_pem, self._peer_id,
                                    revocation_check=self.revocation_check)
            # sig_b phai ky kem nonce_a cua MINH -> challenge-response
            _verify_sig(cert, _unb64(m["sig"]),
                        _pack(b"HS2", self._peer_id.encode(), self.my_id.encode(),
                              epk_b, self._epk_a, nonce_b, self._nonce_a,
                              str(m["ts"]).encode()))
        except KeyError as e:
            raise HandshakeError(f"thieu truong {e}")
        self._peer_cert, self._nonce_b, self._epk_b = cert, nonce_b, epk_b
        sig = _sign(self.key, _pack(b"HS3", self.my_id.encode(), self._peer_id.encode(),
                                    self._epk_a, self._epk_b,
                                    self._nonce_a, self._nonce_b))
        self._derive()
        return {"type": "finish", "id": self.my_id, "to": self._peer_id, "sig": _b64(sig)}

    # --- B nhan finish ---
    def on_finish(self, m: dict) -> None:
        if self._role != "B" or m.get("id") != self._peer_id or m.get("to") != self.my_id:
            raise HandshakeError("finish khong khop phien")
        # sig_a2 ky kem nonce_b cua MINH -> A chung minh so huu khoa
        _verify_sig(self._peer_cert, _unb64(m["sig"]),
                    _pack(b"HS3", self._peer_id.encode(), self.my_id.encode(),
                          self._epk_a, self._epk_b, self._nonce_a, self._nonce_b))
        self._derive()

    # --- khoa phien ---
    def _derive(self) -> None:
        peer_epk = self._epk_b if self._role == "A" else self._epk_a
        try:
            shared = self._esk.exchange(X25519PublicKey.from_public_bytes(peer_epk))
        except Exception:
            raise HandshakeError("khoa X25519 cua peer khong hop le")
        a_id, b_id = ((self.my_id, self._peer_id) if self._role == "A"
                      else (self._peer_id, self.my_id))
        okm = HKDF(algorithm=hashes.SHA256(), length=64,
                   salt=self._nonce_a + self._nonce_b,
                   info=KDF_INFO + b"|" + a_id.encode() + b"|" + b_id.encode()
                   ).derive(shared)
        k_a2b, k_b2a = okm[:32], okm[32:]
        k_send, k_recv = (k_a2b, k_b2a) if self._role == "A" else (k_b2a, k_a2b)
        self.session = Session(self._peer_id, k_send, k_recv, self._peer_cert)


def encode(m: dict) -> bytes:
    return json.dumps(m).encode()


def decode(b: bytes) -> dict:
    return json.loads(b)