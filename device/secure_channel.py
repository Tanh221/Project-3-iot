"""Tuần 8 - Kênh bảo mật giữa 2 thiết bị: AEAD + số thứ tự chống replay + ký bản tin quan trọng.

Định dạng gói (header 11 byte, được xác thực qua AAD):
    ver(1)=1 | alg(1) | type(1) | seq(8, big-endian) | ciphertext || tag(16)
  type 0 = dữ liệu thường
  type 1 = bản tin quan trọng: plaintext = payload || chữ ký ECDSA || độ dài chữ ký (2 byte)
           (ký-rồi-mã-hóa; chữ ký bao phủ AAD + payload)
AAD = header || id người gửi || id người nhận  (gắn gói với đúng cặp thiết bị và đúng hướng).
"""
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from aead import ASCON, NAMES, Aead, AeadError

VER = 1
T_DATA, T_SIGNED = 0, 1
HDR_LEN = 11


class ChannelError(Exception):
    """Gói bị từ chối (sai định dạng, replay, sai tag hoặc sai chữ ký)."""


class ReplayWindow:
    """Cửa sổ trượt 64 gói: chặn gói trùng, chấp nhận đến sai thứ tự nhẹ."""

    def __init__(self, size: int = 64):
        self.size, self.top, self.mask = size, -1, 0

    def check(self, seq: int) -> None:
        if seq <= self.top:
            off = self.top - seq
            if off >= self.size:
                raise ChannelError("seq quá cũ")
            if (self.mask >> off) & 1:
                raise ChannelError("seq đã nhận (replay)")

    def update(self, seq: int) -> None:  # chỉ gọi SAU khi gói đã xác thực thành công
        if seq > self.top:
            shift = seq - self.top
            self.mask = ((self.mask << shift) | 1) & ((1 << self.size) - 1) if shift < self.size else 1
            self.top = seq
        else:
            self.mask |= 1 << (self.top - seq)


class SecureChannel:
    def __init__(self, session, my_id: str, my_key: ec.EllipticCurvePrivateKey, alg: int = ASCON):
        self.session, self.my_id, self.peer_id = session, my_id, session.peer_id
        self.key, self.alg = my_key, alg
        self._send = {a: Aead(a, session.k_send) for a in NAMES}
        self._recv = {a: Aead(a, session.k_recv) for a in NAMES}
        self._seq = 0
        self._win = ReplayWindow()

    @staticmethod
    def _aad(header: bytes, sender: str, receiver: str) -> bytes:
        return header + sender.encode() + b"|" + receiver.encode()

    def seal(self, payload: bytes, signed: bool = False) -> bytes:
        seq, self._seq = self._seq, self._seq + 1
        typ = T_SIGNED if signed else T_DATA
        header = struct.pack(">BBBQ", VER, self.alg, typ, seq)
        aad = self._aad(header, self.my_id, self.peer_id)
        body = payload
        if signed:
            sig = self.key.sign(aad + payload, ec.ECDSA(hashes.SHA256()))
            body = payload + sig + struct.pack(">H", len(sig))
        return header + self._send[self.alg].encrypt(seq, aad, body)

    def open(self, packet: bytes):
        """Trả về (payload, đã_xác_minh_chữ_ký). Ném ChannelError nếu từ chối."""
        if len(packet) < HDR_LEN + 16:
            raise ChannelError("gói quá ngắn")
        header = packet[:HDR_LEN]
        ver, alg, typ, seq = struct.unpack(">BBBQ", header)
        if ver != VER or alg not in NAMES or typ not in (T_DATA, T_SIGNED):
            raise ChannelError("header không hợp lệ")
        self._win.check(seq)                      # loại gói trùng trước khi tốn công giải mã
        aad = self._aad(header, self.peer_id, self.my_id)
        try:
            body = self._recv[alg].decrypt(seq, aad, packet[HDR_LEN:])
        except AeadError as e:
            raise ChannelError(str(e))
        verified = False
        if typ == T_SIGNED:
            if len(body) < 2:
                raise ChannelError("thiếu chữ ký")
            (n,) = struct.unpack(">H", body[-2:])
            if n > len(body) - 2:
                raise ChannelError("độ dài chữ ký sai")
            sig, payload = body[-2 - n:-2], body[:-2 - n]
            try:
                self.session.peer_cert.public_key().verify(
                    sig, aad + payload, ec.ECDSA(hashes.SHA256()))
            except InvalidSignature:
                raise ChannelError("chữ ký sai")
            body, verified = payload, True
        self._win.update(seq)
        return body, verified