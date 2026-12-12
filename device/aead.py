"""Tuần 8 - Giao diện AEAD thống nhất: ASCON-AEAD128 (NIST SP 800-232), AES-128-GCM, ChaCha20-Poly1305.

Cả 3 thuật toán cùng giao diện encrypt/decrypt, tag 16 byte, để tuần 10 benchmark công bằng.
Khóa mỗi thuật toán được dẫn xuất từ khóa phiên 32 byte bằng HKDF-Expand (tách miền theo tên thuật toán).
Nonce = số thứ tự gói (seq, 8 byte) đệm 0 phía trước; vì mỗi chiều có khóa riêng và seq tăng dần
nên không bao giờ lặp nonce với cùng một khóa.
"""
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

import ascon  # bản tham chiếu Ascon-AEAD128 (device/ascon.py)

ASCON, AESGCM_, CHACHA = 1, 2, 3
NAMES = {ASCON: "ascon-aead128", AESGCM_: "aes128-gcm", CHACHA: "chacha20-poly1305"}
BY_NAME = {v: k for k, v in NAMES.items()}
KEY_LEN = {ASCON: 16, AESGCM_: 16, CHACHA: 32}
NONCE_LEN = {ASCON: 16, AESGCM_: 12, CHACHA: 12}
TAG_LEN = 16


class AeadError(Exception):
    """Giải mã thất bại: sai khóa, bản tin bị sửa, hoặc AAD không khớp."""


class Aead:
    def __init__(self, alg: int, session_key: bytes):
        if alg not in NAMES:
            raise AeadError(f"thuật toán không hỗ trợ: {alg}")
        if len(session_key) != 32:
            raise AeadError("khóa phiên phải dài 32 byte")
        self.alg = alg
        self.key = HKDFExpand(hashes.SHA256(), KEY_LEN[alg],
                              b"p3-aead|" + NAMES[alg].encode()).derive(session_key)
        if alg == AESGCM_:
            self._c = AESGCM(self.key)
        elif alg == CHACHA:
            self._c = ChaCha20Poly1305(self.key)

    def _nonce(self, seq: int) -> bytes:
        return seq.to_bytes(NONCE_LEN[self.alg], "big")

    def encrypt(self, seq: int, aad: bytes, plaintext: bytes) -> bytes:
        """Trả về ciphertext || tag (16 byte)."""
        n = self._nonce(seq)
        if self.alg == ASCON:
            return ascon.ascon_encrypt(self.key, n, aad, plaintext)
        return self._c.encrypt(n, plaintext, aad)

    def decrypt(self, seq: int, aad: bytes, data: bytes) -> bytes:
        if len(data) < TAG_LEN:
            raise AeadError("gói quá ngắn")
        n = self._nonce(seq)
        if self.alg == ASCON:
            pt = ascon.ascon_decrypt(self.key, n, aad, data)
            if pt is None:
                raise AeadError("xác thực thất bại (tag sai)")
            return bytes(pt)
        try:
            return self._c.decrypt(n, data, aad)
        except InvalidTag:
            raise AeadError("xác thực thất bại (tag sai)")