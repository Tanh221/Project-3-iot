"""Tuần 9 - Kiểm tra thu hồi chứng thư phía thiết bị (CRL do CA ký).

Chính sách:
  - CRL phải do root CA đã ghim ký, đúng issuer, chưa quá nextUpdate, lastUpdate không ở tương lai.
  - Chống rollback: bản CRL có CRLNumber nhỏ hơn bản đang giữ bị bỏ qua (kẻ tấn công không thể
    phát lại CRL cũ chưa liệt kê chứng thư mới bị thu hồi).
  - Soft-fail có giới hạn: nếu tải CRL mới lỗi, vẫn dùng bản đang giữ chừng nào nó còn hạn.
  - Fail-closed: chưa có CRL hợp lệ, hoặc CRL đã hết hạn -> từ chối bắt tay.
"""
import time
import urllib.request
from dataclasses import dataclass

from cryptography import x509

from handshake import HandshakeError

CLOCK_SKEW_S = 300


class CrlError(Exception):
    """CRL không hợp lệ (sai chữ ký, sai issuer, hết hạn, không đọc được)."""


@dataclass(frozen=True)
class CrlInfo:
    number: int
    this_update: float
    next_update: float
    revoked: frozenset


def parse_crl(pem: bytes, ca_pem: bytes, now: float) -> CrlInfo:
    try:
        ca = x509.load_pem_x509_certificate(ca_pem)
        crl = x509.load_pem_x509_crl(pem)
    except Exception as e:
        raise CrlError(f"không đọc được CRL: {e}")
    if crl.issuer != ca.subject or not crl.is_signature_valid(ca.public_key()):
        raise CrlError("CRL không do root CA đã ghim ký")
    if crl.next_update_utc is None:
        raise CrlError("CRL thiếu nextUpdate")
    last, nxt = crl.last_update_utc.timestamp(), crl.next_update_utc.timestamp()
    if last > now + CLOCK_SKEW_S:
        raise CrlError("CRL có lastUpdate ở tương lai")
    if nxt < now:
        raise CrlError("CRL đã hết hạn (quá nextUpdate)")
    try:
        number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound:
        number = 0
    return CrlInfo(number, last, nxt, frozenset(r.serial_number for r in crl))


def http_fetch(ca_url: str, timeout: float = 5) -> bytes:
    with urllib.request.urlopen(f"{ca_url.rstrip('/')}/cert/crl", timeout=timeout) as r:
        return r.read()


class RevocationChecker:
    def __init__(self, ca_pem: bytes, fetch, now=time.time):
        """fetch: hàm không tham số trả về CRL dạng PEM (bytes hoặc str)."""
        self.ca_pem, self.fetch, self.now = ca_pem, fetch, now
        self.info: CrlInfo | None = None
        self.last_error = ""

    def refresh(self) -> bool:
        """Tải và nạp CRL mới. Trả về True nếu thành công; không bao giờ ném lỗi."""
        try:
            raw = self.fetch()
            pem = raw.encode() if isinstance(raw, str) else raw
            new = parse_crl(pem, self.ca_pem, self.now())
            if self.info is not None and new.number < self.info.number:
                raise CrlError(f"CRL cũ hơn bản đang giữ (#{new.number} < #{self.info.number})")
            self.info, self.last_error = new, ""
            return True
        except Exception as e:
            self.last_error = f"{type(e).__name__}: {e}"
            return False

    def _valid_info(self) -> CrlInfo:
        if self.info is None:
            raise HandshakeError("chưa có CRL hợp lệ (fail-closed)")
        if self.info.next_update < self.now():
            raise HandshakeError("CRL đang giữ đã hết hạn và chưa tải được bản mới (fail-closed)")
        return self.info

    def is_revoked(self, cert: x509.Certificate) -> bool:
        return cert.serial_number in self._valid_info().revoked

    def check(self, cert: x509.Certificate) -> None:
        """Dùng làm `revocation_check` của Handshake: ném HandshakeError nếu bị thu hồi."""
        if self.is_revoked(cert):
            raise HandshakeError(f"chứng thư đã bị thu hồi (serial {cert.serial_number:x})")

    def summary(self) -> str:
        if self.info is None:
            return "chưa có CRL"
        return f"CRL #{self.info.number}, {len(self.info.revoked)} chứng thư bị thu hồi"