"""Tuần 9: tạo CRL (RFC 5280) do CA ký."""
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

# Lý do thu hồi hỗ trợ (tên theo RFC 5280, dùng cả ở API lẫn DB)
REASONS = {
    "unspecified": x509.ReasonFlags.unspecified,
    "keyCompromise": x509.ReasonFlags.key_compromise,
    "superseded": x509.ReasonFlags.superseded,
    "cessationOfOperation": x509.ReasonFlags.cessation_of_operation,
}


def build_crl(ca_cert: x509.Certificate, ca_key, revoked_rows, crl_number: int,
              valid_hours: float = 1.0, now: datetime | None = None) -> bytes:
    """Trả về CRL dạng PEM, ký bằng khóa CA. Hết hạn sau `valid_hours` (nextUpdate)."""
    now = now or datetime.now(timezone.utc)
    b = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now)
        .next_update(now + timedelta(hours=valid_hours))
        .add_extension(x509.CRLNumber(crl_number), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
                       critical=False)
    )
    for r in revoked_rows:
        when = datetime.fromisoformat(r["revoked_at"])
        entry = (
            x509.RevokedCertificateBuilder()
            .serial_number(int(r["serial"], 16))
            .revocation_date(when)
            .add_extension(x509.CRLReason(REASONS.get(r["reason"] or "unspecified",
                                                      x509.ReasonFlags.unspecified)),
                           critical=False)
            .build()
        )
        b = b.add_revoked_certificate(entry)
    return b.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)