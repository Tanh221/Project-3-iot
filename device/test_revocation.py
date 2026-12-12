"""Test tuần 9 (phía thiết bị): CRL và từ chối chứng thư bị thu hồi.
Chạy từ thư mục gốc project3:  pytest -v device/test_revocation.py
"""
import datetime as dt
import os
import sys

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

sys.path.insert(0, os.path.dirname(__file__))
from handshake import Handshake, HandshakeError  # noqa: E402
from revocation import CrlError, RevocationChecker, parse_crl  # noqa: E402
from test_handshake import make_ca, make_dev  # noqa: E402

NOW = dt.datetime.now(dt.timezone.utc)


def make_crl(ca_key, ca_cert, serials=(), number=1, last=None, nxt=None):
    last = last or NOW - dt.timedelta(minutes=1)
    nxt = nxt or NOW + dt.timedelta(hours=1)
    b = (x509.CertificateRevocationListBuilder().issuer_name(ca_cert.subject)
         .last_update(last).next_update(nxt)
         .add_extension(x509.CRLNumber(number), False))
    for sn in serials:
        b = b.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(sn).revocation_date(last).build())
    return b.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


def serial_of(cert_pem: bytes) -> int:
    return x509.load_pem_x509_certificate(cert_pem).serial_number


@pytest.fixture
def pki():
    ca_key, ca_cert = make_ca()
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    ka, cert_a = make_dev(ca_key, ca_cert, "device-a")
    kb, cert_b = make_dev(ca_key, ca_cert, "device-b")
    return dict(ca_key=ca_key, ca_cert=ca_cert, ca_pem=ca_pem, ka=ka, cert_a=cert_a,
                kb=kb, cert_b=cert_b)


def test_parse_valid_crl(pki):
    pem = make_crl(pki["ca_key"], pki["ca_cert"], [serial_of(pki["cert_b"])], number=7)
    info = parse_crl(pem, pki["ca_pem"], NOW.timestamp())
    assert info.number == 7 and serial_of(pki["cert_b"]) in info.revoked


def test_crl_signed_by_other_ca_rejected(pki):
    evil_key, evil_ca = make_ca("evil-ca")
    with pytest.raises(CrlError):
        parse_crl(make_crl(evil_key, evil_ca), pki["ca_pem"], NOW.timestamp())


def test_expired_crl_rejected(pki):
    pem = make_crl(pki["ca_key"], pki["ca_cert"], last=NOW - dt.timedelta(hours=3),
                   nxt=NOW - dt.timedelta(hours=2))
    with pytest.raises(CrlError, match="hết hạn"):
        parse_crl(pem, pki["ca_pem"], NOW.timestamp())


def test_future_crl_rejected(pki):
    pem = make_crl(pki["ca_key"], pki["ca_cert"], last=NOW + dt.timedelta(hours=2),
                   nxt=NOW + dt.timedelta(hours=3))
    with pytest.raises(CrlError, match="tương lai"):
        parse_crl(pem, pki["ca_pem"], NOW.timestamp())


def test_garbage_crl_rejected(pki):
    with pytest.raises(CrlError):
        parse_crl(b"khong phai crl", pki["ca_pem"], NOW.timestamp())


def test_checker_detects_revoked_and_good(pki):
    pem = make_crl(pki["ca_key"], pki["ca_cert"], [serial_of(pki["cert_b"])])
    rc = RevocationChecker(pki["ca_pem"], lambda: pem)
    assert rc.refresh()
    cert_a = x509.load_pem_x509_certificate(pki["cert_a"])
    cert_b = x509.load_pem_x509_certificate(pki["cert_b"])
    rc.check(cert_a)                        # không ném lỗi
    with pytest.raises(HandshakeError, match="thu hồi"):
        rc.check(cert_b)


def test_fail_closed_without_crl(pki):
    rc = RevocationChecker(pki["ca_pem"], lambda: (_ for _ in ()).throw(OSError("CA down")))
    assert rc.refresh() is False and "CA down" in rc.last_error
    with pytest.raises(HandshakeError, match="fail-closed"):
        rc.check(x509.load_pem_x509_certificate(pki["cert_a"]))


def test_soft_fail_uses_cached_crl_until_expiry_then_fail_closed(pki):
    pem = make_crl(pki["ca_key"], pki["ca_cert"], nxt=NOW + dt.timedelta(hours=1))
    clock = [NOW.timestamp()]
    fail = [False]

    def fetch():
        if fail[0]:
            raise OSError("CA down")
        return pem

    rc = RevocationChecker(pki["ca_pem"], fetch, now=lambda: clock[0])
    cert_a = x509.load_pem_x509_certificate(pki["cert_a"])
    assert rc.refresh()
    fail[0] = True
    assert rc.refresh() is False
    rc.check(cert_a)                         # CRL cũ còn hạn -> vẫn dùng
    clock[0] += 2 * 3600                     # quá nextUpdate
    with pytest.raises(HandshakeError, match="hết hạn"):
        rc.check(cert_a)


def test_rollback_to_older_crl_ignored(pki):
    newer = make_crl(pki["ca_key"], pki["ca_cert"], [serial_of(pki["cert_b"])], number=10)
    older = make_crl(pki["ca_key"], pki["ca_cert"], [], number=5)   # chưa liệt kê cert_b
    feed = [newer, older]
    rc = RevocationChecker(pki["ca_pem"], lambda: feed.pop(0))
    assert rc.refresh() is True
    assert rc.refresh() is False and "cũ hơn" in rc.last_error
    with pytest.raises(HandshakeError, match="thu hồi"):
        rc.check(x509.load_pem_x509_certificate(pki["cert_b"]))


def _hs(pki, who, rc):
    k, c = (pki["ka"], pki["cert_a"]) if who == "a" else (pki["kb"], pki["cert_b"])
    return Handshake(f"device-{who}", k, c, pki["ca_pem"], revocation_check=rc.check)


def _checker(pki, serials=()):
    pem = make_crl(pki["ca_key"], pki["ca_cert"], serials)
    rc = RevocationChecker(pki["ca_pem"], lambda: pem)
    assert rc.refresh()
    return rc


def test_handshake_ok_when_nobody_revoked(pki):
    rc = _checker(pki)
    a, b = _hs(pki, "a", rc), _hs(pki, "b", rc)
    b.on_finish(a.on_reply(b.on_hello(a.start("device-b"))))
    assert a.session.fingerprint() == b.session.fingerprint()


def test_responder_rejects_revoked_initiator(pki):
    rc = _checker(pki, [serial_of(pki["cert_a"])])
    a, b = _hs(pki, "a", rc), _hs(pki, "b", rc)
    with pytest.raises(HandshakeError, match="thu hồi"):
        b.on_hello(a.start("device-b"))


def test_initiator_rejects_revoked_responder(pki):
    rc_b_view = _checker(pki)                           # B chưa biết A bị thu hồi
    rc_a_view = _checker(pki, [serial_of(pki["cert_b"])])   # A đã biết B bị thu hồi
    a, b = _hs(pki, "a", rc_a_view), _hs(pki, "b", rc_b_view)
    reply = b.on_hello(a.start("device-b"))
    with pytest.raises(HandshakeError, match="thu hồi"):
        a.on_reply(reply)


def test_handshake_without_checker_still_works_for_backward_compat(pki):
    a = Handshake("device-a", pki["ka"], pki["cert_a"], pki["ca_pem"])
    b = Handshake("device-b", pki["kb"], pki["cert_b"], pki["ca_pem"])
    b.on_finish(a.on_reply(b.on_hello(a.start("device-b"))))
    assert a.session is not None