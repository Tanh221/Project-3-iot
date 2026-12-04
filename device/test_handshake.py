"""Test tuan 7: chay `pytest -v device/test_handshake.py` (tu thu muc goc project3)."""
import copy
import datetime as dt
import os
import sys

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

sys.path.insert(0, os.path.dirname(__file__))
from handshake import Handshake, HandshakeError, ReplayGuard  # noqa: E402


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(cn="test-ca"):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(cn))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    return key, cert


def make_dev(ca_key, ca_cert, cn, days=7):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(ca_cert.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=10))
            .not_valid_after(now + dt.timedelta(days=days))
            .sign(ca_key, hashes.SHA256()))
    return key, cert.public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def env():
    ca_key, ca_cert = make_ca()
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    ka, ca_a = make_dev(ca_key, ca_cert, "device-a")
    kb, cb = make_dev(ca_key, ca_cert, "device-b")
    return dict(ca_key=ca_key, ca_cert=ca_cert, ca_pem=ca_pem,
                ka=ka, cert_a=ca_a, kb=kb, cert_b=cb)


def pair(env, guard_b=None):
    a = Handshake("device-a", env["ka"], env["cert_a"], env["ca_pem"])
    b = Handshake("device-b", env["kb"], env["cert_b"], env["ca_pem"], guard_b)
    return a, b


def run(a, b):
    m1 = a.start("device-b")
    m2 = b.on_hello(m1)
    m3 = a.on_reply(m2)
    b.on_finish(m3)
    return m1, m2, m3


def test_happy_path_same_keys(env):
    a, b = pair(env)
    run(a, b)
    assert a.session.k_send == b.session.k_recv
    assert a.session.k_recv == b.session.k_send
    assert a.session.k_send != a.session.k_recv
    assert a.session.fingerprint() == b.session.fingerprint()


def test_sessions_differ_each_time(env):
    a1, b1 = pair(env)
    a2, b2 = pair(env)
    run(a1, b1)
    run(a2, b2)
    assert a1.session.fingerprint() != a2.session.fingerprint()  # forward secrecy (ephemeral)


def test_replay_hello_rejected(env):
    guard = ReplayGuard()
    a, b = pair(env, guard)
    m1 = a.start("device-b")
    b.on_hello(m1)
    b2 = Handshake("device-b", env["kb"], env["cert_b"], env["ca_pem"], guard)
    with pytest.raises(HandshakeError, match="replay"):
        b2.on_hello(copy.deepcopy(m1))


def test_old_timestamp_rejected(env):
    a, b = pair(env)
    m1 = a.start("device-b")
    m1["ts"] -= 3600
    with pytest.raises(HandshakeError):
        b.on_hello(m1)


def test_cert_from_other_ca_rejected(env):
    evil_key, evil_ca = make_ca("evil-ca")
    ke, ce = make_dev(evil_key, evil_ca, "device-a")
    a = Handshake("device-a", ke, ce, env["ca_pem"])
    _, b = pair(env)
    with pytest.raises(HandshakeError, match="chung thu"):
        b.on_hello(a.start("device-b"))


def test_impersonation_cn_mismatch(env):
    # device-b co chung thu hop le nhung gia danh device-a
    a = Handshake("device-a", env["kb"], env["cert_b"], env["ca_pem"])
    _, b = pair(env)
    with pytest.raises(HandshakeError, match="CN"):
        b.on_hello(a.start("device-b"))


def test_stolen_cert_without_key_rejected(env):
    # ke tan cong co cert_a nhung khong co khoa rieng cua A
    a = Handshake("device-a", env["kb"], env["cert_a"], env["ca_pem"])
    _, b = pair(env)
    with pytest.raises(HandshakeError, match="chu ky"):
        b.on_hello(a.start("device-b"))


def test_tampered_ephemeral_key_rejected(env):
    a, b = pair(env)
    m1 = a.start("device-b")
    other = Handshake("x", env["ka"], env["cert_a"], env["ca_pem"]).start("device-b")
    m1["epk"] = other["epk"]  # MITM thay khoa X25519
    with pytest.raises(HandshakeError, match="chu ky"):
        b.on_hello(m1)


def test_expired_cert_rejected(env):
    ke, ce = make_dev(env["ca_key"], env["ca_cert"], "device-a", days=-2)
    a = Handshake("device-a", ke, ce, env["ca_pem"])
    _, b = pair(env)
    with pytest.raises(HandshakeError, match="het han"):
        b.on_hello(a.start("device-b"))


def test_replayed_reply_from_old_session_rejected(env):
    a1, b1 = pair(env)
    _, m2_old, _ = run(a1, b1)
    a2, _ = pair(env)
    a2.start("device-b")  # nonce_a moi -> reply cu khong ky nonce_a nay
    with pytest.raises(HandshakeError):
        a2.on_reply(m2_old)