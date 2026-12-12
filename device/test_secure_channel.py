"""Test tuần 8: chạy `pytest -v device/test_secure_channel.py` (từ thư mục gốc project3)."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from aead import AESGCM_, ASCON, CHACHA, Aead, AeadError  # noqa: E402
from secure_channel import ChannelError, SecureChannel  # noqa: E402
from handshake import Handshake  # noqa: E402
from test_handshake import make_ca, make_dev  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

ALGS = [ASCON, AESGCM_, CHACHA]


def handshake_pair():
    ca_key, ca_cert = make_ca()
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    ka, ca_ = make_dev(ca_key, ca_cert, "device-a")
    kb, cb = make_dev(ca_key, ca_cert, "device-b")
    a = Handshake("device-b", kb, cb, ca_pem)      # device-b khởi tạo (như trong Docker)
    b = Handshake("device-a", ka, ca_, ca_pem)
    m3 = a.on_reply(b.on_hello(a.start("device-a")))
    b.on_finish(m3)
    return (a.session, kb), (b.session, ka)        # (init=device-b), (resp=device-a)


def channels(alg=ASCON):
    (s_b, k_b), (s_a, k_a) = handshake_pair()
    return SecureChannel(s_b, "device-b", k_b, alg), SecureChannel(s_a, "device-a", k_a, alg)


@pytest.mark.parametrize("alg", ALGS)
def test_roundtrip_both_directions(alg):
    b, a = channels(alg)
    assert a.open(b.seal(b"temp=25.5C"))[0] == b"temp=25.5C"
    assert b.open(a.seal(b"ack"))[0] == b"ack"


@pytest.mark.parametrize("alg", ALGS)
def test_empty_and_long_payload(alg):
    b, a = channels(alg)
    assert a.open(b.seal(b""))[0] == b""
    big = os.urandom(1000)
    assert a.open(b.seal(big))[0] == big


@pytest.mark.parametrize("alg", ALGS)
def test_ciphertext_hides_plaintext_and_differs_each_packet(alg):
    b, _ = channels(alg)
    p1, p2 = b.seal(b"temp=25.5C"), b.seal(b"temp=25.5C")
    assert b"temp=25.5C" not in p1
    assert p1 != p2


@pytest.mark.parametrize("alg", ALGS)
def test_tampered_ciphertext_rejected(alg):
    b, a = channels(alg)
    pkt = bytearray(b.seal(b"temp=25.5C"))
    pkt[13] ^= 1
    with pytest.raises(ChannelError):
        a.open(bytes(pkt))


@pytest.mark.parametrize("alg", ALGS)
def test_tampered_header_rejected(alg):
    b, a = channels(alg)
    pkt = bytearray(b.seal(b"x"))
    pkt[10] ^= 1  # đổi seq
    with pytest.raises(ChannelError):
        a.open(bytes(pkt))


def test_replay_duplicate_rejected():
    b, a = channels()
    pkt = b.seal(b"x")
    a.open(pkt)
    with pytest.raises(ChannelError, match="replay"):
        a.open(pkt)


def test_out_of_order_within_window_ok_then_duplicate_rejected():
    b, a = channels()
    p0, p1, p2 = b.seal(b"0"), b.seal(b"1"), b.seal(b"2")
    assert a.open(p2)[0] == b"2"
    assert a.open(p0)[0] == b"0"
    with pytest.raises(ChannelError):
        a.open(p0)
    assert a.open(p1)[0] == b"1"


def test_too_old_seq_rejected():
    b, a = channels()
    old = b.seal(b"old")
    for _ in range(70):
        a.open(b.seal(b"n"))
    with pytest.raises(ChannelError, match="quá cũ"):
        a.open(old)


def test_failed_packet_does_not_burn_seq():
    b, a = channels()
    pkt = b.seal(b"x")
    bad = bytearray(pkt)
    bad[-1] ^= 1
    with pytest.raises(ChannelError):
        a.open(bytes(bad))
    assert a.open(pkt)[0] == b"x"   # gói thật vẫn nhận được


def test_reflection_rejected():
    b, a = channels()
    pkt = b.seal(b"x")
    with pytest.raises(ChannelError):
        b.open(pkt)   # phản chiếu gói về cho chính người gửi


def test_packet_from_other_session_rejected():
    b1, _ = channels()
    _, a2 = channels()
    with pytest.raises(ChannelError):
        a2.open(b1.seal(b"x"))


def test_signed_message_verified():
    b, a = channels()
    payload, ok = a.open(b.seal(b"ALERT temp>80C", signed=True))
    assert payload == b"ALERT temp>80C" and ok is True
    assert a.open(b.seal(b"normal"))[1] is False


def test_signed_message_forged_signature_rejected():
    (s_b, _), (s_a, k_a) = handshake_pair()
    from test_handshake import make_ca, make_dev
    ek, ec_ = make_ca("evil")
    evil_key, _ = make_dev(ek, ec_, "device-b")
    forger = SecureChannel(s_b, "device-b", evil_key)     # có khóa phiên nhưng không có khóa riêng của device-b
    receiver = SecureChannel(s_a, "device-a", k_a)
    with pytest.raises(ChannelError, match="chữ ký"):
        receiver.open(forger.seal(b"ALERT", signed=True))


def test_aead_wrong_key_and_aad():
    k1, k2 = os.urandom(32), os.urandom(32)
    for alg in ALGS:
        ct = Aead(alg, k1).encrypt(5, b"aad", b"hello")
        assert Aead(alg, k1).decrypt(5, b"aad", ct) == b"hello"
        for bad in (lambda: Aead(alg, k2).decrypt(5, b"aad", ct),
                    lambda: Aead(alg, k1).decrypt(5, b"AAD", ct),
                    lambda: Aead(alg, k1).decrypt(6, b"aad", ct)):
            with pytest.raises(AeadError):
                bad()