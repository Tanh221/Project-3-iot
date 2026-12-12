"""Test tuần 9 (phía CA): gia hạn chứng thư.  Chạy: python -m pytest -v tests/test_renew.py"""
import base64
import datetime as dt
import time
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from app import db
from app.main import create_app


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("ADMIN_TOKEN", "admin-secret")
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(_name("test-ca")).issuer_name(_name("test-ca"))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    (tmp_path / "ca.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "ca.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    s = SimpleNamespace(db_path=str(tmp_path / "ca.db"), ca_cert_path=str(tmp_path / "ca.crt"),
                        ca_key_path=str(tmp_path / "ca.key"), cert_days=30,
                        crl_url="http://ca:8000/cert/crl")
    return SimpleNamespace(client=TestClient(create_app(s)), ca_cert=cert, ca_key=key, db_path=s.db_path)


def make_csr(key, cn):
    algo = None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    return (x509.CertificateSigningRequestBuilder().subject_name(_name(cn)).sign(key, algo)
            ).public_bytes(serialization.Encoding.PEM).decode()


def sign(key, data):
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return key.sign(data)
    return key.sign(data, ec.ECDSA(hashes.SHA256()))


def enroll(env, device_id, key=None):
    key = key or ec.generate_private_key(ec.SECP256R1())
    token = f"tok-{device_id}"
    with db.connect(env.db_path) as conn:
        conn.execute("INSERT INTO devices (device_id, token_hash) VALUES (?, ?)",
                     (device_id, db.hash_token(token)))
    r = env.client.post("/cert/enroll", json={"device_id": device_id, "token": token,
                                              "csr_pem": make_csr(key, device_id)})
    assert r.status_code == 200, r.text
    return key, r.json()


def renew_body(old_key, old_cert_pem, serial, new_key, cn, ts=None, signer=None):
    ts = int(time.time()) if ts is None else ts
    csr = make_csr(new_key, cn)
    data = b"RENEW|" + serial.encode() + b"|" + str(ts).encode() + b"|" + csr.encode()
    sig = base64.b64encode(sign(signer or old_key, data)).decode()
    return {"cert_pem": old_cert_pem, "csr_pem": csr, "ts": ts, "sig": sig}


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def status(env, serial):
    return env.client.get(f"/cert/status/{serial}").json()


def test_renew_ok_issues_new_cert_and_supersedes_old(env):
    old_key, e = enroll(env, "device-a")
    nk = new_key()
    r = env.client.post("/cert/renew", json=renew_body(old_key, e["certificate_pem"], e["serial"], nk, "device-a"))
    assert r.status_code == 200, r.text
    j = r.json()
    new = x509.load_pem_x509_certificate(j["certificate_pem"].encode())
    new.verify_directly_issued_by(env.ca_cert)
    assert new.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "device-a"
    assert j["serial"] != e["serial"]
    assert new.public_key().public_numbers() == nk.public_key().public_numbers()
    assert status(env, j["serial"])["status"] == "ACTIVE"
    old = status(env, e["serial"])
    assert old["status"] == "REVOKED" and old["reason"] == "superseded"


def test_superseded_cert_appears_in_crl(env):
    old_key, e = enroll(env, "device-a")
    env.client.post("/cert/renew", json=renew_body(old_key, e["certificate_pem"], e["serial"], new_key(), "device-a"))
    crl = x509.load_pem_x509_crl(env.client.get("/cert/crl").text.encode())
    assert [format(x.serial_number, "x") for x in crl] == [e["serial"]]


def test_chain_of_renewals(env):
    k1, e1 = enroll(env, "device-a")
    k2 = new_key()
    e2 = env.client.post("/cert/renew", json=renew_body(k1, e1["certificate_pem"], e1["serial"], k2, "device-a")).json()
    k3 = new_key()
    r = env.client.post("/cert/renew", json=renew_body(k2, e2["certificate_pem"], e2["serial"], k3, "device-a"))
    assert r.status_code == 200


def test_replay_of_renew_request_rejected(env):
    old_key, e = enroll(env, "device-a")
    body = renew_body(old_key, e["certificate_pem"], e["serial"], new_key(), "device-a")
    assert env.client.post("/cert/renew", json=body).status_code == 200
    assert env.client.post("/cert/renew", json=body).status_code == 401   # chứng thư cũ đã bị thay thế


def test_wrong_signing_key_rejected(env):
    old_key, e = enroll(env, "device-a")
    thief = new_key()      # kẻ có chứng thư (công khai) nhưng không có khóa riêng
    body = renew_body(old_key, e["certificate_pem"], e["serial"], new_key(), "device-a", signer=thief)
    r = env.client.post("/cert/renew", json=body)
    assert r.status_code == 401 and "chữ ký" in r.json()["detail"]
    assert status(env, e["serial"])["status"] == "ACTIVE"


def test_stale_timestamp_rejected(env):
    old_key, e = enroll(env, "device-a")
    body = renew_body(old_key, e["certificate_pem"], e["serial"], new_key(), "device-a", ts=int(time.time()) - 3600)
    assert env.client.post("/cert/renew", json=body).status_code == 401


def test_revoked_cert_cannot_renew(env):
    old_key, e = enroll(env, "device-a")
    env.client.post("/cert/revoke", json={"serial": e["serial"]}, headers={"X-Admin-Token": "admin-secret"})
    r = env.client.post("/cert/renew", json=renew_body(old_key, e["certificate_pem"], e["serial"], new_key(), "device-a"))
    assert r.status_code == 401


def test_cert_from_other_ca_rejected(env):
    evil = ec.generate_private_key(ec.SECP256R1())
    dev = new_key()
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(_name("device-a")).issuer_name(_name("evil-ca"))
            .public_key(dev.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=5))
            .sign(evil, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    r = env.client.post("/cert/renew", json=renew_body(dev, pem, format(cert.serial_number, "x"), new_key(), "device-a"))
    assert r.status_code == 401


def test_expired_cert_rejected(env):
    dev = new_key()
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(_name("device-a")).issuer_name(env.ca_cert.subject)
            .public_key(dev.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=10)).not_valid_after(now - dt.timedelta(days=1))
            .sign(env.ca_key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    r = env.client.post("/cert/renew", json=renew_body(dev, pem, format(cert.serial_number, "x"), new_key(), "device-a"))
    assert r.status_code == 401 and "hết hạn" in r.json()["detail"]


def test_same_key_rejected(env):
    old_key, e = enroll(env, "device-a")
    r = env.client.post("/cert/renew", json=renew_body(old_key, e["certificate_pem"], e["serial"], old_key, "device-a"))
    assert r.status_code == 400 and "khóa mới" in r.json()["detail"]
    assert status(env, e["serial"])["status"] == "ACTIVE"


def test_csr_for_other_device_rejected(env):
    old_key, e = enroll(env, "device-a")
    r = env.client.post("/cert/renew", json=renew_body(old_key, e["certificate_pem"], e["serial"], new_key(), "device-b"))
    assert r.status_code == 400
    assert status(env, e["serial"])["status"] == "ACTIVE"


def test_ed25519_device_can_renew(env):
    k = ed25519.Ed25519PrivateKey.generate()
    _, e = enroll(env, "device-a", key=k)
    r = env.client.post("/cert/renew", json=renew_body(k, e["certificate_pem"], e["serial"],
                                                       ed25519.Ed25519PrivateKey.generate(), "device-a"))
    assert r.status_code == 200, r.text