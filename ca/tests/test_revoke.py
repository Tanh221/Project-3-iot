"""Test tuần 9 (phía CA): thu hồi chứng thư và CRL.  Chạy: pytest -v ca/tests/test_revoke.py"""
import datetime as dt
import sqlite3
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from app import db
from app.main import create_app

ADMIN = {"X-Admin-Token": "admin-secret"}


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
    client = TestClient(create_app(s))
    return SimpleNamespace(client=client, ca_cert=cert, db_path=s.db_path)


def enroll(env, device_id):
    token = f"tok-{device_id}"
    with db.connect(env.db_path) as conn:
        conn.execute("INSERT INTO devices (device_id, token_hash) VALUES (?, ?)",
                     (device_id, db.hash_token(token)))
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder().subject_name(_name(device_id))
           .sign(key, hashes.SHA256())).public_bytes(serialization.Encoding.PEM).decode()
    r = env.client.post("/cert/enroll", json={"device_id": device_id, "token": token, "csr_pem": csr})
    assert r.status_code == 200, r.text
    return r.json()["serial"]


def get_crl(env):
    r = env.client.get("/cert/crl")
    assert r.status_code == 200
    crl = x509.load_pem_x509_crl(r.text.encode())
    assert crl.is_signature_valid(env.ca_cert.public_key())
    return crl


def test_empty_crl_is_valid_and_signed(env):
    crl = get_crl(env)
    assert len(list(crl)) == 0
    assert crl.issuer == env.ca_cert.subject
    assert crl.next_update_utc > crl.last_update_utc


def test_revoke_by_serial_appears_in_crl_with_reason(env):
    serial = enroll(env, "device-a")
    r = env.client.post("/cert/revoke", json={"serial": serial, "reason": "keyCompromise"}, headers=ADMIN)
    assert r.status_code == 200
    crl = get_crl(env)
    entries = list(crl)
    assert [format(e.serial_number, "x") for e in entries] == [serial]
    reason = entries[0].extensions.get_extension_for_class(x509.CRLReason).value.reason
    assert reason == x509.ReasonFlags.key_compromise


def test_unrevoked_device_not_in_crl(env):
    a, b = enroll(env, "device-a"), enroll(env, "device-b")
    env.client.post("/cert/revoke", json={"serial": a}, headers=ADMIN)
    serials = {format(e.serial_number, "x") for e in get_crl(env)}
    assert a in serials and b not in serials


def test_revoke_by_device_id(env):
    serial = enroll(env, "device-a")
    r = env.client.post("/cert/revoke", json={"device_id": "device-a"}, headers=ADMIN)
    assert r.status_code == 200
    assert {format(e.serial_number, "x") for e in get_crl(env)} == {serial}


def test_revoke_requires_admin_token(env):
    serial = enroll(env, "device-a")
    assert env.client.post("/cert/revoke", json={"serial": serial}).status_code == 401
    assert env.client.post("/cert/revoke", json={"serial": serial},
                           headers={"X-Admin-Token": "sai"}).status_code == 401
    assert len(list(get_crl(env))) == 0


def test_revoke_disabled_without_admin_token_config(env, monkeypatch, tmp_path):
    monkeypatch.delenv("ADMIN_TOKEN")
    s = SimpleNamespace(db_path=env.db_path, ca_cert_path=str(tmp_path / "ca.crt"),
                        ca_key_path=str(tmp_path / "ca.key"), cert_days=30, crl_url="x")
    c = TestClient(create_app(s))
    assert c.post("/cert/revoke", json={"serial": "1"}, headers=ADMIN).status_code == 503


def test_revoke_validation(env):
    enroll(env, "device-a")
    assert env.client.post("/cert/revoke", json={}, headers=ADMIN).status_code == 400
    assert env.client.post("/cert/revoke", json={"serial": "1", "device_id": "x"},
                           headers=ADMIN).status_code == 400
    assert env.client.post("/cert/revoke", json={"serial": "deadbeef"}, headers=ADMIN).status_code == 404
    assert env.client.post("/cert/revoke", json={"serial": "1", "reason": "bậy"},
                           headers=ADMIN).status_code == 422


def test_revoke_is_idempotent_single_crl_entry(env):
    serial = enroll(env, "device-a")
    r1 = env.client.post("/cert/revoke", json={"serial": serial}, headers=ADMIN).json()
    r2 = env.client.post("/cert/revoke", json={"serial": serial, "reason": "keyCompromise"},
                         headers=ADMIN).json()
    assert r1["revoked"][0]["already"] is False and r2["revoked"][0]["already"] is True
    entries = list(get_crl(env))
    assert len(entries) == 1
    # lý do/thời điểm đầu tiên được giữ nguyên
    assert entries[0].extensions.get_extension_for_class(x509.CRLReason).value.reason \
        == x509.ReasonFlags.unspecified


def test_crl_number_increases(env):
    n1 = get_crl(env).extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    n2 = get_crl(env).extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    assert n2 > n1


def test_status_endpoint(env):
    serial = enroll(env, "device-a")
    assert env.client.get(f"/cert/status/{serial}").json()["status"] == "ACTIVE"
    env.client.post("/cert/revoke", json={"serial": serial}, headers=ADMIN)
    st = env.client.get(f"/cert/status/{serial}").json()
    assert st["status"] == "REVOKED" and st["revoked_at"]
    assert env.client.get("/cert/status/ffff").status_code == 404


def test_migrates_old_db_without_reason_column(tmp_path):
    p = str(tmp_path / "old.db")
    conn = sqlite3.connect(p)
    conn.executescript("""
        CREATE TABLE devices (device_id TEXT PRIMARY KEY, token_hash TEXT NOT NULL,
                              enrolled INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE certificates (serial TEXT PRIMARY KEY, device_id TEXT NOT NULL, subject TEXT NOT NULL,
            not_before TEXT NOT NULL, not_after TEXT NOT NULL, fingerprint TEXT NOT NULL, pem TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'ACTIVE', revoked_at TEXT);""")
    conn.commit()
    conn.close()
    db.init_db(p)
    db.init_db(p)   # chạy lại không lỗi
    with db.connect(p) as c:
        assert "reason" in {r["name"] for r in c.execute("PRAGMA table_info(certificates)")}