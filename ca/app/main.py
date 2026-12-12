import base64
import hmac
import os
from datetime import datetime, timezone
from typing import Literal

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from . import crl, db, pki
from .config import Settings


class EnrollRequest(BaseModel):
    device_id: str
    token: str          # enrollment token cấp ngoài băng (provision.py)
    csr_pem: str


class EnrollResponse(BaseModel):
    serial: str
    certificate_pem: str
    chain_pem: list[str]   # [Root CA]


class RevokeRequest(BaseModel):
    serial: str | None = None       # thu hồi 1 chứng thư theo serial (hex)
    device_id: str | None = None    # hoặc mọi chứng thư đang hiệu lực của thiết bị
    reason: Literal["unspecified", "keyCompromise", "superseded", "cessationOfOperation"] = "unspecified"


class RenewRequest(BaseModel):
    cert_pem: str      # chứng thư hiện tại của thiết bị
    csr_pem: str       # CSR với KHÓA MỚI
    ts: int            # thời điểm ký (epoch giây)
    sig: str           # base64, chữ ký bằng khóa riêng CŨ trên b"RENEW|<serial>|<ts>|<csr_pem>"


RENEW_SKEW_S = 120


def _verify_with_cert(cert: x509.Certificate, sig: bytes, data: bytes) -> None:
    pub = cert.public_key()
    try:
        if isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(sig, data)
        else:
            pub.verify(sig, data, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise HTTPException(401, "chữ ký gia hạn không hợp lệ")


def _spki(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _iso(dt):
    return dt.astimezone(timezone.utc).isoformat()


def create_app(settings: Settings | None = None) -> FastAPI:
    s = settings or Settings()
    db.init_db(s.db_path)
    ca_cert, ca_key = pki.load_ca(s.ca_cert_path, s.ca_key_path)
    admin_token = os.getenv("ADMIN_TOKEN", "")
    crl_hours = float(os.getenv("CRL_VALID_HOURS", "1"))
    app = FastAPI(title="Project3 CA")

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/cert/ca", response_class=PlainTextResponse)
    def get_ca():
        return pki.cert_pem(ca_cert)

    @app.post("/cert/enroll", response_model=EnrollResponse)
    def enroll(req: EnrollRequest):
        # 1) Xác thực bước bootstrap: device_id + token. Cùng một lỗi cho "không tồn tại" và "sai token".
        with db.connect(s.db_path) as conn:
            row = conn.execute(
                "SELECT token_hash, enrolled FROM devices WHERE device_id = ?",
                (req.device_id,)).fetchone()
        if row is None or not db.token_matches(row["token_hash"], req.token):
            raise HTTPException(401, "device_id hoặc token không đúng")
        if row["enrolled"]:
            raise HTTPException(409, "Thiết bị đã enroll; cần provision lại để enroll lần nữa")

        # 2) Kiểm tra CSR theo chính sách
        try:
            csr = pki.parse_csr(req.csr_pem, req.device_id)
        except pki.CSRError as e:
            raise HTTPException(400, str(e))

        # 3) Ký chứng thư
        cert = pki.sign_csr(csr, ca_cert, ca_key, req.device_id, s.cert_days, s.crl_url)
        serial = format(cert.serial_number, "x")

        # 4) Lưu DB; UPDATE có điều kiện enrolled=0 để chặn 2 request đồng thời
        with db.connect(s.db_path) as conn:
            cur = conn.execute(
                "UPDATE devices SET enrolled = 1 WHERE device_id = ? AND enrolled = 0",
                (req.device_id,))
            if cur.rowcount != 1:
                raise HTTPException(409, "Thiết bị đã enroll")
            conn.execute(
                "INSERT INTO certificates (serial, device_id, subject, not_before, not_after,"
                " fingerprint, pem) VALUES (?,?,?,?,?,?,?)",
                (serial, req.device_id, cert.subject.rfc4514_string(),
                 _iso(cert.not_valid_before_utc), _iso(cert.not_valid_after_utc),
                 cert.fingerprint(hashes.SHA256()).hex(), pki.cert_pem(cert)))

        return EnrollResponse(
            serial=serial, certificate_pem=pki.cert_pem(cert),
            chain_pem=[pki.cert_pem(ca_cert)])

    # ---------- Tuần 9: thu hồi chứng thư ----------
    @app.post("/cert/revoke")
    def revoke(req: RevokeRequest, x_admin_token: str = Header(default="")):
        """Chỉ quản trị viên (header X-Admin-Token). Idempotent: thu hồi lại không lỗi."""
        if not admin_token:
            raise HTTPException(503, "Chưa cấu hình ADMIN_TOKEN trên CA")
        if not hmac.compare_digest(admin_token, x_admin_token):
            raise HTTPException(401, "admin token không đúng")
        if (req.serial is None) == (req.device_id is None):
            raise HTTPException(400, "Cần đúng một trong: serial, device_id")
        when = _iso(datetime.now(timezone.utc))
        with db.connect(s.db_path) as conn:
            if req.serial is not None:
                out = db.revoke(conn, "serial", db.normalize_serial(req.serial), req.reason, when)
            else:
                out = db.revoke(conn, "device_id", req.device_id, req.reason, when)
        if not out:
            raise HTTPException(404, "Không tìm thấy chứng thư")
        return {"revoked": out, "reason": req.reason, "revoked_at": when}

    @app.get("/cert/crl", response_class=PlainTextResponse)
    def get_crl():
        """CRL (PEM) do CA ký; thiết bị tải về và kiểm tra trước khi tin chứng thư đối tác."""
        with db.connect(s.db_path) as conn:
            number = db.next_crl_number(conn)
            rows = db.revoked_certs(conn)
        return crl.build_crl(ca_cert, ca_key, rows, number, crl_hours).decode()

    @app.get("/cert/status/{serial}")
    def cert_status(serial: str):
        with db.connect(s.db_path) as conn:
            r = db.cert_status(conn, db.normalize_serial(serial))
        if r is None:
            raise HTTPException(404, "Không có chứng thư này")
        return dict(r)

    # ---------- Tuần 9: gia hạn chứng thư ----------
    @app.post("/cert/renew", response_model=EnrollResponse)
    def renew(req: RenewRequest):
        """Thiết bị xin chứng thư mới bằng cách chứng minh đang giữ khóa riêng của chứng thư cũ
        (còn hiệu lực, chưa bị thu hồi). Khóa mới bắt buộc khác khóa cũ; chứng thư cũ bị
        thu hồi (superseded) ngay khi cấp bản mới nên một yêu cầu gia hạn không dùng lại được."""
        try:
            old = x509.load_pem_x509_certificate(req.cert_pem.encode())
            old.verify_directly_issued_by(ca_cert)
            sig = base64.b64decode(req.sig, validate=True)
        except Exception:
            raise HTTPException(401, "chứng thư hiện tại không hợp lệ")
        now = datetime.now(timezone.utc)
        if not (old.not_valid_before_utc <= now <= old.not_valid_after_utc):
            raise HTTPException(401, "chứng thư đã hết hạn; cần provision lại")
        if abs(now.timestamp() - req.ts) > RENEW_SKEW_S:
            raise HTTPException(401, "timestamp yêu cầu gia hạn ngoài cửa sổ cho phép")
        cns = old.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if len(cns) != 1:
            raise HTTPException(401, "chứng thư hiện tại không hợp lệ")
        device_id, serial = cns[0].value, format(old.serial_number, "x")
        with db.connect(s.db_path) as conn:
            row = db.cert_status(conn, serial)
        if row is None or row["device_id"] != device_id or row["status"] != "ACTIVE":
            raise HTTPException(401, "chứng thư không còn hiệu lực (đã thu hồi, đã thay thế hoặc không có trong CA)")
        _verify_with_cert(old, sig, b"RENEW|" + serial.encode() + b"|" + str(req.ts).encode()
                          + b"|" + req.csr_pem.encode())
        try:
            csr = pki.parse_csr(req.csr_pem, device_id)
        except pki.CSRError as e:
            raise HTTPException(400, str(e))
        if _spki(csr.public_key()) == _spki(old.public_key()):
            raise HTTPException(400, "gia hạn phải dùng khóa mới, khác khóa của chứng thư cũ")
        cert = pki.sign_csr(csr, ca_cert, ca_key, device_id, s.cert_days, s.crl_url)
        new_serial = format(cert.serial_number, "x")
        with db.connect(s.db_path) as conn:
            if not db.supersede(conn, serial, _iso(now)):      # chặn 2 yêu cầu gia hạn song song
                raise HTTPException(409, "chứng thư vừa bị thay thế hoặc thu hồi")
            conn.execute(
                "INSERT INTO certificates (serial, device_id, subject, not_before, not_after,"
                " fingerprint, pem) VALUES (?,?,?,?,?,?,?)",
                (new_serial, device_id, cert.subject.rfc4514_string(),
                 _iso(cert.not_valid_before_utc), _iso(cert.not_valid_after_utc),
                 cert.fingerprint(hashes.SHA256()).hex(), pki.cert_pem(cert)))
        return EnrollResponse(serial=new_serial, certificate_pem=pki.cert_pem(cert),
                              chain_pem=[pki.cert_pem(ca_cert)])

    return app