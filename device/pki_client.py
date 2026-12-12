"""Tuần 6-9: thiết bị tự sinh khóa, tạo CSR, enroll với CA, lưu chứng thư; tuần 9: gia hạn.

Dùng thử trên máy (đứng ở thư mục device/):
  CA_URL=http://localhost:8000 CA_CERT_PATH=../certs/ca.crt \
  DEVICE_ID=device-a ENROLL_TOKEN=<token> DATA_DIR=enrolled-test \
  python pki_client.py
"""
import base64
import json
import os
import shutil
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID


class EnrollError(Exception):
    """Enroll/gia hạn thất bại (CA từ chối, không kết nối được, hoặc cert trả về không hợp lệ)."""


# ---------- Bước 1: khóa + CSR ----------
def generate_keypair() -> ec.EllipticCurvePrivateKey:
    """Khóa ECDSA P-256 (khớp chính sách CA: P-256 hoặc Ed25519)."""
    return ec.generate_private_key(ec.SECP256R1())


def build_csr(key: ec.EllipticCurvePrivateKey, device_id: str) -> str:
    """CSR PKCS10, CN = device_id, ký bằng chính khóa riêng (proof-of-possession)."""
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, device_id)]))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode()


def _key_pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def save_private_key(key: ec.EllipticCurvePrivateKey, path: Path) -> None:
    """Lưu khóa riêng với quyền 0600 (chỉ chủ sở hữu đọc được)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(_key_pem(key))


# ---------- Bước 2: enroll + kiểm tra + lưu ----------
def _post_json(url: str, payload: dict, retries: int, what: str) -> dict:
    """POST JSON. Lỗi HTTP từ CA -> EnrollError ngay; lỗi mạng -> thử lại tối đa `retries` giây."""
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    for _ in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as e:  # CA trả lỗi: không thử lại
            try:
                detail = json.load(e).get("detail", "")
            except Exception:
                detail = ""
            raise EnrollError(f"CA từ chối ({e.code}): {detail}")
        except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
            print(f"[{what}] chờ CA ({e})", flush=True)
            time.sleep(1)
    raise EnrollError(f"không kết nối được CA {url}")


def enroll(ca_url: str, device_id: str, token: str, csr_pem: str, retries: int = 30) -> dict:
    """POST /cert/enroll. CA có thể chưa sẵn sàng nên thử lại tối đa `retries` giây."""
    return _post_json(f"{ca_url.rstrip('/')}/cert/enroll",
                      {"device_id": device_id, "token": token, "csr_pem": csr_pem}, retries, "enroll")


def verify_issued_cert(cert_pem: str, key, ca_pem: str, device_id: str) -> None:
    """ kiểm tra cert nhận về đúng là của mình và do root CA đã ghim ký."""
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    ca = x509.load_pem_x509_certificate(ca_pem.encode())
    if cert.issuer != ca.subject:
        raise EnrollError("issuer của cert không khớp root CA đã ghim")
    try:
        ca.public_key().verify(
            cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm)
        )
    except Exception:
        raise EnrollError("chữ ký CA trên cert không hợp lệ")
    pub = lambda k: k.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if pub(cert.public_key()) != pub(key.public_key()):
        raise EnrollError("cert không chứa khóa công khai của thiết bị này")
    cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(cns) != 1 or cns[0].value != device_id:
        raise EnrollError("CN của cert không khớp device_id")
    now = datetime.now(timezone.utc)
    if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
        raise EnrollError("cert chưa có hiệu lực hoặc đã hết hạn")


def ensure_enrolled(device_id: str, token: str, ca_url: str, ca_cert_path: str, data_dir: str) -> None:
    """Nếu thiết bị đã có khóa + cert thì bỏ qua; chưa có thì enroll rồi lưu vào data_dir."""
    d = Path(data_dir)
    d.mkdir(parents=True, exist_ok=True)
    key_path, crt_path, ca_path = d / f"{device_id}.key", d / f"{device_id}.crt", d / "ca.crt"

    if key_path.exists() and crt_path.exists():
        print(f"[{device_id}] đã có chứng thư, bỏ qua enroll", flush=True)
        shutil.copyfile(ca_cert_path, ca_path)
        return
    if not token:
        raise EnrollError("chưa có chứng thư và ENROLL_TOKEN đang trống")

    pinned_ca = Path(ca_cert_path).read_text()
    key = generate_keypair()
    result = enroll(ca_url, device_id, token, build_csr(key, device_id))
    verify_issued_cert(result["certificate_pem"], key, pinned_ca, device_id)

    # Chỉ ghi ra đĩa sau khi mọi kiểm tra đã qua
    save_private_key(key, key_path)
    crt_path.write_text(result["certificate_pem"])
    ca_path.write_text(pinned_ca)
    print(f"[{device_id}] enroll thành công, serial={result['serial'][:12]}…", flush=True)


# ---------- Tuần 9: gia hạn chứng thư ----------
def cert_remaining_s(cert_pem: str | bytes) -> float:
    """Số giây còn lại đến khi chứng thư hết hạn (âm nếu đã hết hạn)."""
    if isinstance(cert_pem, str):
        cert_pem = cert_pem.encode()
    cert = x509.load_pem_x509_certificate(cert_pem)
    return cert.not_valid_after_utc.timestamp() - time.time()


def _sign(key, data: bytes) -> bytes:
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return key.sign(data)
    return key.sign(data, ec.ECDSA(hashes.SHA256()))


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    tmp = path.with_name(path.name + ".new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def maybe_renew(device_id: str, ca_url: str, ca_cert_path: str, data_dir: str,
                renew_before_s: float) -> bool:
    """Gia hạn nếu chứng thư còn ít hơn `renew_before_s` giây. Trả về True nếu đã gia hạn.

    Quy trình: sinh KHÓA MỚI + CSR, ký yêu cầu bằng khóa CŨ (chứng minh đang giữ khóa của
    chứng thư hiện tại), CA cấp chứng thư mới và thu hồi chứng thư cũ (superseded).
    """
    d = Path(data_dir)
    key_path, crt_path = d / f"{device_id}.key", d / f"{device_id}.crt"
    if not (key_path.exists() and crt_path.exists()):
        return False
    cert_pem = crt_path.read_text()
    remaining = cert_remaining_s(cert_pem)
    if remaining > renew_before_s:
        print(f"[{device_id}] chứng thư còn {remaining / 86400:.1f} ngày, chưa cần gia hạn", flush=True)
        return False
    if remaining <= 0:
        raise EnrollError("chứng thư đã hết hạn; cần provision lại để cấp mới")

    print(f"[{device_id}] chứng thư còn {remaining / 86400:.1f} ngày -> gia hạn", flush=True)
    old_key = serialization.load_pem_private_key(key_path.read_bytes(), None)
    old_serial = format(x509.load_pem_x509_certificate(cert_pem.encode()).serial_number, "x")
    pinned_ca = Path(ca_cert_path).read_text()
    new_key = generate_keypair()
    csr_pem = build_csr(new_key, device_id)
    ts = int(time.time())
    sig = _sign(old_key, b"RENEW|" + old_serial.encode() + b"|" + str(ts).encode() + b"|" + csr_pem.encode())
    result = _post_json(f"{ca_url.rstrip('/')}/cert/renew",
                        {"cert_pem": cert_pem, "csr_pem": csr_pem, "ts": ts,
                         "sig": base64.b64encode(sig).decode()}, 10, "renew")
    verify_issued_cert(result["certificate_pem"], new_key, pinned_ca, device_id)

    # Ghi cặp khóa/chứng thư mới (mỗi file thay thế nguyên tử) sau khi mọi kiểm tra đã qua
    _atomic_write(key_path, _key_pem(new_key), 0o600)
    _atomic_write(crt_path, result["certificate_pem"].encode(), 0o644)
    print(f"[{device_id}] gia hạn thành công, serial mới={result['serial'][:12]}… "
          f"(serial cũ {old_serial[:12]}… đã bị thay thế)", flush=True)
    return True


if __name__ == "__main__":
    try:
        ensure_enrolled(
            device_id=os.environ["DEVICE_ID"],
            token=os.getenv("ENROLL_TOKEN", ""),
            ca_url=os.getenv("CA_URL", "http://localhost:8000"),
            ca_cert_path=os.environ["CA_CERT_PATH"],
            data_dir=os.getenv("DATA_DIR", "enrolled-test"),
        )
    except (KeyError, EnrollError) as e:
        sys.exit(f"LỖI: {e}")