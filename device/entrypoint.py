"""Entrypoint của container thiết bị: enroll (nếu chưa có chứng thư), gia hạn (nếu sắp hết hạn)
rồi chạy lệnh chính.

Docker: ENTRYPOINT ["python", "entrypoint.py"]  +  command: ["python", "d2d_client.py", "device-a", "device-b", "resp"]
Biến môi trường: DEVICE_ID, ENROLL_TOKEN, CA_URL, CA_CERT_PATH (root CA đã ghim), DATA_DIR,
RENEW_BEFORE_S (gia hạn khi chứng thư còn ít hơn số giây này; mặc định 7 ngày).
"""
import os
import sys

from pki_client import EnrollError, ensure_enrolled, maybe_renew

device_id = os.environ["DEVICE_ID"]
data_dir = os.getenv("DATA_DIR", "/data")
ca_url = os.getenv("CA_URL", "http://ca:8000")
ca_cert_path = os.getenv("CA_CERT_PATH", "/pinned/ca.crt")

try:
    ensure_enrolled(
        device_id=device_id,
        token=os.getenv("ENROLL_TOKEN", ""),
        ca_url=ca_url,
        ca_cert_path=ca_cert_path,
        data_dir=data_dir,
    )
    maybe_renew(device_id, ca_url, ca_cert_path, data_dir,
                renew_before_s=float(os.getenv("RENEW_BEFORE_S", str(7 * 86400))))
except EnrollError as e:
    sys.exit(f"[{device_id}] LỖI enroll/gia hạn: {e}")

# mqtt_client.py / d2d_client.py nạp ca.crt, <tên>.crt, <tên>.key từ CERT_DIR
os.environ.setdefault("CERT_DIR", data_dir)

if len(sys.argv) < 2:
    sys.exit("thiếu lệnh để chạy sau khi enroll")
os.execvp(sys.argv[1], sys.argv[1:])