"""Đăng ký thiết bị + tạo enrollment token dùng 1 lần.
Dùng:  python provision.py device-a

Provision lại một thiết bị (reset để enroll lần nữa) sẽ THU HỒI mọi chứng thư còn hiệu lực
của thiết bị đó (lý do superseded), vì khóa riêng cũ sẽ không còn được dùng.
"""
import secrets
import sys
from datetime import datetime, timezone

from app import db
from app.config import Settings
from app.pki import DEVICE_ID_RE

if len(sys.argv) != 2 or not DEVICE_ID_RE.match(sys.argv[1]):
    sys.exit("Usage: python provision.py <device_id>   (3-64 ký tự: chữ, số, _ , -)")

device_id = sys.argv[1]
s = Settings()
db.init_db(s.db_path)
token = secrets.token_urlsafe(24)
with db.connect(s.db_path) as conn:
    revoked = [r for r in db.revoke(conn, "device_id", device_id, "superseded",
                                    datetime.now(timezone.utc).isoformat()) if not r["already"]]
    # INSERT OR REPLACE: provision lại = reset để enroll lần nữa
    conn.execute(
        "INSERT OR REPLACE INTO devices (device_id, token_hash, enrolled) VALUES (?, ?, 0)",
        (device_id, db.hash_token(token)))
if revoked:
    print(f"(đã thu hồi {len(revoked)} chứng thư cũ của {device_id}: superseded)")
print(f"device_id = {device_id}\ntoken     = {token}\n(token chỉ hiện một lần, hãy đưa vào env của container thiết bị)")