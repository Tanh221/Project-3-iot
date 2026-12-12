import hashlib
import hmac
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    device_id   TEXT PRIMARY KEY,
    token_hash  TEXT NOT NULL,           -- SHA-256 của enrollment token (dùng 1 lần)
    enrolled    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS certificates (
    serial      TEXT PRIMARY KEY,        -- hex
    device_id   TEXT NOT NULL REFERENCES devices(device_id),
    subject     TEXT NOT NULL,
    not_before  TEXT NOT NULL,           -- ISO 8601 UTC
    not_after   TEXT NOT NULL,
    fingerprint TEXT NOT NULL,           -- SHA-256 của DER
    pem         TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'ACTIVE',   -- ACTIVE | REVOKED
    revoked_at  TEXT,
    reason      TEXT                              -- lý do thu hồi (tên theo RFC 5280)
);
CREATE TABLE IF NOT EXISTS crl_state (            -- số hiệu CRL tăng dần (RFC 5280 CRLNumber)
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    crl_number  INTEGER NOT NULL
);
"""


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(path: str) -> None:
    with connect(path) as conn:
        conn.executescript(SCHEMA)
        # Di trú DB cũ (tạo ở tuần 5-8, chưa có cột reason)
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(certificates)")}
        if "reason" not in cols:
            conn.execute("ALTER TABLE certificates ADD COLUMN reason TEXT")


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def token_matches(stored_hash: str, token: str) -> bool:
    return hmac.compare_digest(stored_hash, hash_token(token))


# ---------- Thu hồi chứng thư (tuần 9) ----------
def normalize_serial(serial: str) -> str:
    s = serial.strip().lower()
    return s[2:] if s.startswith("0x") else s


def revoke(conn: sqlite3.Connection, where: str, arg: str, reason: str, when_iso: str) -> list[dict]:
    """Thu hồi mọi chứng thư ACTIVE khớp điều kiện (`serial` hoặc `device_id`).

    Trả về danh sách {serial, device_id, already} gồm cả chứng thư đã thu hồi từ trước
    (already=True) để lời gọi lặp lại vẫn idempotent. `where` chỉ nhận 2 giá trị cố định.
    """
    assert where in ("serial", "device_id")
    rows = conn.execute(
        f"SELECT serial, device_id, status FROM certificates WHERE {where} = ?", (arg,)
    ).fetchall()
    out = []
    for r in rows:
        if r["status"] == "ACTIVE":
            conn.execute(
                "UPDATE certificates SET status='REVOKED', revoked_at=?, reason=? WHERE serial=?",
                (when_iso, reason, r["serial"]))
        out.append({"serial": r["serial"], "device_id": r["device_id"],
                    "already": r["status"] != "ACTIVE"})
    return out


def revoked_certs(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT serial, revoked_at, reason FROM certificates WHERE status='REVOKED' "
        "ORDER BY revoked_at, serial").fetchall()


def next_crl_number(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT crl_number FROM crl_state WHERE id = 1").fetchone()
    n = (row["crl_number"] + 1) if row else 1
    conn.execute("INSERT INTO crl_state (id, crl_number) VALUES (1, ?) "
                 "ON CONFLICT(id) DO UPDATE SET crl_number = excluded.crl_number", (n,))
    return n


def cert_status(conn: sqlite3.Connection, serial: str):
    return conn.execute(
        "SELECT serial, device_id, status, revoked_at, reason, not_after "
        "FROM certificates WHERE serial = ?", (serial,)).fetchone()


def supersede(conn: sqlite3.Connection, serial: str, when_iso: str) -> bool:
    """Chuyển chứng thư ACTIVE -> REVOKED (superseded) khi đã được gia hạn. False nếu không còn ACTIVE."""
    cur = conn.execute(
        "UPDATE certificates SET status='REVOKED', revoked_at=?, reason='superseded' "
        "WHERE serial=? AND status='ACTIVE'", (when_iso, serial))
    return cur.rowcount == 1