"""Tuan 11 - Do THAT handshake TLS 1.3 (mTLS) va chi phi moi ban ghi (record) TLS, de so sanh
voi giao thuc tu xay (tuan 10).

Cach do: dung ssl.MemoryBIO (khong qua socket/mang that), bom byte qua lai giua client va
server nhu khi ban giao thuc tu xay cung duoc do trong mot tien trinh (device/bench_handshake.py),
nen hai benchmark cung phuong phap va so sanh cong bang: ca hai deu la CHI PHI THUAT TOAN + thu vien,
khong co do tre mang that.

Chung thu dung de do: tu tao TAM THOI, cung thuat toan/cau truc (EC P-256, CN=device-a/device-b,
khong SAN) nhu chung thu that cua he thong, nhung co them KeyUsage/ExtendedKeyUsage (serverAuth/
clientAuth) ma OpenSSL doi hoi o mot leaf certificate TLS thuc su - chung thu do CA cua du an cap
KHONG co cac extension nay (no chi du cho kiem tra rieng cua giao thuc tu xay: issuer/CN/chu ky,
khong phai kiem tra "purpose" kieu OpenSSL), nen khong dung truc tiep duoc cho mot handshake TLS
chuan. Day la mot diem can ghi vao bao cao, khong phai han che cua benchmark nay.

Chay:  python3 tls_bench.py --outdir bench/results
"""
import argparse
import csv
import datetime as dt
import os
import ssl
import statistics
import sys
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def append_rows(path, header, rows):
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(header)
        w.writerows(rows)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _gen_pki(tmpdir):
    """Tu tao mot bo chung thu TAM, CUNG THUAT TOAN va cau truc subject (P-256, CN=device-id,
    khong SAN) nhu CA that cua he thong, nhung co them KeyUsage/ExtendedKeyUsage ma OpenSSL
    doi hoi o mot leaf certificate TLS. Chung thu CA-cap that CHUA co cac extension nay (chi
    du cho kiem tra rieng cua giao thuc tu xay: issuer/CN/chu ky), nen khong dung truc tiep
    duoc cho mot ngan xep TLS chuan - day la mot phat hien can ghi vao bao cao, khong phai
    loi cua benchmark nay."""
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = (x509.CertificateBuilder().subject_name(_name("bench-ca")).issuer_name(_name("bench-ca"))
               .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
               .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
               .sign(ca_key, hashes.SHA256()))

    def leaf(cn, eku):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(ca_cert.subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False,
                                              content_commitment=False, data_encipherment=False,
                                              key_agreement=False, key_cert_sign=False, crl_sign=False,
                                              encipher_only=False, decipher_only=False), True)
                .add_extension(x509.ExtendedKeyUsage([eku]), False)
                .sign(ca_key, hashes.SHA256()))
        key_path = os.path.join(tmpdir, f"{cn}.key")
        crt_path = os.path.join(tmpdir, f"{cn}.crt")
        open(key_path, "wb").write(key.private_bytes(serialization.Encoding.PEM,
                                    serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        open(crt_path, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
        return key_path, crt_path

    ca_path = os.path.join(tmpdir, "ca.crt")
    open(ca_path, "wb").write(ca_cert.public_bytes(serialization.Encoding.PEM))
    a_key, a_crt = leaf("device-a", ExtendedKeyUsageOID.SERVER_AUTH)
    b_key, b_crt = leaf("device-b", ExtendedKeyUsageOID.CLIENT_AUTH)
    return ca_path, a_crt, a_key, b_crt, b_key


def make_contexts():
    tmpdir = tempfile.mkdtemp(prefix="tls_bench_pki_")
    ca, a_crt, a_key, b_crt, b_key = _gen_pki(tmpdir)

    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.minimum_version = ssl.TLSVersion.TLSv1_3
    sctx.maximum_version = ssl.TLSVersion.TLSv1_3
    sctx.load_cert_chain(a_crt, a_key)
    sctx.load_verify_locations(ca)
    sctx.verify_mode = ssl.CERT_REQUIRED   # mTLS: server doi hoi chung thu client

    cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cctx.minimum_version = ssl.TLSVersion.TLSv1_3
    cctx.maximum_version = ssl.TLSVersion.TLSv1_3
    cctx.load_cert_chain(b_crt, b_key)
    cctx.load_verify_locations(ca)
    cctx.check_hostname = False           # CN la device-id, khong phai hostname/SAN
    cctx.verify_mode = ssl.CERT_REQUIRED
    return sctx, cctx


def cn_of(ssl_obj):
    cert = ssl_obj.getpeercert()
    for rdn in cert.get("subject", ()):
        for key, val in rdn:
            if key == "commonName":
                return val
    return None


def pump(src_out_bio, dst_in_bio):
    """Chuyen toan bo byte dang cho o BIO xuat cua mot ben sang BIO nhap cua ben kia.
    Tra ve so byte da chuyen (= so byte TLS that su di qua day mang trong huong nay)."""
    data = src_out_bio.read()
    if data:
        dst_in_bio.write(data)
    return len(data)


def handshake_once():
    """1 lan bat tay TLS 1.3 mTLS day du qua MemoryBIO. Tra ve (client, server, cac BIO, tong_byte_2_chieu)."""
    sctx, cctx = CTXS
    c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = cctx.wrap_bio(c_in, c_out, server_hostname="device-a")
    server = sctx.wrap_bio(s_in, s_out, server_side=True)
    total = 0
    for _ in range(12):
        c_done = s_done = False
        try:
            client.do_handshake(); c_done = True
        except ssl.SSLWantReadError:
            pass
        total += pump(c_out, s_in)
        try:
            server.do_handshake(); s_done = True
        except ssl.SSLWantReadError:
            pass
        total += pump(s_out, c_in)
        if c_done and s_done:
            break
    else:
        raise RuntimeError("handshake khong hoan tat sau 12 vong bom")
    # moi ben xac minh dung id cua doi tac, giong verify_peer_cert cua giao thuc tu xay
    assert cn_of(client) == "device-a"
    assert cn_of(server) == "device-b"
    return client, server, (c_in, c_out, s_in, s_out), total


def write_and_measure(client, server, bios, payload):
    """Client ghi payload (1 ban tin ung dung); do so byte TLS thuc su tao ra va doc lai o server."""
    c_in, c_out, s_in, s_out = bios
    t0 = time.perf_counter_ns()
    client.write(payload)
    sent = pump(c_out, s_in)
    t1 = time.perf_counter_ns()
    got = server.read(len(payload) + 256)
    t2 = time.perf_counter_ns()
    assert got == payload
    return sent, (t1 - t0) / 1e3, (t2 - t1) / 1e3   # bytes, seal_us (ghi+pump), open_us (doc)


def main():
    global CTXS
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", default=".")
    ap.add_argument("--n", type=int, default=200, help="so lan handshake")
    ap.add_argument("--reps", type=int, default=100, help="so lan ghi/doc moi kich thuoc")
    ap.add_argument("--label", default="tls1.3-mtls-p256")
    a = ap.parse_args()
    os.makedirs(a.outdir, exist_ok=True)

    CTXS = make_contexts()

    for _ in range(5):            # khoi dong
        handshake_once()

    times, sizes = [], None
    for _ in range(a.n):
        t0 = time.perf_counter()
        client, server, bios, total = handshake_once()
        times.append((time.perf_counter() - t0) * 1e3)   # ms
        sizes = total

    meta = [a.label, ssl.OPENSSL_VERSION, sys.version.split()[0], a.n]
    hrows = [
        meta + ["handshake_total", f"{statistics.median(times):.3f}", f"{pct(times, 95):.3f}",
                f"{min(times):.3f}", "ms"],
        meta + ["size.total", sizes, sizes, sizes, "bytes"],
        meta + ["rate", f"{a.n / (sum(times) / 1e3):.1f}", "", "", "handshakes/s"],
    ]
    append_rows(os.path.join(a.outdir, "tls_handshake.csv"),
                ["label", "openssl", "python", "n", "metric", "median", "p95", "min", "unit"], hrows)

    client, server, bios, _ = handshake_once()
    orows = []
    for size in (16, 64, 256, 1024, 4096):
        payload = os.urandom(size)
        for _ in range(5):
            write_and_measure(client, server, bios, payload)   # khoi dong
        bts, ws, rs = [], [], []
        for _ in range(a.reps):
            b, w, r = write_and_measure(client, server, bios, payload)
            bts.append(b); ws.append(w); rs.append(r)
        orows.append([a.label, size, bts[0], bts[0] - size,
                      f"{statistics.median(ws):.2f}", f"{statistics.median(rs):.2f}"])
    append_rows(os.path.join(a.outdir, "tls_overhead.csv"),
                ["label", "payload_B", "record_B", "overhead_B", "write_us", "read_us"], orows)

    print(f"Handshake TLS 1.3 mTLS: trung vi {statistics.median(times):.3f} ms, "
          f"p95 {pct(times, 95):.3f} ms, toc do ~{a.n / (sum(times) / 1e3):.1f} handshake/s, "
          f"tong du lieu bat tay {sizes} byte (2 chieu).")
    print("Chi phi moi ban ghi (payload -> so byte TLS thuc su gui):")
    for r in orows:
        print(f"  {r[1]:>5} B -> {r[2]:>5} B record (+{r[3]} B overhead), "
              f"ghi {r[4]} us, doc {r[5]} us")


if __name__ == "__main__":
    main()