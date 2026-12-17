"""Tuan 10 - Do hieu nang o tang ung dung (Python): thoi gian handshake, kich thuoc ban tin,
toc do seal/open cua 3 thuat toan AEAD, RAM dinh (peak RSS).

Chay tren may:      python device/bench_handshake.py --outdir bench/results --label host
Chay trong Docker:  xem bench/run_docker.sh (gioi han --cpus / --memory)

Tu tao CA + 2 chung thu tam thoi trong bo nho (khong can broker, khong can CA service),
nen ket qua chi phan anh chi phi mat ma + Python, khong co do tre mang/MQTT.
"""
import argparse
import csv
import datetime as dt
import os
import platform
import resource
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography import x509                                    # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec          # noqa: E402
from cryptography.x509.oid import NameOID                         # noqa: E402

from aead import ASCON, AESGCM_, CHACHA, NAMES                    # noqa: E402
from handshake import Handshake, ReplayGuard, encode              # noqa: E402
from secure_channel import SecureChannel                          # noqa: E402


# ---------- chung thu tam ----------
def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca():
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(_name("bench-ca")).issuer_name(_name("bench-ca"))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    return key, cert


def make_dev(ca_key, ca_cert, cn):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(ca_cert.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
            .sign(ca_key, hashes.SHA256()))
    return key, cert.public_bytes(serialization.Encoding.PEM)


# ---------- tien ich ----------
def rss_mb():
    """Peak RSS cua tien trinh (Linux: ru_maxrss tinh bang KB)."""
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def read_cgroup():
    """Doc gioi han CPU/RAM that su ma container nhan (cgroup v2, roi v1)."""
    cpu = mem = "n/a"
    try:
        q = open("/sys/fs/cgroup/cpu.max").read().split()
        cpu = "unlimited" if q[0] == "max" else f"{int(q[0]) / int(q[1]):.2f}"
    except OSError:
        try:
            q = int(open("/sys/fs/cgroup/cpu/cpu.cfs_quota_us").read())
            p = int(open("/sys/fs/cgroup/cpu/cpu.cfs_period_us").read())
            cpu = "unlimited" if q < 0 else f"{q / p:.2f}"
        except OSError:
            pass
    for path in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            v = open(path).read().strip()
            mem = "unlimited" if v == "max" or int(v) > 1 << 50 else f"{int(v) / 2**20:.0f}MiB"
            break
        except OSError:
            pass
    return cpu, mem


def append_rows(path, header, rows):
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(header)
        w.writerows(rows)


# ---------- do handshake ----------
def bench_handshake(n, env):
    ca_pem, ka, ca_cert, kb, cb = env
    ga, gb = ReplayGuard(), ReplayGuard()
    ph = {"init": [], "A.start": [], "B.on_hello": [], "A.on_reply": [], "B.on_finish": [],
          "total": [], "cpu_total": []}
    sizes = None
    last = None
    for _ in range(n):
        c0 = time.process_time()
        t0 = time.perf_counter()
        a = Handshake("device-a", ka, ca_cert, ca_pem, ga)
        b = Handshake("device-b", kb, cb, ca_pem, gb)
        t1 = time.perf_counter()
        m1 = a.start("device-b")
        t2 = time.perf_counter()
        m2 = b.on_hello(m1)
        t3 = time.perf_counter()
        m3 = a.on_reply(m2)
        t4 = time.perf_counter()
        b.on_finish(m3)
        t5 = time.perf_counter()
        c1 = time.process_time()
        assert a.session.fingerprint() == b.session.fingerprint()
        for k, v in (("init", t1 - t0), ("A.start", t2 - t1), ("B.on_hello", t3 - t2),
                     ("A.on_reply", t4 - t3), ("B.on_finish", t5 - t4), ("total", t5 - t0),
                     ("cpu_total", c1 - c0)):
            ph[k].append(v * 1e3)           # ms
        sizes = [len(encode(m)) for m in (m1, m2, m3)]
        last = (a, b)
    return ph, sizes, last


# ---------- do kenh du lieu ----------
def bench_channel(a_hs, b_hs, ka, kb, pkts):
    rows = []
    for alg in (ASCON, AESGCM_, CHACHA):
        for size, signed in ((16, False), (64, False), (256, False), (1024, False), (16, True)):
            n = pkts if size <= 64 else max(50, pkts // 5)
            ca = SecureChannel(a_hs.session, "device-a", ka, alg)
            cb = SecureChannel(b_hs.session, "device-b", kb, alg)
            payload = os.urandom(size)
            seal_t, open_t, packets = [], [], []
            for _ in range(n):
                t0 = time.perf_counter_ns()
                p = ca.seal(payload, signed=signed)
                seal_t.append(time.perf_counter_ns() - t0)
                packets.append(p)
            for p in packets:
                t0 = time.perf_counter_ns()
                body, _ = cb.open(p)
                open_t.append(time.perf_counter_ns() - t0)
            assert body == payload
            ms, mo = statistics.median(seal_t) / 1e3, statistics.median(open_t) / 1e3
            rows.append([NAMES[alg], size, "signed" if signed else "plain", len(packets[0]),
                         f"{ms:.1f}", f"{mo:.1f}", f"{1e6 / (ms + mo):.0f}"])
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=200, help="so lan handshake")
    ap.add_argument("--pkts", type=int, default=500, help="so goi moi o do kenh du lieu")
    ap.add_argument("--outdir", default=".")
    ap.add_argument("--label", default="host")
    args = ap.parse_args()
    os.makedirs(args.outdir, exist_ok=True)

    rss0 = rss_mb()
    ca_key, ca_cert = make_ca()
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    ka, cert_a = make_dev(ca_key, ca_cert, "device-a")
    kb, cert_b = make_dev(ca_key, ca_cert, "device-b")
    env = (ca_pem, ka, cert_a, kb, cert_b)

    bench_handshake(5, env)                                   # khoi dong (warm-up)
    t0 = time.perf_counter()
    ph, sizes, last = bench_handshake(args.n, env)
    wall = time.perf_counter() - t0
    rss1 = rss_mb()
    rows = bench_channel(last[0], last[1], ka, kb, args.pkts)
    rss2 = rss_mb()

    cpu_lim, mem_lim = read_cgroup()
    meta = [args.label, cpu_lim, mem_lim, platform.python_version(), args.n]
    hrows = []
    for k, v in ph.items():
        unit = "ms"
        hrows.append(meta + [k, f"{statistics.median(v):.3f}", f"{pct(v, 95):.3f}", f"{min(v):.3f}", unit])
    for name, s in zip(("HELLO", "REPLY", "FINISH"), sizes):
        hrows.append(meta + [f"size.{name}", s, s, s, "bytes"])
    hrows.append(meta + ["size.total", sum(sizes), sum(sizes), sum(sizes), "bytes"])
    hrows.append(meta + ["rate", f"{args.n / wall:.1f}", "", "", "handshakes/s"])
    for name, v in (("rss.start", rss0), ("rss.after_handshake", rss1), ("rss.after_channel", rss2)):
        hrows.append(meta + [name, f"{v:.1f}", "", "", "MiB"])
    append_rows(os.path.join(args.outdir, "handshake.csv"),
                ["label", "cpu_limit", "mem_limit", "python", "n", "metric", "median", "p95", "min", "unit"], hrows)
    append_rows(os.path.join(args.outdir, "channel.csv"),
                ["label", "cpu_limit", "mem_limit", "alg", "payload_B", "mode", "packet_B",
                 "seal_us", "open_us", "pkts_per_s"], [[args.label, cpu_lim, mem_lim] + r for r in rows])

    print(f"[{args.label}] cgroup cpu={cpu_lim} mem={mem_lim}")
    print(f"handshake: median {statistics.median(ph['total']):.2f} ms  p95 {pct(ph['total'], 95):.2f} ms  "
          f"cpu {statistics.median(ph['cpu_total']):.2f} ms  sizes={sizes} (tong {sum(sizes)} B)")
    print(f"peak RSS: start {rss0:.1f} -> handshake {rss1:.1f} -> channel {rss2:.1f} MiB")
    for r in rows:
        print("  ", *r)


if __name__ == "__main__":
    main()