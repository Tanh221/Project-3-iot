"""Tuan 10.3 - Ve bieu do tu cac file CSV trong bench/results/.

Chay tu thu muc goc project3 (can matplotlib:  pip install matplotlib):
    python bench/plot_results.py                 # doc bench/results, ghi bench/results/figs/*.png
    python bench/plot_results.py --results DIR   # thu muc khac
"""
import argparse
import csv
import os
import statistics
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

COL = {"ascon-ref": "#0072B2", "ascon-opt64": "#56B4E9",
       "aes128-gcm": "#D55E00", "chacha20-poly1305": "#009E73"}
LAB = {"ascon-ref": "ASCON-AEAD128 (ref)", "ascon-opt64": "ASCON-AEAD128 (opt64)",
       "aes128-gcm": "AES-128-GCM (OpenSSL)", "chacha20-poly1305": "ChaCha20-Poly1305 (OpenSSL)"}
ORDER = ["ascon-ref", "ascon-opt64", "aes128-gcm", "chacha20-poly1305"]
plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False,
                     "axes.grid": True, "grid.alpha": 0.3, "legend.frameon": False})


def rows(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def aead_table(path):
    """{(impl, size): trung binh median_ns cua encrypt va decrypt, va qua cac lan lap lai}."""
    acc = defaultdict(list)
    for r in rows(path):
        acc[(r["impl"], int(r["size_bytes"]))].append(float(r["median_ns"]))
    return {k: statistics.mean(v) for k, v in acc.items()}


def fig_aead(table, title, out):
    sizes = sorted({s for _, s in table})
    fig, ax = plt.subplots(figsize=(6.4, 4))
    for impl in ORDER:
        ys = [table.get((impl, s)) for s in sizes]
        if any(y is None for y in ys):
            continue
        ax.plot(sizes, ys, marker="o", color=COL[impl], label=LAB[impl])
    ax.set_xscale("log", base=2)
    ax.set_yscale("log")
    ax.set_xticks(sizes)
    ax.set_xticklabels([str(s) for s in sizes])
    ax.set_xlabel("Payload size (bytes)")
    ax.set_ylabel("Time per packet (ns, median)")
    ax.set_title(title)
    ax.legend()
    fig.tight_layout()
    fig.savefig(out, dpi=200)
    plt.close(fig)


def fig_small(tab_def, tab_no, out):
    """So sanh goi 16 B va 1024 B: co AES-NI vs khong AES-NI."""
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.8), sharey=False)
    for ax, size in zip(axes, (16, 1024)):
        x = range(len(ORDER))
        w = 0.38
        a = [tab_def.get((i, size), 0) for i in ORDER]
        b = [tab_no.get((i, size), 0) for i in ORDER]
        ax.bar([i - w / 2 for i in x], a, w, label="AES-NI on", color="#4C4C4C")
        ax.bar([i + w / 2 for i in x], b, w, label="AES-NI masked off", color="#BBBBBB")
        ax.set_xticks(list(x))
        ax.set_xticklabels(["ASCON\nref", "ASCON\nopt64", "AES-GCM", "ChaCha20"])
        ax.set_title(f"{size}-byte payload")
        ax.set_ylabel("ns per packet (median)")
        ax.grid(axis="x", visible=False)
    axes[0].legend()
    fig.tight_layout()
    fig.savefig(out, dpi=200)
    plt.close(fig)


def fig_pk(path, out):
    names = {"ecdsa-p256-sign": "ECDSA P-256 sign", "ecdsa-p256-verify": "ECDSA P-256 verify",
             "ed25519-sign": "Ed25519 sign", "ed25519-verify": "Ed25519 verify",
             "x25519-keygen": "X25519 keygen", "x25519-derive": "X25519 derive",
             "ecdh-p256-keygen": "ECDH P-256 keygen", "ecdh-p256-derive": "ECDH P-256 derive"}
    data = [(names.get(r["op"], r["op"]), float(r["median_ns"]) / 1e3) for r in rows(path)]
    data.sort(key=lambda t: t[1])
    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    ax.barh([d[0] for d in data], [d[1] for d in data], color="#0072B2")
    for i, d in enumerate(data):
        ax.text(d[1] + 1, i, f"{d[1]:.1f}", va="center", fontsize=9)
    ax.set_xlabel("Time per operation (microseconds, median)")
    ax.grid(axis="y", visible=False)
    fig.tight_layout()
    fig.savefig(out, dpi=200)
    plt.close(fig)


def handshake_data(path):
    d = defaultdict(dict)
    meta = {}
    for r in rows(path):
        d[r["label"]][r["metric"]] = float(r["median"]) if r["median"] else None
        meta[r["label"]] = r["cpu_limit"]
    return d, meta


def fig_hs_rate(d, meta, out):
    labels = list(d)
    cpus = [float(meta[l]) for l in labels]
    rate = [d[l]["rate"] for l in labels]
    base = next((d[l]["rate"] for l in labels if float(meta[l]) == 1.0), max(rate))
    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    ax.bar(range(len(labels)), rate, color="#0072B2")
    ax.plot(range(len(labels)), [base * min(c, 1.0) for c in cpus], linestyle="none", color="k",
            marker="_", markersize=28, markeredgewidth=2,
            label="proportional to CPU quota (single-threaded: at most 1 core)")
    ax.set_ylim(0, max(rate) * 1.3)
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels([f"{c:g} CPU\n{l.split('-')[-1]}" for c, l in zip(cpus, labels)])
    for i, v in enumerate(rate):
        ax.text(i, v, f"{v:.0f}", ha="center", va="bottom", fontsize=9)
    ax.set_ylabel("Full handshakes per second")
    ax.legend()
    ax.grid(axis="x", visible=False)
    fig.tight_layout()
    fig.savefig(out, dpi=200)
    plt.close(fig)


def fig_hs_phases(d, out):
    phases = [("init", "init (X25519 keygen)"), ("A.start", "A: HELLO (sign)"),
              ("B.on_hello", "B: verify HELLO + REPLY (sign)"),
              ("A.on_reply", "A: verify REPLY + FINISH (sign) + KDF"),
              ("B.on_finish", "B: verify FINISH + KDF")]
    cols = ["#999999", "#56B4E9", "#0072B2", "#D55E00", "#E69F00"]
    labels = list(d)
    fig, ax = plt.subplots(figsize=(7.2, 4.6))
    bottom = [0] * len(labels)
    for (k, name), c in zip(phases, cols):
        vals = [d[l][k] for l in labels]
        ax.bar(labels, vals, bottom=bottom, label=name, color=c)
        bottom = [b + v for b, v in zip(bottom, vals)]
    for i, b in enumerate(bottom):
        ax.text(i, b, f"{b:.2f}", ha="center", va="bottom", fontsize=9)
    ax.set_ylabel("Median time per handshake (ms)")
    ax.legend(fontsize=8, loc="upper center", bbox_to_anchor=(0.5, -0.22), ncol=2)
    ax.set_ylim(0, max(bottom) * 1.12)
    ax.grid(axis="x", visible=False)
    plt.setp(ax.get_xticklabels(), rotation=20, ha="right")
    fig.tight_layout()
    fig.savefig(out, dpi=200)
    plt.close(fig)


def fig_channel(path, out, label=None):
    rs = rows(path)
    label = label or rs[0]["label"]
    algs = ["ascon-aead128", "aes128-gcm", "chacha20-poly1305"]
    nm = {"ascon-aead128": "ASCON-AEAD128 (pure Python)", "aes128-gcm": "AES-128-GCM (cryptography/C)",
          "chacha20-poly1305": "ChaCha20-Poly1305 (cryptography/C)"}
    cl = {"ascon-aead128": "#0072B2", "aes128-gcm": "#D55E00", "chacha20-poly1305": "#009E73"}
    fig, ax = plt.subplots(figsize=(6.4, 4))
    for a in algs:
        pts = sorted((int(r["payload_B"]), float(r["seal_us"]) + float(r["open_us"]))
                     for r in rs if r["label"] == label and r["alg"] == a and r["mode"] == "plain")
        ax.plot([p[0] for p in pts], [p[1] for p in pts], marker="o", color=cl[a], label=nm[a])
    ax.set_xscale("log", base=2)
    ax.set_yscale("log")
    ax.set_xlabel("Payload size (bytes)")
    ax.set_ylabel("seal + open per packet (us, median)")
    ax.set_title(f"Application level (Python), container {label}")
    ax.legend()
    fig.tight_layout()
    fig.savefig(out, dpi=200)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "results"))
    ap.add_argument("--channel-label", default="1cpu-256m")
    a = ap.parse_args()
    R, F = a.results, os.path.join(a.results, "figs")
    os.makedirs(F, exist_ok=True)
    made = []

    def have(n):
        return os.path.exists(os.path.join(R, n))

    td = tn = None
    if have("aead_default.csv"):
        td = aead_table(os.path.join(R, "aead_default.csv"))
        fig_aead(td, "AEAD cost per packet, native C (AES-NI available)", os.path.join(F, "aead_default.png"))
        made.append("aead_default.png")
    if have("aead_noaesni.csv"):
        tn = aead_table(os.path.join(R, "aead_noaesni.csv"))
        fig_aead(tn, "AEAD cost per packet, native C (AES-NI masked off)", os.path.join(F, "aead_noaesni.png"))
        made.append("aead_noaesni.png")
    if td and tn:
        fig_small(td, tn, os.path.join(F, "aead_small_vs_large.png"))
        made.append("aead_small_vs_large.png")
    if have("pk.csv"):
        fig_pk(os.path.join(R, "pk.csv"), os.path.join(F, "public_key_ops.png"))
        made.append("public_key_ops.png")
    if have("handshake.csv"):
        d, meta = handshake_data(os.path.join(R, "handshake.csv"))
        fig_hs_rate(d, meta, os.path.join(F, "handshake_rate.png"))
        fig_hs_phases(d, os.path.join(F, "handshake_phases.png"))
        made += ["handshake_rate.png", "handshake_phases.png"]
    if have("channel.csv"):
        labels = {r["label"] for r in rows(os.path.join(R, "channel.csv"))}
        lab = a.channel_label if a.channel_label in labels else sorted(labels)[0]
        fig_channel(os.path.join(R, "channel.csv"), os.path.join(F, "channel_python.png"), lab)
        made.append("channel_python.png")
    print("Da ve:", ", ".join(made), "->", F)


if __name__ == "__main__":
    main()