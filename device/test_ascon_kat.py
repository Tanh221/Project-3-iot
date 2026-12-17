"""Kiểm tra ascon.py với toàn bộ vectơ kiểm thử chuẩn (KAT) của Ascon-AEAD128 (NIST SP 800-232).
File KAT lấy từ kho chính thức https://github.com/ascon/ascon-c (giấy phép CC0).
Chạy:  python -m pytest -v device/test_ascon_kat.py
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
import ascon  # noqa: E402

KAT = os.path.join(os.path.dirname(__file__), "kat", "LWC_AEAD_KAT_128_128.txt")


def load_vectors():
    out, rec = [], {}
    for line in open(KAT):
        line = line.strip()
        if not line:
            if rec:
                out.append(rec)
                rec = {}
            continue
        k, _, v = line.partition("=")
        rec[k.strip()] = v.strip()
    if rec:
        out.append(rec)
    return out


VECTORS = load_vectors()


def test_kat_file_is_complete():
    assert len(VECTORS) == 1089


def test_encrypt_matches_all_kat_vectors():
    for v in VECTORS:
        key, nonce, pt, ad, ct = (bytes.fromhex(v[x]) for x in ("Key", "Nonce", "PT", "AD", "CT"))
        assert bytes(ascon.ascon_encrypt(key, nonce, ad, pt)) == ct, f"Count = {v['Count']}"


def test_decrypt_matches_all_kat_vectors():
    for v in VECTORS:
        key, nonce, pt, ad, ct = (bytes.fromhex(v[x]) for x in ("Key", "Nonce", "PT", "AD", "CT"))
        out = ascon.ascon_decrypt(key, nonce, ad, ct)
        assert out is not None and bytes(out) == pt, f"Count = {v['Count']}"


@pytest.mark.parametrize("idx", [1, 100, 500])
def test_modified_tag_rejected(idx):
    v = VECTORS[idx]
    key, nonce, ad, ct = (bytes.fromhex(v[x]) for x in ("Key", "Nonce", "AD", "CT"))
    bad = bytearray(ct)
    bad[-1] ^= 1
    assert ascon.ascon_decrypt(key, nonce, ad, bytes(bad)) is None