"""
test_pqc.py -- correctness tests for the PQC migration toolkit.

Run:  python test_pqc.py
No pytest required; plain asserts with a summary at the end.
"""

from __future__ import annotations

import json
import os

import hybrid
from hkdf import hkdf, hkdf_expand, hkdf_extract
from toolkit import DATA_FILE, load_data


# --------------------------------------------------------------------------
# HKDF correctness vs. RFC 5869 test vectors (Appendix A)
# --------------------------------------------------------------------------
def test_hkdf_rfc5869_case1() -> None:
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    prk = hkdf_extract(salt, ikm)
    assert prk.hex() == (
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    ), "HKDF-Extract mismatch (RFC 5869 case 1)"
    okm = hkdf_expand(prk, info, 42)
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a"
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    ), "HKDF-Expand mismatch (RFC 5869 case 1)"


def test_hkdf_rfc5869_case3_empty_salt() -> None:
    ikm = bytes.fromhex("0b" * 22)
    okm = hkdf(ikm, length=42, salt=b"", info=b"")
    assert okm.hex() == (
        "8da4e775a563c18f715f802a063c5a31"
        "b8a11f5c5ee1879ec3454e5f3c738d2d"
        "9d201395faa4b61a96c8"
    ), "HKDF mismatch (RFC 5869 case 3, empty salt/info)"


# --------------------------------------------------------------------------
# Reference dataset integrity
# --------------------------------------------------------------------------
def test_dataset_loads_and_wellformed() -> None:
    assert os.path.exists(DATA_FILE)
    data = load_data()
    assert data["kems"] and data["signatures"]
    required_kem = {"name", "family", "nist_level", "public_key",
                    "secret_key", "ciphertext", "quantum_safe"}
    required_sig = {"name", "family", "nist_level", "public_key",
                    "secret_key", "signature", "quantum_safe"}
    for k in data["kems"]:
        assert required_kem <= set(k), f"KEM missing fields: {k.get('name')}"
        assert isinstance(k["public_key"], int) and k["public_key"] > 0
    for s in data["signatures"]:
        assert required_sig <= set(s), f"Sig missing fields: {s.get('name')}"
        assert isinstance(s["signature"], int) and s["signature"] > 0


def test_dataset_has_expected_algorithms() -> None:
    data = load_data()
    kem_names = {k["name"] for k in data["kems"]}
    sig_names = {s["name"] for s in data["signatures"]}
    for expected in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        assert expected in kem_names, f"missing {expected}"
    for expected in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
                     "Falcon-512", "SLH-DSA-128s"):
        assert expected in sig_names, f"missing {expected}"
    # classical baselines flagged NOT quantum-safe
    all_algos = data["kems"] + data["signatures"]
    classical = [a for a in all_algos if not a["quantum_safe"]]
    assert any("RSA" in a["name"] for a in classical)
    assert any("EC" in a["name"] or "25519" in a["name"] for a in classical)


# --------------------------------------------------------------------------
# Hybrid KEM correctness
# --------------------------------------------------------------------------
def test_hybrid_kem_agreement() -> None:
    """Sender and recipient derive the same hybrid session key, repeatedly."""
    for _ in range(20):
        res = hybrid.hybrid_kem()
        assert res.match, "hybrid session keys must match"
        assert len(res.sender_key) == 32


def test_toy_lwe_kem_roundtrip() -> None:
    """The placeholder LWE KEM encapsulates/decapsulates the same secret."""
    fails = 0
    for _ in range(50):
        pk, sk = hybrid._toy_lwe_keygen()
        ct, ss_send = hybrid._toy_lwe_encaps(pk)
        ss_recv = hybrid._toy_lwe_decaps(sk, ct)
        if ss_send != ss_recv:
            fails += 1
    assert fails == 0, f"toy LWE KEM had {fails}/50 decapsulation failures"


def test_hybrid_combiner_depends_on_both() -> None:
    """Changing either shared secret changes the derived key (KDF binding)."""
    c = b"classical-secret-32-bytes-xxxxxx"
    p = b"pqc-secret-32-bytes-yyyyyyyyyyyy"
    base = hkdf(c + p, 32, info=b"t")
    diff_c = hkdf((b"Z" + c[1:]) + p, 32, info=b"t")
    diff_p = hkdf(c + (b"Z" + p[1:]), 32, info=b"t")
    assert base != diff_c and base != diff_p, "key must bind to both secrets"


def main() -> None:
    tests = [
        ("HKDF RFC 5869 vector 1", test_hkdf_rfc5869_case1),
        ("HKDF RFC 5869 vector 3", test_hkdf_rfc5869_case3_empty_salt),
        ("dataset loads and well-formed", test_dataset_loads_and_wellformed),
        ("dataset has expected algorithms", test_dataset_has_expected_algorithms),
        ("toy LWE KEM round-trip", test_toy_lwe_kem_roundtrip),
        ("hybrid KEM agreement", test_hybrid_kem_agreement),
        ("hybrid combiner binds both secrets", test_hybrid_combiner_depends_on_both),
    ]
    print("Running PQC toolkit tests ...\n")
    for name, fn in tests:
        print(f"[ RUN ] {name}")
        fn()
        print(f"[ OK  ] {name}\n")
    print("All tests passed.")


if __name__ == "__main__":
    main()
