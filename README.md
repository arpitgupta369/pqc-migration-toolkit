# pqc-migration-toolkit

**A crypto-agility toolkit for planning the move to NIST post-quantum cryptography: size comparisons, harvest-now-decrypt-later risk, a migration checklist, and a working hybrid-KEM demo.**

## Background / why this project

Shor's algorithm will break RSA, Diffie-Hellman, and elliptic-curve cryptography once a large enough quantum computer exists, so every organisation must migrate to the **quantum-safe / post-quantum cryptography** (PQC) algorithms that NIST standardised in 2024 (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA). Migration is not a flip of a switch: it is a multi-year, inventory-driven, crypto-agility program. This toolkit is a practical planning aid -- it compares algorithm sizes and security levels, explains the "harvest-now, decrypt-later" threat, gives a concrete migration checklist, and demonstrates the **hybrid key exchange** pattern that lets you adopt PQC safely today. It belongs to the **quantum-safe cryptography / PQC migration** research area and is inspired by the research areas of Prof. Rei Safavi-Naeini's Information Security Lab at the University of Calgary; it is not authored, endorsed by, or affiliated with her.

## How it works

**Reference dataset.** `pqc_data.json` carries the public-key, secret-key, and ciphertext/signature sizes (in bytes) plus NIST security categories for the standardised PQC algorithms -- **ML-KEM (512/768/1024)**, **ML-DSA (44/65/87)**, **Falcon (512/1024)**, **SPHINCS+/SLH-DSA** -- alongside the classical baselines **RSA-2048/3072**, **ECDSA/ECDH P-256**, and **X25519**. The CLI renders these as comparison tables and flags which algorithms fall to Shor's algorithm.

**Library detection.** If `oqs` (liboqs-python) or `cryptography` is importable, the hybrid demo performs *real* Kyber / X25519 operations. Otherwise it falls back to the bundled dataset and a clearly-labelled toy PQC KEM, so the toolkit runs anywhere with just the Python standard library.

**Hybrid KEM.** The core demo shows the migration-safe construction: run a classical key exchange AND a post-quantum KEM, then combine both shared secrets with a KDF:

```
classical_ss  <- X25519 ECDH   (real, if `cryptography` present; else 2048-bit finite-field DH)
pqc_ss        <- ML-KEM/Kyber  (real, if `oqs` present; else a toy LWE KEM placeholder)
session_key   <- HKDF-SHA256( classical_ss || pqc_ss )
```

The session key is secure as long as **either** component is unbroken -- so it survives both a future quantum break of the classical half and any unforeseen weakness in the new PQC half. The HKDF combiner is a standard-library implementation (HMAC-SHA256, RFC 5869) verified against the RFC's published test vectors.

**Harvest-now, decrypt-later.** The `risk` command explains why the threat is already here (adversaries record ciphertext today to decrypt after quantum arrives) and frames urgency with **Mosca's inequality**: if `X` (data confidentiality lifetime) + `Y` (migration time) > `Z` (time to a quantum computer), you already have a problem.

## Features

- Side-by-side **size / NIST-level comparison** tables for PQC and classical KEMs and signatures.
- **Harvest-now, decrypt-later** risk explainer with Mosca's inequality and prioritisation guidance.
- A concrete 7-step **crypto-agility migration checklist** (inventory, prioritise, hybridise, negotiate, migrate PKI, test/rollback, track standards).
- A runnable **hybrid KEM** (classical + PQC) combined with a standards-correct **HKDF**.
- Graceful degradation: uses real `oqs` / `cryptography` primitives when available, otherwise a bundled dataset + toy placeholder; **standard library only** by default.
- CSPRNG (`secrets` / `os.urandom`) for all key material.

## Tech stack

- **Python 3.9+**, standard library: `json`, `hashlib`, `hmac`, `secrets`, `argparse`.
- **Optional:** `cryptography` (real X25519), `oqs`/liboqs-python (real ML-KEM/Kyber).

## Installation

```bash
git clone https://github.com/arpitgupta369/pqc-migration-toolkit.git
cd pqc-migration-toolkit
# runs as-is on the standard library; optional real primitives:
# pip install cryptography      # real X25519
# pip install liboqs-python     # real Kyber (requires liboqs)
```

## Usage

```bash
python toolkit.py compare      # size / NIST-level comparison tables
python toolkit.py risk         # harvest-now, decrypt-later explainer
python toolkit.py checklist    # crypto-agility migration checklist
python toolkit.py hybrid       # run the hybrid-KEM demo
python toolkit.py --demo       # compare + checklist + hybrid demo
```

Example (`python toolkit.py hybrid`), expected output:

```
==========================================================================
  HYBRID KEM DEMO
==========================================================================
Hybrid KEM demo -- classical key exchange + PQC KEM, combined by HKDF
--------------------------------------------------------------------
  classical component : X25519 ECDH (cryptography)
  post-quantum comp.  : TOY LWE KEM (placeholder, NOT Kyber)
  combiner            : HKDF-SHA256(classical_ss || pqc_ss)

  sender    session key : d7aa8ee845636054f20aca64dcf6fcc7...
  recipient session key : d7aa8ee845636054f20aca64dcf6fcc7...
  keys match            : True

  OK -- both parties derived the same hybrid session key.
```

Example comparison-table excerpt (`python toolkit.py compare`):

```
Algorithm         Family                     NIST   PubKey   SecKey       Ct  QSafe
-----------------------------------------------------------------------------------
ML-KEM-768        lattice (Module-LWE)          3    1,184    2,400    1,088    yes
X25519 (ECDH)     elliptic curve (Curve25519)    1       32       32       32     NO
RSA-2048 (KEM/KT) integer factorisation         1      256    1,190      256     NO
```

Run the test suite (includes RFC 5869 HKDF vectors and hybrid round-trips):

```bash
python test_pqc.py
```

Expected output (abridged):

```
[ OK  ] HKDF RFC 5869 vector 1
[ OK  ] HKDF RFC 5869 vector 3
[ OK  ] dataset loads and well-formed
[ OK  ] toy LWE KEM round-trip
[ OK  ] hybrid KEM agreement
[ OK  ] hybrid combiner binds both secrets
All tests passed.
```

## Project structure

```
pqc-migration-toolkit/
├── toolkit.py        # CLI: compare / risk / checklist / hybrid / --demo
├── hybrid.py         # hybrid KEM: classical DH/X25519 + toy/real PQC KEM
├── hkdf.py           # HKDF-SHA256 (RFC 5869) combiner, standard library
├── pqc_data.json     # bundled NIST algorithm sizes + NIST levels
├── test_pqc.py       # HKDF vectors, dataset integrity, hybrid round-trips
├── requirements.txt  # optional: cryptography, liboqs-python
├── README.md
├── LICENSE           # MIT, (c) 2026 Arpit Gupta
└── .gitignore
```

## Security disclaimer

> **This is an educational / research and planning tool.** The **toy LWE KEM** in `hybrid.py` uses tiny, insecure parameters and is a **placeholder to illustrate the hybrid construction only -- it is NOT ML-KEM/Kyber and provides no real security**. The classical finite-field DH fallback and the HKDF combiner are for demonstration. Nothing here is **constant-time or side-channel hardened** or **audited**, and it **must NOT be used to protect real secrets or in production**. For real post-quantum cryptography use vetted, standardised libraries such as **liboqs / liboqs-python** (ML-KEM, ML-DSA, SLH-DSA), **PyCryptodome**, or **libsodium**, and follow the official NIST FIPS 203/204/205 specifications. The size figures in `pqc_data.json` are provided for planning; verify against the current standards before relying on them.

---

Built by **Arpit Gupta** — [GitHub](https://github.com/arpitgupta369) · [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/)
