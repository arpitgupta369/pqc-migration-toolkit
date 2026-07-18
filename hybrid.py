"""
hybrid.py -- a HYBRID KEM demo: classical key exchange + a PQC KEM, combined
with HKDF into one session key.

During migration you rarely want to bet everything on a brand-new PQC scheme.
The standard answer is a *hybrid*: run a well-trusted classical key exchange
AND a post-quantum KEM, then feed BOTH shared secrets into a KDF. The result is
secure as long as at least one component is unbroken -- so a future quantum
computer that breaks the classical half, or an unforeseen flaw in the PQC half,
does not by itself sink the session.

    classical_ss  <- ECDH-style key exchange (real X25519 if `cryptography` is
                     installed, else a pure-Python 2048-bit finite-field DH)
    pqc_ss        <- PQC KEM (real Kyber via `oqs` if installed, else a small
                     TOY LWE KEM -- a clearly-labelled placeholder, NOT Kyber)
    session_key   <- HKDF( classical_ss || pqc_ss )

All randomness comes from `secrets` / `os.urandom` (CSPRNG).

Author: Arpit Gupta
"""

from __future__ import annotations

import hashlib
import os
import secrets
from dataclasses import dataclass

from hkdf import hkdf


# ---------------------------------------------------------------------------
# Classical component: ECDH-style key exchange
# ---------------------------------------------------------------------------
# RFC 3526 MODP Group 14 (2048-bit) prime, generator 2. Real finite-field DH.
_P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
_P = int(_P_HEX, 16)
_G = 2


def _classical_kem_pure() -> tuple[bytes, bytes, str]:
    """Pure-Python finite-field DH KEM. Returns (ss_sender, ss_recipient, name).

    Modelled as a KEM: the recipient holds a static key (a, A=g^a); the sender
    encapsulates with an ephemeral b, sending B=g^b and deriving g^{ab}.
    """
    # Recipient static key pair (CSPRNG secret exponent).
    a = secrets.randbelow(_P - 3) + 2
    A = pow(_G, a, _P)
    # Sender ephemeral key pair.
    b = secrets.randbelow(_P - 3) + 2
    B = pow(_G, b, _P)
    ss_sender = pow(A, b, _P)
    ss_recipient = pow(B, a, _P)
    nbytes = (_P.bit_length() + 7) // 8
    h_s = hashlib.sha256(ss_sender.to_bytes(nbytes, "big")).digest()
    h_r = hashlib.sha256(ss_recipient.to_bytes(nbytes, "big")).digest()
    return h_s, h_r, "finite-field DH (RFC 3526 group 14, 2048-bit)"


def _classical_kem() -> tuple[bytes, bytes, str]:
    """Prefer real X25519 (via `cryptography`) if available; else pure DH."""
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey,
        )
    except Exception:
        return _classical_kem_pure()

    # Recipient static key, sender ephemeral key -> identical shared secret.
    recipient = X25519PrivateKey.generate()
    recipient_pub = recipient.public_key()
    sender = X25519PrivateKey.generate()
    sender_pub = sender.public_key()
    ss_sender = sender.exchange(recipient_pub)
    ss_recipient = recipient.exchange(sender_pub)
    h_s = hashlib.sha256(ss_sender).digest()
    h_r = hashlib.sha256(ss_recipient).digest()
    return h_s, h_r, "X25519 ECDH (cryptography)"


# ---------------------------------------------------------------------------
# Post-quantum component: a TOY LWE KEM  (placeholder, NOT real Kyber)
# ---------------------------------------------------------------------------
# WARNING: tiny insecure parameters chosen so the demo runs in pure Python.
# This stands in for ML-KEM/Kyber only to illustrate the hybrid *construction*.
_KEM_N = 16          # secret dimension
_KEM_M = 32          # LWE samples
_KEM_Q = 3329        # Kyber's modulus (used here for flavour)
_KEM_KBITS = 128     # bits of shared randomness encapsulated


def _small_error() -> int:
    """Small centered error in {-1, 0, +1} from a CSPRNG."""
    return secrets.randbelow(3) - 1


def _centered(x: int, q: int) -> int:
    x %= q
    return x - q if x > q // 2 else x


def _toy_lwe_keygen():
    A = [[secrets.randbelow(_KEM_Q) for _ in range(_KEM_N)]
         for _ in range(_KEM_M)]
    s = [secrets.randbelow(_KEM_Q) for _ in range(_KEM_N)]
    b = []
    for i in range(_KEM_M):
        acc = sum(A[i][j] * s[j] for j in range(_KEM_N)) + _small_error()
        b.append(acc % _KEM_Q)
    return (A, b), s


def _toy_lwe_encaps(pk):
    A, b = pk
    mu = [secrets.randbelow(2) for _ in range(_KEM_KBITS)]
    us = []
    cs = []
    half = _KEM_Q // 2
    for t in range(_KEM_KBITS):
        x = [secrets.randbelow(2) for _ in range(_KEM_M)]        # subset selector
        u = [sum(x[i] * A[i][j] for i in range(_KEM_M)) % _KEM_Q
             for j in range(_KEM_N)]
        c = (sum(x[i] * b[i] for i in range(_KEM_M)) + mu[t] * half) % _KEM_Q
        us.append(u)
        cs.append(c)
    ss = hashlib.sha256(bytes(_bits_to_bytes(mu))).digest()
    return (us, cs), ss


def _toy_lwe_decaps(sk, ct):
    s = sk
    us, cs = ct
    mu = []
    for t in range(_KEM_KBITS):
        d = (cs[t] - sum(us[t][j] * s[j] for j in range(_KEM_N))) % _KEM_Q
        mu.append(0 if abs(_centered(d, _KEM_Q)) < _KEM_Q // 4 else 1)
    return hashlib.sha256(bytes(_bits_to_bytes(mu))).digest()


def _bits_to_bytes(bits):
    out = bytearray()
    padded = list(bits)
    while len(padded) % 8:
        padded.append(0)
    for i in range(0, len(padded), 8):
        byte = 0
        for k in range(8):
            byte = (byte << 1) | (padded[i + k] & 1)
        out.append(byte)
    return out


def _pqc_kem() -> tuple[bytes, bytes, str]:
    """Prefer real Kyber (via `oqs`) if available; else the toy LWE KEM."""
    try:
        import oqs  # type: ignore

        with oqs.KeyEncapsulation("Kyber768") as recipient:
            pk = recipient.generate_keypair()
            with oqs.KeyEncapsulation("Kyber768") as sender:
                ct, ss_sender = sender.encap_secret(pk)
            ss_recipient = recipient.decap_secret(ct)
        return ss_sender, ss_recipient, "ML-KEM/Kyber768 (liboqs)"
    except Exception:
        pk, sk = _toy_lwe_keygen()
        ct, ss_sender = _toy_lwe_encaps(pk)
        ss_recipient = _toy_lwe_decaps(sk, ct)
        return ss_sender, ss_recipient, "TOY LWE KEM (placeholder, NOT Kyber)"


# ---------------------------------------------------------------------------
# Hybrid combiner
# ---------------------------------------------------------------------------
@dataclass
class HybridResult:
    sender_key: bytes
    recipient_key: bytes
    classical_name: str
    pqc_name: str
    match: bool


def hybrid_kem(session_info: bytes = b"pqc-migration-toolkit hybrid v1") -> HybridResult:
    """Run both KEMs and combine each side's two secrets with HKDF."""
    c_sender, c_recipient, c_name = _classical_kem()
    p_sender, p_recipient, p_name = _pqc_kem()

    # Concatenate classical || pqc and derive a 32-byte session key.
    sender_key = hkdf(c_sender + p_sender, length=32, info=session_info)
    recipient_key = hkdf(c_recipient + p_recipient, length=32, info=session_info)
    return HybridResult(
        sender_key=sender_key,
        recipient_key=recipient_key,
        classical_name=c_name,
        pqc_name=p_name,
        match=(sender_key == recipient_key),
    )


def demo() -> HybridResult:
    print("Hybrid KEM demo -- classical key exchange + PQC KEM, combined by HKDF")
    print("-" * 68)
    res = hybrid_kem()
    print(f"  classical component : {res.classical_name}")
    print(f"  post-quantum comp.  : {res.pqc_name}")
    print(f"  combiner            : HKDF-SHA256(classical_ss || pqc_ss)")
    print()
    print(f"  sender    session key : {res.sender_key.hex()}")
    print(f"  recipient session key : {res.recipient_key.hex()}")
    print(f"  keys match            : {res.match}")
    if not res.match:
        raise SystemExit("HYBRID DEMO FAILED: session keys did not match")
    print("\n  OK -- both parties derived the same hybrid session key.")
    return res


if __name__ == "__main__":
    demo()
