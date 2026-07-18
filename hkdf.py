"""
hkdf.py -- HKDF (RFC 5869) key derivation over HMAC-SHA256, standard library.

HKDF is the "combiner" used by the hybrid KEM: two independent shared secrets
(one classical, one post-quantum) are concatenated and run through HKDF to
produce one session key that is secure as long as *either* input secret is.

Correctness is checked against the RFC 5869 test vectors in test_pqc.py.

Author: Arpit Gupta
"""

from __future__ import annotations

import hashlib
import hmac

_HASH = hashlib.sha256
_HASHLEN = _HASH().digest_size          # 32


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """HKDF-Extract: PRK = HMAC(salt, IKM). Empty salt -> all-zero block."""
    if not salt:
        salt = b"\x00" * _HASHLEN
    return hmac.new(salt, ikm, _HASH).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """HKDF-Expand: stretch PRK to `length` bytes of output keying material."""
    if length > 255 * _HASHLEN:
        raise ValueError("HKDF: requested length too large")
    t = b""
    okm = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), _HASH).digest()
        okm += t
        counter += 1
    return okm[:length]


def hkdf(ikm: bytes, length: int = 32, salt: bytes = b"", info: bytes = b"") -> bytes:
    """One-shot HKDF: extract then expand."""
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)
