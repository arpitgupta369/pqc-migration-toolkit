"""
toolkit.py -- Post-Quantum Cryptography migration & crypto-agility toolkit.

A command-line aid for planning a migration to NIST post-quantum cryptography:

    python toolkit.py compare      # size / NIST-level comparison tables
    python toolkit.py risk         # "harvest-now, decrypt-later" explainer
    python toolkit.py checklist    # crypto-agility migration checklist
    python toolkit.py hybrid       # run the hybrid-KEM (classical + PQC) demo
    python toolkit.py --demo       # compare + checklist + hybrid demo

If `oqs` (liboqs-python) or `cryptography` is importable, the hybrid demo uses
real Kyber / X25519 operations; otherwise it falls back to a bundled reference
dataset (pqc_data.json) and a clearly-labelled toy PQC KEM placeholder.

Author: Arpit Gupta
"""

from __future__ import annotations

import argparse
import json
import os
import sys

DATA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "pqc_data.json")


def load_data() -> dict:
    with open(DATA_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def detect_libraries() -> dict[str, bool]:
    avail = {}
    for mod in ("oqs", "cryptography", "numpy"):
        try:
            __import__(mod)
            avail[mod] = True
        except Exception:
            avail[mod] = False
    return avail


# ---------------------------------------------------------------------------
# compare
# ---------------------------------------------------------------------------
def _fmt_bytes(n: int) -> str:
    return f"{n:,}"


def _print_kem_table(kems: list[dict]) -> None:
    header = (f"{'Algorithm':<18}{'Family':<26}{'NIST':>5}"
              f"{'PubKey':>9}{'SecKey':>9}{'Ct':>9}{'QSafe':>7}")
    print(header)
    print("-" * len(header))
    for k in kems:
        print(f"{k['name']:<18}{k['family']:<26}{k['nist_level']:>5}"
              f"{_fmt_bytes(k['public_key']):>9}"
              f"{_fmt_bytes(k['secret_key']):>9}"
              f"{_fmt_bytes(k['ciphertext']):>9}"
              f"{('yes' if k['quantum_safe'] else 'NO'):>7}")


def _print_sig_table(sigs: list[dict]) -> None:
    header = (f"{'Algorithm':<18}{'Family':<26}{'NIST':>5}"
              f"{'PubKey':>9}{'SecKey':>9}{'Sig':>9}{'QSafe':>7}")
    print(header)
    print("-" * len(header))
    for s in sigs:
        print(f"{s['name']:<18}{s['family']:<26}{s['nist_level']:>5}"
              f"{_fmt_bytes(s['public_key']):>9}"
              f"{_fmt_bytes(s['secret_key']):>9}"
              f"{_fmt_bytes(s['signature']):>9}"
              f"{('yes' if s['quantum_safe'] else 'NO'):>7}")


def cmd_compare(data: dict) -> None:
    print("=" * 74)
    print("  KEY ENCAPSULATION / KEY EXCHANGE  (sizes in bytes)")
    print("=" * 74)
    _print_kem_table(data["kems"])
    print()
    print("=" * 74)
    print("  DIGITAL SIGNATURES  (sizes in bytes)")
    print("=" * 74)
    _print_sig_table(data["signatures"])
    print()
    print("Notes:")
    print("  * 'NO' in QSafe = broken by Shor's algorithm on a large quantum")
    print("    computer (RSA, ECDH, ECDSA). All others rest on lattice or hash")
    print("    problems with no known efficient quantum attack.")
    print("  * PQC keys/signatures are larger than classical -- plan for the")
    print("    extra bytes in TLS records, certificates, and protocol buffers.")


# ---------------------------------------------------------------------------
# risk  (harvest-now, decrypt-later)
# ---------------------------------------------------------------------------
def cmd_risk() -> None:
    print("=" * 74)
    print("  HARVEST-NOW, DECRYPT-LATER (HNDL) RISK")
    print("=" * 74)
    text = """
The threat does NOT require a quantum computer to exist today.

  1. An adversary records your encrypted traffic NOW (TLS sessions, VPN
     tunnels, encrypted backups, messaging) and simply stores the ciphertext.
  2. Years later, once a cryptographically-relevant quantum computer exists,
     they run Shor's algorithm to recover the classical key-exchange secrets
     and DECRYPT everything they harvested.

So the effective exposure window for any secret is:

     Mosca's inequality:   if   X + Y  >  Z   you already have a problem
        X = how long your data must stay confidential (years)
        Y = how long it takes to migrate your systems to PQC (years)
        Z = time until a quantum computer can break today's crypto (years)

Prioritise by data lifetime. Things with long X are urgent EVEN IF Z is far:
  * health, genomic, and biometric records          (decades)
  * government / national-security classified data   (decades)
  * financial account and identity data              (many years)
  * long-lived root/CA and firmware signing keys     (device lifetime)
  * intellectual property and trade secrets          (many years)

Signatures behave differently: a signature only needs to resist forgery until
it is verified, so HNDL mainly threatens CONFIDENTIALITY (key exchange /
encryption), not authenticity -- but long-lived signing keys (code/firmware,
CAs) still need PQC because the KEYS outlive the quantum timeline.

Action: deploy HYBRID key exchange now (classical + PQC) so harvested traffic
is already protected by a post-quantum secret, then migrate signatures as
standards and libraries mature.
"""
    print(text.strip())


# ---------------------------------------------------------------------------
# checklist  (crypto-agility migration)
# ---------------------------------------------------------------------------
CHECKLIST = [
    ("1. Build a crypto inventory", [
        "Discover every use of cryptography: TLS endpoints, VPNs, SSH, code",
        "signing, PKI/CAs, secrets managers, DB/disk encryption, JWTs, hardware.",
        "Record algorithm, key size, key lifetime, and data sensitivity for each.",
    ]),
    ("2. Prioritise by data lifetime (Mosca: X + Y > Z)", [
        "Rank assets by how long their secrets must stay confidential.",
        "Long-lived secrets (health, gov, PKI roots, firmware keys) go first --",
        "they are the real 'harvest-now, decrypt-later' targets.",
    ]),
    ("3. Deploy HYBRID key exchange", [
        "Combine a classical KEX (ECDH/X25519) with a PQC KEM (ML-KEM) and feed",
        "both shared secrets through a KDF (HKDF). Secure if EITHER half holds.",
        "Enables PQC protection now without fully trusting new algorithms.",
    ]),
    ("4. Make crypto AGILE (negotiable, not hard-coded)", [
        "Reference algorithms by identifier, not by baked-in constants.",
        "Support algorithm negotiation (like TLS cipher suites) so you can add",
        "or retire algorithms without re-architecting or re-deploying.",
    ]),
    ("5. Migrate signatures and PKI", [
        "Move code/firmware signing and CAs to ML-DSA / SLH-DSA / Falcon.",
        "Plan for larger keys and signatures in certificates and chains.",
        "Consider hybrid (composite) certificates during the transition.",
    ]),
    ("6. Test, measure, and plan ROLLBACK", [
        "Load-test the larger PQC payloads (handshake size, latency, MTU).",
        "Keep classical paths available; define clear rollback triggers.",
        "Validate interoperability with partners before enforcing PQC.",
    ]),
    ("7. Track standards and re-assess", [
        "Follow NIST FIPS 203/204/205 (and 206/Falcon) and library updates.",
        "Re-run the inventory periodically; cryptography is never 'done'.",
    ]),
]


def cmd_checklist() -> None:
    print("=" * 74)
    print("  CRYPTO-AGILITY MIGRATION CHECKLIST")
    print("=" * 74)
    for title, lines in CHECKLIST:
        print(f"\n{title}")
        for ln in lines:
            print(f"    - {ln}")
    print()


# ---------------------------------------------------------------------------
# hybrid
# ---------------------------------------------------------------------------
def cmd_hybrid() -> None:
    print("=" * 74)
    print("  HYBRID KEM DEMO")
    print("=" * 74)
    import hybrid
    hybrid.demo()


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------
def cmd_demo(data: dict) -> None:
    libs = detect_libraries()
    print("Detected optional libraries:")
    for mod, ok in libs.items():
        print(f"    {mod:<14}: {'available' if ok else 'not installed'}")
    if not (libs["oqs"] or libs["cryptography"]):
        print("    -> using bundled reference dataset + toy PQC placeholder")
    print()
    cmd_compare(data)
    print()
    cmd_checklist()
    print()
    cmd_hybrid()
    print("\n" + "=" * 74)
    print("  Demo complete.")
    print("=" * 74)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Post-quantum migration & crypto-agility toolkit")
    parser.add_argument("--demo", action="store_true",
                        help="run comparison + checklist + hybrid demo")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("compare", help="print size / NIST-level comparison tables")
    sub.add_parser("risk", help="harvest-now, decrypt-later risk explainer")
    sub.add_parser("checklist", help="crypto-agility migration checklist")
    sub.add_parser("hybrid", help="run the hybrid-KEM demo")
    sub.add_parser("demo", help="run comparison + checklist + hybrid demo")

    args = parser.parse_args(argv)
    data = load_data()

    if args.demo or args.command == "demo" or args.command is None:
        cmd_demo(data)
    elif args.command == "compare":
        cmd_compare(data)
    elif args.command == "risk":
        cmd_risk()
    elif args.command == "checklist":
        cmd_checklist()
    elif args.command == "hybrid":
        cmd_hybrid()


if __name__ == "__main__":
    main()
