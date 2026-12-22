"""Measure actual byte sizes of keys and signatures for ECDSA and EdDSA.

Inspects the actual outputs produced by ``crypto.ecdsa``, ``crypto.eddsa``, and
``blockchain.transaction``, plus standard SEC 1 compressed/uncompressed ECDSA
public keys and DER-encoded ECDSA signatures for comparison.

Saves results to ``benchmarks/results_sizes.csv``.

Run from the repository root:
    python -m benchmarks.benchmark_sizes
"""

from __future__ import annotations

import csv
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from blockchain.transaction import encode_ecdsa_pubkey, encode_ecdsa_signature
from crypto import ecdsa, eddsa

CSV_PATH = Path(__file__).with_name("results_sizes.csv")


def measure_sizes() -> list[dict[str, object]]:
    message = b"benchmark size measurement payload"

    # ECDSA (secp256k1)
    ec_priv, ec_pub = ecdsa.generate_keypair()
    assert ec_pub.x is not None and ec_pub.y is not None
    ec_priv_bytes = ec_priv.to_bytes(32, "big")
    ec_pub_raw = bytes.fromhex(encode_ecdsa_pubkey(ec_pub))
    ec_pub_sec1_uncompressed = b"\x04" + ec_pub_raw
    prefix = b"\x02" if (ec_pub.y % 2 == 0) else b"\x03"
    ec_pub_sec1_compressed = prefix + ec_pub.x.to_bytes(32, "big")

    ec_sig = ecdsa.sign(message, ec_priv)
    ec_sig_raw = bytes.fromhex(encode_ecdsa_signature(ec_sig))
    ec_sig_der = encode_dss_signature(ec_sig[0], ec_sig[1])

    # Check typical DER range across 50 deterministic signatures
    der_lengths = [
        len(encode_dss_signature(*ecdsa.sign(f"msg-{i}".encode(), ec_priv)))
        for i in range(50)
    ]

    # EdDSA (Ed25519)
    ed_seed, ed_pub = eddsa.generate_keypair()
    ed_sig = eddsa.sign(message, ed_seed)

    rows: list[dict[str, object]] = [
        {
            "scheme": "ECDSA (secp256k1) - project raw",
            "private_key_bytes": len(ec_priv_bytes),
            "public_key_bytes": len(ec_pub_raw),
            "signature_bytes": len(ec_sig_raw),
            "notes": "raw x||y (no 0x04 prefix), raw r||s",
        },
        {
            "scheme": "ECDSA (secp256k1) - SEC1 uncompressed + DER",
            "private_key_bytes": len(ec_priv_bytes),
            "public_key_bytes": len(ec_pub_sec1_uncompressed),
            "signature_bytes": len(ec_sig_der),
            "notes": f"0x04||x||y; DER observed {min(der_lengths)}-{max(der_lengths)} B",
        },
        {
            "scheme": "ECDSA (secp256k1) - SEC1 compressed + raw",
            "private_key_bytes": len(ec_priv_bytes),
            "public_key_bytes": len(ec_pub_sec1_compressed),
            "signature_bytes": len(ec_sig_raw),
            "notes": "(0x02|0x03)||x; raw r||s",
        },
        {
            "scheme": "EdDSA (Ed25519)",
            "private_key_bytes": len(ed_seed),
            "public_key_bytes": len(ed_pub),
            "signature_bytes": len(ed_sig),
            "notes": "RFC 8032 seed, compressed y+sign, R||S",
        },
    ]
    return rows


def save_csv(rows: list[dict[str, object]], path: Path = CSV_PATH) -> None:
    fieldnames = ["scheme", "private_key_bytes", "public_key_bytes", "signature_bytes", "notes"]
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def print_table(rows: list[dict[str, object]]) -> None:
    header = f"{'Scheme / Encoding':<44} {'Priv (B)':>9} {'Pub (B)':>8} {'Sig (B)':>8}  Notes"
    print(header)
    print("-" * (len(header) + 30))
    for r in rows:
        print(
            f"{r['scheme']:<44} {r['private_key_bytes']:>9} "
            f"{r['public_key_bytes']:>8} {r['signature_bytes']:>8}  {r['notes']}"
        )


def main() -> None:
    rows = measure_sizes()
    print_table(rows)
    save_csv(rows)
    print(f"\nSaved results to {CSV_PATH}")


if __name__ == "__main__":
    main()
