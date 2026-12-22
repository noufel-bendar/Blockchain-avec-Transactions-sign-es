"""Micro-benchmark comparing from-scratch vs. reference ECDSA and EdDSA ops.

Measures key generation, signing, and verification mean and standard deviation
(in milliseconds) over >= 200 iterations after discarding warm-up iterations,
using ``time.perf_counter()`` and a fixed random seed for reproducibility.

Saves results to ``benchmarks/results_crypto.csv``.

Run from the repository root:
    python -m benchmarks.benchmark_crypto
"""

from __future__ import annotations

import csv
import hashlib
import random
import statistics
import time
from collections.abc import Callable
from pathlib import Path

import ecdsa as ecdsa_lib
import nacl.signing
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from crypto import ecdsa, eddsa
from crypto.weierstrass import G, ORDER

ITERATIONS = 200
WARMUP = 5
SEED = 2026
CSV_PATH = Path(__file__).with_name("results_crypto.csv")


def _measure(func: Callable[[], object], iterations: int, warmup: int) -> tuple[float, float]:
    """Return ``(mean_ms, stdev_ms)`` over ``iterations`` calls after ``warmup``."""
    for _ in range(warmup):
        func()

    samples_ms: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        func()
        t1 = time.perf_counter()
        samples_ms.append((t1 - t0) * 1000.0)

    return statistics.mean(samples_ms), statistics.stdev(samples_ms)


def run_benchmarks(iterations: int = ITERATIONS, warmup: int = WARMUP) -> list[dict[str, object]]:
    rng = random.Random(SEED)
    messages = [rng.randbytes(64) for _ in range(iterations)]
    idx_holder = [0]

    def next_msg() -> bytes:
        msg = messages[idx_holder[0] % len(messages)]
        idx_holder[0] += 1
        return msg

    rows: list[dict[str, object]] = []

    def record(scheme: str, impl: str, op: str, fn: Callable[[], object]) -> None:
        idx_holder[0] = 0
        mean_ms, stdev_ms = _measure(fn, iterations, warmup)
        rows.append(
            {
                "scheme": scheme,
                "implementation": impl,
                "operation": op,
                "iterations": iterations,
                "warmup": warmup,
                "mean_ms": mean_ms,
                "stdev_ms": stdev_ms,
            }
        )

    # 1. From-scratch ECDSA (secp256k1, affine coordinates, RFC 6979)
    fixed_priv = rng.randrange(1, ORDER)
    fixed_pub = fixed_priv * G
    ecdsa_msg = messages[0]
    ecdsa_sig = ecdsa.sign(ecdsa_msg, fixed_priv, deterministic=True)

    record("ecdsa", "scratch", "keygen", lambda: ecdsa.generate_keypair())
    record("ecdsa", "scratch", "sign", lambda: ecdsa.sign(next_msg(), fixed_priv, deterministic=True))
    record("ecdsa", "scratch", "verify", lambda: ecdsa.verify(ecdsa_msg, ecdsa_sig, fixed_pub))

    # 2. Reference python-ecdsa (pure Python)
    lib_sk = ecdsa_lib.SigningKey.from_secret_exponent(
        fixed_priv, curve=ecdsa_lib.SECP256k1, hashfunc=hashlib.sha256
    )
    lib_vk = lib_sk.get_verifying_key()
    lib_sig = lib_sk.sign_deterministic(ecdsa_msg, hashfunc=hashlib.sha256)

    record(
        "ecdsa",
        "python-ecdsa",
        "keygen",
        lambda: ecdsa_lib.SigningKey.generate(curve=ecdsa_lib.SECP256k1),
    )
    record(
        "ecdsa",
        "python-ecdsa",
        "sign",
        lambda: lib_sk.sign_deterministic(next_msg(), hashfunc=hashlib.sha256),
    )
    record(
        "ecdsa",
        "python-ecdsa",
        "verify",
        lambda: lib_vk.verify(lib_sig, ecdsa_msg, hashfunc=hashlib.sha256),
    )

    # 3. Reference cryptography (OpenSSL-backed C implementation)
    cg_priv = ec.derive_private_key(fixed_priv, ec.SECP256K1())
    cg_pub = cg_priv.public_key()
    cg_sig = cg_priv.sign(ecdsa_msg, ec.ECDSA(hashes.SHA256()))

    record("ecdsa", "cryptography", "keygen", lambda: ec.generate_private_key(ec.SECP256K1()))
    record("ecdsa", "cryptography", "sign", lambda: cg_priv.sign(next_msg(), ec.ECDSA(hashes.SHA256())))
    record("ecdsa", "cryptography", "verify", lambda: cg_pub.verify(cg_sig, ecdsa_msg, ec.ECDSA(hashes.SHA256())))

    # 4. From-scratch EdDSA (Ed25519, extended twisted Edwards coordinates)
    ed_seed = rng.randbytes(32)
    ed_pub = eddsa.public_key_from_seed(ed_seed)
    ed_msg = messages[0]
    ed_sig = eddsa.sign(ed_msg, ed_seed)

    record("eddsa", "scratch", "keygen", lambda: eddsa.generate_keypair())
    record("eddsa", "scratch", "sign", lambda: eddsa.sign(next_msg(), ed_seed))
    record("eddsa", "scratch", "verify", lambda: eddsa.verify(ed_msg, ed_sig, ed_pub))

    # 5. Reference cryptography (OpenSSL-backed Ed25519)
    cg_ed_priv = Ed25519PrivateKey.from_private_bytes(ed_seed)
    cg_ed_pub = cg_ed_priv.public_key()
    cg_ed_sig = cg_ed_priv.sign(ed_msg)

    record("eddsa", "cryptography", "keygen", lambda: Ed25519PrivateKey.generate())
    record("eddsa", "cryptography", "sign", lambda: cg_ed_priv.sign(next_msg()))
    record("eddsa", "cryptography", "verify", lambda: cg_ed_pub.verify(cg_ed_sig, ed_msg))

    # 6. Reference PyNaCl (libsodium-backed C implementation)
    nacl_sk = nacl.signing.SigningKey(ed_seed)
    nacl_vk = nacl_sk.verify_key
    nacl_sig = nacl_sk.sign(ed_msg).signature

    record("eddsa", "pynacl", "keygen", lambda: nacl.signing.SigningKey.generate())
    record("eddsa", "pynacl", "sign", lambda: nacl_sk.sign(next_msg()))
    record("eddsa", "pynacl", "verify", lambda: nacl_vk.verify(ed_msg, nacl_sig))

    return rows


def save_csv(rows: list[dict[str, object]], path: Path = CSV_PATH) -> None:
    fieldnames = ["scheme", "implementation", "operation", "iterations", "warmup", "mean_ms", "stdev_ms"]
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(
                {
                    **row,
                    "mean_ms": f"{row['mean_ms']:.6f}",
                    "stdev_ms": f"{row['stdev_ms']:.6f}",
                }
            )


def print_table(rows: list[dict[str, object]]) -> None:
    header = f"{'Scheme':<7} {'Implementation':<15} {'Op':<8} {'Mean (ms)':>12} {'Stdev (ms)':>12}"
    print(header)
    print("-" * len(header))
    for r in rows:
        print(
            f"{r['scheme']:<7} {r['implementation']:<15} {r['operation']:<8} "
            f"{r['mean_ms']:>12.4f} {r['stdev_ms']:>12.4f}"
        )


def main() -> None:
    print(f"Running crypto benchmarks (iterations={ITERATIONS}, warmup={WARMUP}, seed={SEED})...\n")
    rows = run_benchmarks()
    print_table(rows)
    save_csv(rows)
    print(f"\nSaved results to {CSV_PATH}")


if __name__ == "__main__":
    main()
