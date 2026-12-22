"""ECDSA nonce-reuse private-key recovery attack.

When two distinct messages ``m1`` and ``m2`` are signed with the same ECDSA
private key ``d`` and the same ephemeral nonce ``k``, both signatures share
``r = x(k * G) mod n``. Subtracting the two signing equations modulo ``n``
eliminates ``d``:

    s1 - s2 ≡ k^{-1} * (z1 - z2) (mod n)
    => k    ≡ (z1 - z2) * (s1 - s2)^{-1} (mod n)
    => d    ≡ (s1 * k - z1) * r^{-1} (mod n)

Run standalone from the repository root:
    python -m attacks.nonce_reuse
"""

from __future__ import annotations

import hashlib
import secrets

from crypto.ecdsa import Signature, _bits2int, generate_keypair, sign, verify
from crypto.modular import mod_inverse
from crypto.weierstrass import G, ORDER


def _message_digest_int(message: bytes, order: int = ORDER) -> int:
    digest = hashlib.sha256(message).digest()
    return _bits2int(digest, order.bit_length()) % order


def recover_private_key(
    msg1: bytes,
    sig1: Signature,
    msg2: bytes,
    sig2: Signature,
    *,
    order: int = ORDER,
) -> tuple[int, int]:
    """Recover ``(nonce_k, private_key_d)`` from two ECDSA signatures sharing ``k``.

    Raises:
        ValueError: If the signatures do not share the same ``r`` or if
            ``s1 ≡ s2 (mod order)``.
    """
    r1, s1 = sig1
    r2, s2 = sig2
    if r1 != r2:
        raise ValueError("Signatures do not share the same r value (different nonces)")

    z1 = _message_digest_int(msg1, order)
    z2 = _message_digest_int(msg2, order)

    delta_s = (s1 - s2) % order
    if delta_s == 0:
        raise ValueError("s1 == s2 mod n; cannot invert (identical message hash?)")

    k = ((z1 - z2) * mod_inverse(delta_s, order)) % order
    d = ((s1 * k - z1) * mod_inverse(r1, order)) % order
    return k, d


def run_demo() -> tuple[int, int, int, int]:
    """Demonstrate end-to-end nonce-reuse key recovery on secp256k1."""
    real_d, pub = generate_keypair()
    forced_k = secrets.randbelow(ORDER - 1) + 1

    msg1 = b"tx 1: Alice -> Bob: 10 coins"
    msg2 = b"tx 2: Alice -> Carol: 25 coins"

    # Intentionally reuse forced_k across two distinct messages (demo only!)
    sig1 = sign(msg1, real_d, deterministic=False, nonce=forced_k)
    sig2 = sign(msg2, real_d, deterministic=False, nonce=forced_k)

    assert verify(msg1, sig1, pub)
    assert verify(msg2, sig2, pub)
    assert sig1[0] == sig2[0]

    recovered_k, recovered_d = recover_private_key(msg1, sig1, msg2, sig2)

    print("=== ECDSA Nonce-Reuse Attack Demo ===")
    print(f"Shared signature r : {sig1[0]:064x}")
    print(f"Real nonce k       : {forced_k:064x}")
    print(f"Recovered nonce k  : {recovered_k:064x}")
    print(f"Real private key d : {real_d:064x}")
    print(f"Recovered key d    : {recovered_d:064x}")
    assert recovered_k == forced_k, "Failed to recover the reused nonce!"
    assert recovered_d == real_d, "Failed to recover the real private key!"
    assert recovered_d * G == pub, "Recovered key does not match public key!"
    print("RESULT: SUCCESS — full private key recovered from 2 signatures sharing k.")
    return forced_k, recovered_k, real_d, recovered_d


if __name__ == "__main__":
    run_demo()
