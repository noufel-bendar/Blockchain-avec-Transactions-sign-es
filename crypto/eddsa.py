"""PureEdDSA (Ed25519) signature implementation per RFC 8032 §5.1.

Built on top of the extended twisted Edwards curve arithmetic in
``crypto.edwards``.

Note:
    Neither the underlying scalar multiplication nor Python's big-integer
    arithmetic is constant-time, so this module is for educational/project
    use rather than hardened production deployment.
"""

from __future__ import annotations

import hashlib
import secrets

from crypto.edwards import B, IDENTITY, ORDER, EdwardsPoint

SEED_BYTES = 32
PUBLIC_KEY_BYTES = 32
SIGNATURE_BYTES = 64


def derive_keypair(seed: bytes) -> tuple[int, bytes, bytes]:
    """Derive ``(secret_scalar_a, prefix, public_key_bytes)`` from a 32-byte seed.

    Follows RFC 8032 §5.1.5:
      1. Compute ``h = SHA-512(seed)``.
      2. Clamp ``h[:32]``: clear bits 0, 1, 2 of byte 0; clear bit 7 and set
         bit 6 of byte 31. Interpret as little-endian integer ``a``.
      3. Keep ``prefix = h[32:]`` for deterministic nonce derivation.
      4. Compute public key ``A = (a * B).encode()``.
    """
    if not isinstance(seed, (bytes, bytearray)):
        raise TypeError("seed must be bytes or bytearray")
    if len(seed) != SEED_BYTES:
        raise ValueError(f"Ed25519 seed must be {SEED_BYTES} bytes, got {len(seed)}")

    h = hashlib.sha512(seed).digest()

    clamped = bytearray(h[:32])
    clamped[0] &= 248  # clear bits 0, 1, 2 (ensures a ≡ 0 mod 8)
    clamped[31] &= 127  # clear bit 7
    clamped[31] |= 64  # set bit 6 (fixed bit length)

    a = int.from_bytes(clamped, "little")
    prefix = h[32:]
    public_key = (a * B).encode()
    return a, prefix, public_key


def public_key_from_seed(seed: bytes) -> bytes:
    """Return the 32-byte encoded public key derived from ``seed``."""
    _, _, public_key = derive_keypair(seed)
    return public_key


def generate_keypair() -> tuple[bytes, bytes]:
    """Generate a random 32-byte Ed25519 seed and its 32-byte public key."""
    seed = secrets.token_bytes(SEED_BYTES)
    return seed, public_key_from_seed(seed)


def sign(message: bytes, seed: bytes) -> bytes:
    """Sign ``message`` with a 32-byte Ed25519 ``seed`` (deterministic RFC 8032 §5.1.6).

    Computes:
      - ``r = SHA-512(prefix || message) mod L``
      - ``R = (r * B).encode()``
      - ``k = SHA-512(R || A || message) mod L``
      - ``S = (r + k * a) mod L``

    Returns the 64-byte signature ``R || S`` (with ``S`` encoded little-endian).
    """
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("message must be bytes or bytearray")

    a, prefix, public_key = derive_keypair(seed)

    r_hash = hashlib.sha512(prefix + message).digest()
    r = int.from_bytes(r_hash, "little") % ORDER
    r_bytes = (r * B).encode()

    k_hash = hashlib.sha512(r_bytes + public_key + message).digest()
    k = int.from_bytes(k_hash, "little") % ORDER

    s = (r + k * a) % ORDER
    return r_bytes + s.to_bytes(32, "little")


def verify(message: bytes, signature: bytes, public_key: bytes) -> bool:
    """Verify a 64-byte Ed25519 signature for ``message`` and 32-byte ``public_key``.

    Verification equation choice:
        This function uses the **plain (non-cofactored)** check from
        RFC 8032 §5.1.7: ``S * B == R + k * A``, rather than the cofactored
        check ``8 * S * B == 8 * R + 8 * k * A``.

        Why: the plain check matches RFC 8032 §5.1.7 strictly and rejects
        signatures whose residual ``S*B - R - k*A`` is a non-zero 8-torsion
        point in ``E[8]`` (which the cofactored equation would accept). Note
        that in consensus systems that combine single and batch verification,
        implementations must explicitly standardize on one rule (e.g. ZIP-215
        chooses cofactored verification so single and batch checks agree).
    """
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("message must be bytes or bytearray")
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != SIGNATURE_BYTES:
        return False
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != PUBLIC_KEY_BYTES:
        return False

    r_bytes = bytes(signature[:32])
    s_bytes = bytes(signature[32:])
    pub_bytes = bytes(public_key)

    s = int.from_bytes(s_bytes, "little")
    if s >= ORDER:
        return False

    try:
        r_point = EdwardsPoint.decode(r_bytes)
        a_point = EdwardsPoint.decode(pub_bytes)
    except ValueError:
        return False

    # Reject small-order public keys (order dividing cofactor h = 8)
    if 8 * a_point == IDENTITY:
        return False

    k_hash = hashlib.sha512(r_bytes + pub_bytes + message).digest()
    k = int.from_bytes(k_hash, "little") % ORDER

    # Plain (non-cofactored) RFC 8032 §5.1.7 verification equation
    return s * B == r_point + k * a_point
