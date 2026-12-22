"""ECDSA implementation over short Weierstrass curves (default: secp256k1).

Supports both cryptographically random nonces and deterministic nonces following
RFC 6979 (HMAC-DRBG over SHA-256 by default). Built on top of the affine
``Point`` arithmetic in ``crypto.weierstrass`` and ``mod_inverse`` in
``crypto.modular``.

Note:
    Because the underlying field and point arithmetic are not constant-time,
    this implementation is intended for educational/project use rather than
    production deployment against side-channel attackers.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable, Iterator
from typing import Any

from crypto.modular import mod_inverse
from crypto.weierstrass import G, ORDER, Point

HashFactory = Callable[..., Any]
Signature = tuple[int, int]


def _bits2int(data: bytes, qlen: int) -> int:
    """RFC 6979 §2.3.2 ``bits2int``: keep the leftmost ``qlen`` bits."""
    value = int.from_bytes(data, "big")
    blen = len(data) * 8
    if blen > qlen:
        value >>= blen - qlen
    return value


def _int2octets(value: int, qlen: int) -> bytes:
    """RFC 6979 §2.3.3 ``int2octets``: encode ``value`` in ``ceil(qlen/8)`` bytes."""
    rlen = (qlen + 7) // 8
    return value.to_bytes(rlen, "big")


def _bits2octets(data: bytes, order: int) -> bytes:
    """RFC 6979 §2.3.4 ``bits2octets``: reduce ``bits2int(data)`` mod ``order``."""
    qlen = order.bit_length()
    z1 = _bits2int(data, qlen)
    z2 = z1 % order
    return _int2octets(z2, qlen)


def rfc6979_generate_k_candidates(
    message_hash: bytes,
    private_key: int,
    order: int = ORDER,
    hash_func: HashFactory = hashlib.sha256,
) -> Iterator[int]:
    """Yield deterministic ECDSA nonces ``k`` in ``[1, order - 1]`` per RFC 6979 §3.2."""
    if not (1 <= private_key < order):
        raise ValueError("private_key must lie in [1, order - 1]")

    qlen = order.bit_length()
    hlen = hash_func().digest_size

    v = b"\x01" * hlen
    k = b"\x00" * hlen
    bx = _int2octets(private_key, qlen) + _bits2octets(message_hash, order)

    def _hmac(key: bytes, msg: bytes) -> bytes:
        return hmac.new(key, msg, hash_func).digest()

    k = _hmac(k, v + b"\x00" + bx)
    v = _hmac(k, v)
    k = _hmac(k, v + b"\x01" + bx)
    v = _hmac(k, v)

    while True:
        t = b""
        while len(t) * 8 < qlen:
            v = _hmac(k, v)
            t += v
        candidate = _bits2int(t, qlen)
        if 1 <= candidate < order:
            yield candidate
        k = _hmac(k, v + b"\x00")
        v = _hmac(k, v)


def rfc6979_generate_k(
    message_hash: bytes,
    private_key: int,
    order: int = ORDER,
    hash_func: HashFactory = hashlib.sha256,
) -> int:
    """Return the first deterministic ECDSA nonce ``k`` per RFC 6979 §3.2."""
    return next(rfc6979_generate_k_candidates(message_hash, private_key, order, hash_func))


def _random_nonces(order: int) -> Iterator[int]:
    """Yield independent cryptographically secure random nonces in ``[1, order - 1]``."""
    while True:
        yield secrets.randbelow(order - 1) + 1


def generate_keypair(
    generator: Point = G,
    order: int = ORDER,
) -> tuple[int, Point]:
    """Generate a random ECDSA keypair ``(private_key, public_key)``.

    ``private_key`` is sampled uniformly from ``[1, order - 1]`` using
    ``secrets`` and ``public_key = private_key * generator``.
    """
    private_key = secrets.randbelow(order - 1) + 1
    public_key = private_key * generator
    return private_key, public_key


def sign(
    message: bytes,
    private_key: int,
    deterministic: bool = True,
    *,
    generator: Point = G,
    order: int = ORDER,
    hash_func: HashFactory = hashlib.sha256,
    nonce: int | None = None,
) -> Signature:
    """Sign ``message`` using ECDSA and return ``(r, s)``.

    By default, computes the nonce ``k`` deterministically via RFC 6979
    (HMAC-DRBG with SHA-256). Pass ``deterministic=False`` to use a fresh
    cryptographically random nonce from ``secrets``.

    Warning:
        The optional ``nonce`` argument exists **solely for security-analysis
        demonstrations** (e.g. ``attacks/nonce_reuse.py`` and
        ``attacks/biased_nonce.py``). Passing a fixed, reused, or biased nonce
        in real usage catastrophically exposes ``private_key``.

    Note:
        This function returns the raw ``(r, s)`` pair without applying
        ``low_s()`` so that deterministic signatures match RFC 6979 vectors
        and reference libraries verbatim. Call ``low_s()`` explicitly when
        canonical low-``s`` form is desired.
    """
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("message must be bytes or bytearray")
    if not (1 <= private_key < order):
        raise ValueError("private_key must lie in [1, order - 1]")

    digest = hash_func(message).digest()
    z = _bits2int(digest, order.bit_length()) % order

    if nonce is not None:
        if not isinstance(nonce, int) or isinstance(nonce, bool) or not (1 <= nonce < order):
            raise ValueError("explicit nonce must lie in [1, order - 1]")
        nonces: Iterator[int] = iter((nonce,))
    elif deterministic:
        nonces = rfc6979_generate_k_candidates(digest, private_key, order, hash_func)
    else:
        nonces = _random_nonces(order)

    for k in nonces:
        point = k * generator
        if point.is_infinity or point.x is None:
            continue
        r = point.x % order
        if r == 0:
            continue
        s = (mod_inverse(k, order) * (z + r * private_key)) % order
        if s == 0:
            continue
        return (r, s)

    raise RuntimeError("Failed to generate a valid ECDSA nonce")


def verify(
    message: bytes,
    signature: Signature,
    public_key: Point,
    *,
    generator: Point = G,
    order: int = ORDER,
    hash_func: HashFactory = hashlib.sha256,
) -> bool:
    """Verify an ECDSA signature ``(r, s)`` for ``message`` and ``public_key``.

    Explicitly rejects invalid signature ranges (``r == 0``, ``s == 0``,
    ``r >= order``, ``s >= order``), invalid public keys (infinity, off-curve,
    or wrong curve parameters), and ``u1*G + u2*Q == O``.
    For cofactor-1 prime-order curves (``secp256k1``, ``P-256``), every
    non-infinity point on the curve already has exact order ``order``, so a
    separate ``order * public_key`` scalar multiplication is unnecessary.
    Does *not* enforce low-``s``; use ``low_s()`` explicitly if needed.
    """
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("message must be bytes or bytearray")
    if not isinstance(signature, tuple) or len(signature) != 2:
        return False
    r, s = signature
    if (
        not isinstance(r, int)
        or isinstance(r, bool)
        or not isinstance(s, int)
        or isinstance(s, bool)
    ):
        return False
    if not (1 <= r < order and 1 <= s < order):
        return False

    if not isinstance(public_key, Point) or public_key.is_infinity:
        return False
    if (
        public_key.p != generator.p
        or public_key.a != generator.a
        or public_key.b != generator.b
        or not public_key.is_on_curve()
    ):
        return False

    digest = hash_func(message).digest()
    z = _bits2int(digest, order.bit_length()) % order

    w = mod_inverse(s, order)
    u1 = (z * w) % order
    u2 = (r * w) % order
    point = u1 * generator + u2 * public_key
    if point.is_infinity or point.x is None:
        return False

    return (point.x % order) == r


def low_s(signature: Signature, order: int = ORDER) -> Signature:
    """Normalize ``(r, s)`` to low-``s`` form (``s <= order // 2``).

    If ``s > order // 2``, returns ``(r, order - s)``; otherwise returns
    ``signature`` unchanged. This is an explicit opt-in malleability safeguard.
    """
    r, s = signature
    if s > order // 2:
        return (r, order - s)
    return (r, s)
