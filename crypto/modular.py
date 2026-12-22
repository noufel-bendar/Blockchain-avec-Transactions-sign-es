"""Pure modular arithmetic primitives for prime fields F_p."""

from __future__ import annotations

from typing import Optional


def mod_inverse(a: int, p: int) -> int:
    """Compute the multiplicative inverse of ``a`` modulo ``p``.

    Uses the iterative Extended Euclidean Algorithm so that
    ``(a * mod_inverse(a, p)) % p == 1`` whenever ``gcd(a, p) == 1``.

    Raises:
        ValueError: If ``p <= 1`` or ``a`` is not invertible modulo ``p``.
    """
    if p <= 1:
        raise ValueError(f"modulus must be greater than 1, got {p}")

    a_mod = a % p
    if a_mod == 0:
        raise ValueError("0 has no multiplicative inverse")

    old_r, r = a_mod, p
    old_s, s = 1, 0

    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s

    if old_r != 1:
        raise ValueError(f"{a} is not invertible modulo {p} (gcd = {old_r})")

    return old_s % p


def is_quadratic_residue(a: int, p: int) -> bool:
    """Return True if ``a`` is a quadratic residue modulo an odd prime ``p``.

    Uses Euler's criterion: for ``a ≢ 0 (mod p)``, ``a`` is a square in ``F_p``
    if and only if ``a^((p - 1) / 2) ≡ 1 (mod p)``. By convention, ``0`` is
    treated as a quadratic residue since ``0^2 ≡ 0 (mod p)``.

    Raises:
        ValueError: If ``p < 2``.
    """
    if p < 2:
        raise ValueError(f"modulus must be a prime >= 2, got {p}")

    a_mod = a % p
    if a_mod == 0 or p == 2:
        return True

    return pow(a_mod, (p - 1) // 2, p) == 1


def mod_sqrt(a: int, p: int) -> Optional[int]:
    """Compute a modular square root ``r`` such that ``r^2 ≡ a (mod p)``.

    Uses the fast exponentiation formula ``a^((p + 1) / 4) mod p`` when
    ``p ≡ 3 (mod 4)`` (e.g. secp256k1), and the general Tonelli-Shanks
    algorithm otherwise (e.g. Ed25519, where ``p ≡ 5 (mod 8)``).

    Returns:
        An integer ``r`` in ``[0, p - 1]`` with ``(r * r) % p == a % p``,
        or ``None`` if ``a`` is a quadratic non-residue modulo ``p``.

    Raises:
        ValueError: If ``p < 2``.
    """
    if p < 2:
        raise ValueError(f"modulus must be a prime >= 2, got {p}")

    a_mod = a % p
    if a_mod == 0 or p == 2:
        return a_mod

    if not is_quadratic_residue(a_mod, p):
        return None

    # Fast path for p ≡ 3 (mod 4) (e.g. secp256k1)
    if p % 4 == 3:
        return pow(a_mod, (p + 1) // 4, p)

    # General Tonelli-Shanks algorithm for odd primes with p ≡ 1 (mod 4)
    # Factor p - 1 = q * 2^s with q odd.
    q = p - 1
    s = 0
    while q % 2 == 0:
        q //= 2
        s += 1

    # Find the smallest quadratic non-residue z mod p.
    z = 2
    while is_quadratic_residue(z, p):
        z += 1

    m = s
    c = pow(z, q, p)
    t = pow(a_mod, q, p)
    r = pow(a_mod, (q + 1) // 2, p)

    while t != 1:
        # Find the least i with 0 < i < m such that t^(2^i) ≡ 1 (mod p).
        t2i = t
        i = 0
        while t2i != 1:
            t2i = (t2i * t2i) % p
            i += 1
            if i == m:
                return None

        b = pow(c, 1 << (m - i - 1), p)
        m = i
        c = (b * b) % p
        t = (t * c) % p
        r = (r * b) % p

    return r
