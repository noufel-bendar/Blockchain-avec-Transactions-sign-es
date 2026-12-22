"""Twisted Edwards curve arithmetic for Ed25519 (extended coordinates).

Uses extended twisted Edwards coordinates ``(X : Y : Z : T)`` satisfying
``x = X / Z``, ``y = Y / Z``, and ``x * y = T / Z`` (i.e. ``X * Y ≡ Z * T``).
This avoids modular inversions during point addition and scalar multiplication;
only a single inversion is needed when converting back to affine coordinates or
encoding to the 32-byte compressed RFC 8032 format.

The addition formula is *unified and complete* on Ed25519 (no special cases for
doubling, identity, or inverses). However, scalar multiplication below uses a
standard double-and-add loop and is *not* constant-time.
"""

from __future__ import annotations

from dataclasses import dataclass

from crypto.curve_params import (
    ED25519_A,
    ED25519_B,
    ED25519_D,
    ED25519_L,
    ED25519_P,
)
from crypto.modular import mod_inverse, mod_sqrt

_P = ED25519_P
_A = ED25519_A
_D = ED25519_D
_TWO_D = (2 * _D) % _P
_Y_MASK = (1 << 255) - 1


@dataclass(frozen=True, slots=True)
class EdwardsPoint:
    """A point on Ed25519 (``-x^2 + y^2 ≡ 1 + d*x^2*y^2 (mod p)``).

    Internally stored in extended coordinates ``(X : Y : Z : T)`` with
    ``Z ≢ 0 (mod p)`` and ``X * Y ≡ Z * T (mod p)``.
    """

    X: int
    Y: int
    Z: int
    T: int

    def __post_init__(self) -> None:
        if self.Z % _P == 0:
            raise ValueError("Projective coordinate Z cannot be 0 mod p")
        if not self.is_on_curve():
            raise ValueError("Point does not lie on the Ed25519 curve")

    @classmethod
    def from_affine(cls, x: int, y: int) -> EdwardsPoint:
        """Construct an ``EdwardsPoint`` from affine coordinates ``(x, y)``."""
        x_mod = x % _P
        y_mod = y % _P
        return cls(x_mod, y_mod, 1, (x_mod * y_mod) % _P)

    def to_affine(self) -> tuple[int, int]:
        """Convert to normalized affine coordinates ``(x, y)`` in ``[0, p - 1]``."""
        inv_z = mod_inverse(self.Z, _P)
        return ((self.X * inv_z) % _P, (self.Y * inv_z) % _P)

    def is_on_curve(self) -> bool:
        """Verify both the extended invariant and the Ed25519 curve equation."""
        if self.Z % _P == 0:
            return False
        if (self.X * self.Y - self.Z * self.T) % _P != 0:
            return False
        x2 = (self.X * self.X) % _P
        y2 = (self.Y * self.Y) % _P
        z2 = (self.Z * self.Z) % _P
        t2 = (self.T * self.T) % _P
        # Homogenized curve equation multiplied by Z^2: a*X^2 + Y^2 ≡ Z^2 + d*T^2 (mod p)
        lhs = (_A * x2 + y2) % _P
        rhs = (z2 + _D * t2) % _P
        return lhs == rhs

    def __eq__(self, other: object) -> bool:
        """Check projective equality without modular inversion."""
        if not isinstance(other, EdwardsPoint):
            return NotImplemented
        return (
            (self.X * other.Z - other.X * self.Z) % _P == 0
            and (self.Y * other.Z - other.Y * self.Z) % _P == 0
        )

    def __neg__(self) -> EdwardsPoint:
        """Return ``-(x, y) = (-x, y)`` in extended coordinates."""
        return EdwardsPoint((-self.X) % _P, self.Y % _P, self.Z % _P, (-self.T) % _P)

    def __add__(self, other: object) -> EdwardsPoint:
        """Unified, complete extended twisted Edwards addition (RFC 8032 §5.1.4).

        The exact same formula handles general addition, doubling, adding the
        identity, and adding inverses with zero special cases.
        """
        if not isinstance(other, EdwardsPoint):
            return NotImplemented

        a = ((self.Y - self.X) * (other.Y - other.X)) % _P
        b = ((self.Y + self.X) * (other.Y + other.X)) % _P
        c = (self.T * _TWO_D * other.T) % _P
        d = (self.Z * 2 * other.Z) % _P
        e = (b - a) % _P
        f = (d - c) % _P
        g = (d + c) % _P
        h = (b + a) % _P

        x3 = (e * f) % _P
        y3 = (g * h) % _P
        t3 = (e * h) % _P
        z3 = (f * g) % _P
        return EdwardsPoint(x3, y3, z3, t3)

    def __sub__(self, other: object) -> EdwardsPoint:
        if not isinstance(other, EdwardsPoint):
            return NotImplemented
        return self + (-other)

    def __mul__(self, scalar: int) -> EdwardsPoint:
        """Compute ``scalar * self`` via double-and-add using unified addition."""
        if not isinstance(scalar, int) or isinstance(scalar, bool):
            return NotImplemented
        if scalar == 0:
            return IDENTITY
        if scalar < 0:
            return (-self) * (-scalar)

        result = IDENTITY
        # Both doubling and adding call the exact same unified __add__ formula.
        for bit in bin(scalar)[2:]:
            result = result + result
            if bit == "1":
                result = result + self
        return result

    def __rmul__(self, scalar: int) -> EdwardsPoint:
        return self.__mul__(scalar)

    def encode(self) -> bytes:
        """Encode this point into the 32-byte RFC 8032 compressed representation.

        The 255-bit little-endian ``y`` coordinate occupies the lower 255 bits,
        and the parity bit ``x & 1`` is packed into the most significant bit of
        the final byte.
        """
        x, y = self.to_affine()
        encoded = bytearray(y.to_bytes(32, "little"))
        encoded[31] |= (x & 1) << 7
        return bytes(encoded)

    @classmethod
    def decode(cls, data: bytes) -> EdwardsPoint:
        """Decode a 32-byte RFC 8032 compressed point representation.

        Raises:
            ValueError: If ``data`` is not 32 bytes, ``y >= p``, the sign bit is
                set for ``x == 0``, or no curve point exists for ``y``.
        """
        if len(data) != 32:
            raise ValueError(f"Encoded Ed25519 point must be 32 bytes, got {len(data)}")

        x_sign = (data[31] >> 7) & 1
        y = int.from_bytes(data, "little") & _Y_MASK
        if y >= _P:
            raise ValueError("Non-canonical Ed25519 encoding: y >= p")

        y2 = (y * y) % _P
        u = (y2 - 1) % _P
        v = (_D * y2 + 1) % _P
        # v is guaranteed nonzero mod p for Ed25519 because -1/d is a non-square,
        # so d*y^2 + 1 = 0 has no solution in F_p.
        x2 = (u * mod_inverse(v, _P)) % _P

        if x2 == 0:
            if x_sign == 1:
                raise ValueError("Non-canonical Ed25519 encoding: negative zero x")
            return cls.from_affine(0, y)

        x = mod_sqrt(x2, _P)
        if x is None:
            raise ValueError("Encoded bytes do not correspond to a valid Ed25519 point")

        if (x & 1) != x_sign:
            x = _P - x

        return cls.from_affine(x, y)


# Convenience Ed25519 constants
IDENTITY = EdwardsPoint.from_affine(0, 1)
B = EdwardsPoint.from_affine(ED25519_B[0], ED25519_B[1])
ORDER = ED25519_L
