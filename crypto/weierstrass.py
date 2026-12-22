"""Short Weierstrass curve arithmetic for secp256k1 (affine coordinates).

Note:
    This module intentionally uses affine coordinates ``(x, y)`` for clarity
    and simplicity, which incurs one modular inversion per point addition or
    doubling. It is also *not* constant-time (branching on infinity, doubling,
    and scalar bits). See the module limitations before using outside study
    and benchmarking contexts.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from crypto.curve_params import (
    SECP256K1_A,
    SECP256K1_B,
    SECP256K1_G,
    SECP256K1_N,
    SECP256K1_P,
)
from crypto.modular import mod_inverse


@dataclass(frozen=True, slots=True)
class Point:
    """A point on the short Weierstrass curve ``y^2 ≡ x^3 + a*x + b (mod p)``.

    The point at infinity (group identity) is represented by ``Point(None, None)``.
    """

    x: Optional[int]
    y: Optional[int]
    p: int = SECP256K1_P
    a: int = SECP256K1_A
    b: int = SECP256K1_B

    def __post_init__(self) -> None:
        if (self.x is None) != (self.y is None):
            raise ValueError("Point coordinates must both be integers or both be None")
        if self.x is not None and self.y is not None:
            if not (0 <= self.x < self.p and 0 <= self.y < self.p):
                raise ValueError("Point coordinates must lie in [0, p - 1]")
            if not self.is_on_curve():
                raise ValueError(f"Point ({self.x}, {self.y}) is not on the curve")

    @property
    def is_infinity(self) -> bool:
        """Return True if this point is the point at infinity."""
        return self.x is None

    def is_on_curve(self) -> bool:
        """Check whether this point satisfies the curve equation."""
        if self.is_infinity:
            return True
        assert self.x is not None and self.y is not None
        lhs = (self.y * self.y) % self.p
        rhs = (pow(self.x, 3, self.p) + self.a * self.x + self.b) % self.p
        return lhs == rhs

    def _check_same_curve(self, other: Point) -> None:
        if self.p != other.p or self.a != other.a or self.b != other.b:
            raise ValueError("Cannot operate on points from different curves")

    def infinity(self) -> Point:
        """Return the point at infinity on this point's curve."""
        return Point(None, None, p=self.p, a=self.a, b=self.b)

    def __neg__(self) -> Point:
        if self.is_infinity:
            return self
        assert self.x is not None and self.y is not None
        return Point(self.x, (-self.y) % self.p, p=self.p, a=self.a, b=self.b)

    def double(self) -> Point:
        """Compute ``2 * self`` using the affine tangent formula."""
        if self.is_infinity:
            return self
        assert self.x is not None and self.y is not None
        if self.y == 0:
            return self.infinity()

        num = (3 * self.x * self.x + self.a) % self.p
        den = (2 * self.y) % self.p
        lam = (num * mod_inverse(den, self.p)) % self.p
        x3 = (lam * lam - 2 * self.x) % self.p
        y3 = (lam * (self.x - x3) - self.y) % self.p
        return Point(x3, y3, p=self.p, a=self.a, b=self.b)

    def __add__(self, other: object) -> Point:
        if not isinstance(other, Point):
            return NotImplemented
        self._check_same_curve(other)

        if self.is_infinity:
            return other
        if other.is_infinity:
            return self

        assert self.x is not None and self.y is not None
        assert other.x is not None and other.y is not None

        if self.x == other.x:
            if (self.y + other.y) % self.p == 0:
                return self.infinity()
            return self.double()

        num = (other.y - self.y) % self.p
        den = (other.x - self.x) % self.p
        lam = (num * mod_inverse(den, self.p)) % self.p
        x3 = (lam * lam - self.x - other.x) % self.p
        y3 = (lam * (self.x - x3) - self.y) % self.p
        return Point(x3, y3, p=self.p, a=self.a, b=self.b)

    def __sub__(self, other: object) -> Point:
        if not isinstance(other, Point):
            return NotImplemented
        return self + (-other)

    def __mul__(self, scalar: int) -> Point:
        """Compute ``scalar * self`` via left-to-right double-and-add."""
        if not isinstance(scalar, int) or isinstance(scalar, bool):
            return NotImplemented
        if scalar == 0 or self.is_infinity:
            return self.infinity()
        if scalar < 0:
            return (-self) * (-scalar)

        result = self.infinity()
        # Left-to-right scan over the binary representation of scalar
        for bit in bin(scalar)[2:]:
            result = result.double()
            if bit == "1":
                result = result + self
        return result

    def __rmul__(self, scalar: int) -> Point:
        return self.__mul__(scalar)


# Convenience secp256k1 constants
INFINITY = Point(None, None)
G = Point(SECP256K1_G[0], SECP256K1_G[1])
ORDER = SECP256K1_N
