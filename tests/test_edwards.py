"""Tests for Ed25519 twisted Edwards arithmetic in crypto.edwards."""

from __future__ import annotations

import random

import nacl.bindings
import pytest

from crypto.curve_params import ED25519_A, ED25519_D, ED25519_L, ED25519_P
from crypto.edwards import B, IDENTITY, EdwardsPoint


def test_base_point_on_curve() -> None:
    assert B.is_on_curve()
    x, y = B.to_affine()
    x2 = (x * x) % ED25519_P
    y2 = (y * y) % ED25519_P
    lhs = (ED25519_A * x2 + y2) % ED25519_P
    rhs = (1 + ED25519_D * x2 * y2) % ED25519_P
    assert lhs == rhs


def test_order_annihilates_base_point() -> None:
    assert ED25519_L * B == IDENTITY
    assert (ED25519_L + 1) * B == B
    assert 0 * B == IDENTITY
    assert (-1) * B == -B


def test_unified_addition_handles_special_cases() -> None:
    # Identity + Identity = Identity
    assert IDENTITY + IDENTITY == IDENTITY
    # Order-2 point (0, -1) satisfies T + T = IDENTITY with no branching
    order_2 = EdwardsPoint.from_affine(0, ED25519_P - 1)
    assert order_2 != IDENTITY
    assert order_2 + order_2 == IDENTITY
    assert order_2 + IDENTITY == order_2
    assert -order_2 == order_2
    # Doubling via unified formula agrees with scalar multiply
    assert B + B == 2 * B


def test_group_axioms_on_random_points() -> None:
    rng = random.Random(2026)
    for _ in range(10):
        a = rng.randrange(1, ED25519_L)
        b = rng.randrange(1, ED25519_L)
        c = rng.randrange(1, ED25519_L)
        p = a * B
        q = b * B
        r = c * B

        # Identity
        assert p + IDENTITY == p
        assert IDENTITY + p == p
        # Inverse
        assert p + (-p) == IDENTITY
        assert (-p) + p == IDENTITY
        # Commutativity
        assert p + q == q + p
        # Associativity
        assert (p + q) + r == p + (q + r)
        # Scalar distributivity
        assert (a + b) * B == p + q


def test_encode_decode_roundtrip() -> None:
    rng = random.Random(77)
    for point in [IDENTITY, B, -B, EdwardsPoint.from_affine(0, ED25519_P - 1)]:
        encoded = point.encode()
        assert len(encoded) == 32
        decoded = EdwardsPoint.decode(encoded)
        assert decoded == point
        assert decoded.encode() == encoded

    for _ in range(25):
        k = rng.randrange(1, ED25519_L)
        point = k * B
        encoded = point.encode()
        assert len(encoded) == 32
        decoded = EdwardsPoint.decode(encoded)
        assert decoded == point
        assert decoded.encode() == encoded


def test_decode_rejects_invalid_encodings() -> None:
    # Wrong length
    with pytest.raises(ValueError):
        EdwardsPoint.decode(b"\x00" * 31)
    # y >= p
    with pytest.raises(ValueError):
        EdwardsPoint.decode(ED25519_P.to_bytes(32, "little"))
    # Non-canonical negative zero x (y = 1, sign bit = 1)
    neg_zero = bytearray(IDENTITY.encode())
    neg_zero[31] |= 0x80
    with pytest.raises(ValueError):
        EdwardsPoint.decode(bytes(neg_zero))
    # Invalid y with no square root for x^2 (y = 2 has no point on Ed25519: u=3, v=4d+1)
    with pytest.raises(ValueError):
        EdwardsPoint.decode((2).to_bytes(32, "little"))


def test_cross_check_against_pynacl() -> None:
    rng = random.Random(123)
    for k in [1, 2, 3, 7, 42] + [rng.randrange(1, ED25519_L) for _ in range(10)]:
        ours = (k * B).encode()
        theirs = nacl.bindings.crypto_scalarmult_ed25519_base_noclamp(
            k.to_bytes(32, "little")
        )
        assert ours == theirs
