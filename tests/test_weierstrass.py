"""Tests for secp256k1 short Weierstrass arithmetic in crypto.weierstrass."""

from __future__ import annotations

import random

import ecdsa
import pytest

from crypto.curve_params import (
    SECP256K1_A,
    SECP256K1_B,
    SECP256K1_N,
    SECP256K1_P,
)
from crypto.weierstrass import G, INFINITY, Point

TWO_G_X = 0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5


def test_generator_on_curve() -> None:
    assert G.is_on_curve()
    assert not G.is_infinity
    assert G.x is not None and G.y is not None
    lhs = (G.y * G.y) % SECP256K1_P
    rhs = (pow(G.x, 3, SECP256K1_P) + SECP256K1_A * G.x + SECP256K1_B) % SECP256K1_P
    assert lhs == rhs


def test_order_annihilates_generator() -> None:
    assert SECP256K1_N * G == INFINITY
    assert (SECP256K1_N * G).is_infinity
    assert (SECP256K1_N + 1) * G == G
    assert 0 * G == INFINITY
    assert (-1) * G == -G


def test_two_g_matches_standard_vector() -> None:
    two_g_add = G + G
    two_g_dbl = G.double()
    two_g_mul = 2 * G
    assert two_g_add == two_g_dbl == two_g_mul
    assert two_g_mul.x == TWO_G_X


def test_group_axioms_on_random_points() -> None:
    rng = random.Random(2026)
    for _ in range(10):
        a = rng.randrange(1, SECP256K1_N)
        b = rng.randrange(1, SECP256K1_N)
        c = rng.randrange(1, SECP256K1_N)
        p = a * G
        q = b * G
        r = c * G

        # Identity
        assert p + INFINITY == p
        assert INFINITY + p == p
        # Inverse
        assert p + (-p) == INFINITY
        assert (-p) + p == INFINITY
        # Commutativity
        assert p + q == q + p
        # Associativity
        assert (p + q) + r == p + (q + r)
        # Scalar distributivity
        assert (a + b) * G == p + q


def test_cross_check_against_ecdsa_library() -> None:
    rng = random.Random(99)
    lib_g = ecdsa.SECP256k1.generator
    for k in [1, 2, 3, 7, 42] + [rng.randrange(1, SECP256K1_N) for _ in range(10)]:
        ours = k * G
        theirs = k * lib_g
        assert ours.x == theirs.x()
        assert ours.y == theirs.y()


def test_invalid_point_rejected() -> None:
    with pytest.raises(ValueError):
        Point(1, 2)  # 2^2 != 1^3 + 7 mod p
    with pytest.raises(ValueError):
        Point(1, None)
