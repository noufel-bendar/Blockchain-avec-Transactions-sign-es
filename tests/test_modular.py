"""Property-based and sanity tests for crypto.modular and crypto.curve_params."""

from __future__ import annotations

import random

import pytest

from crypto.curve_params import (
    ED25519_A,
    ED25519_B,
    ED25519_BX,
    ED25519_BY,
    ED25519_D,
    ED25519_H,
    ED25519_L,
    ED25519_P,
    SECP256K1_A,
    SECP256K1_B,
    SECP256K1_G,
    SECP256K1_GX,
    SECP256K1_GY,
    SECP256K1_H,
    SECP256K1_N,
    SECP256K1_P,
)
from crypto.modular import is_quadratic_residue, mod_inverse, mod_sqrt

FIELD_PRIMES = [
    pytest.param(SECP256K1_P, id="secp256k1"),
    pytest.param(ED25519_P, id="ed25519"),
]


@pytest.mark.parametrize("p", FIELD_PRIMES)
def test_mod_inverse_random_values(p: int) -> None:
    rng = random.Random(42)
    for _ in range(1000):
        a = rng.randrange(1, p)
        inv = mod_inverse(a, p)
        assert 1 <= inv < p
        assert (a * inv) % p == 1
        assert inv == pow(a, -1, p)


@pytest.mark.parametrize("p", FIELD_PRIMES)
def test_mod_inverse_edge_cases(p: int) -> None:
    assert mod_inverse(1, p) == 1
    assert mod_inverse(p - 1, p) == p - 1
    assert mod_inverse(-1, p) == p - 1
    with pytest.raises(ValueError):
        mod_inverse(0, p)
    with pytest.raises(ValueError):
        mod_inverse(p, p)


def test_mod_inverse_invalid_inputs() -> None:
    with pytest.raises(ValueError):
        mod_inverse(3, 1)
    with pytest.raises(ValueError):
        mod_inverse(6, 9)


@pytest.mark.parametrize("p", FIELD_PRIMES)
def test_mod_sqrt_random_quadratic_residues(p: int) -> None:
    rng = random.Random(1337)
    for _ in range(250):
        y = rng.randrange(1, p)
        x = (y * y) % p
        assert is_quadratic_residue(x, p)
        root = mod_sqrt(x, p)
        assert root is not None
        assert (root * root) % p == x


@pytest.mark.parametrize("p", FIELD_PRIMES)
def test_mod_sqrt_zero(p: int) -> None:
    assert is_quadratic_residue(0, p)
    assert mod_sqrt(0, p) == 0


@pytest.mark.parametrize(
    ("p", "non_residue"),
    [
        pytest.param(SECP256K1_P, SECP256K1_P - 1, id="secp256k1_neg1"),
        pytest.param(ED25519_P, 2, id="ed25519_2"),
        pytest.param(ED25519_P, ED25519_D, id="ed25519_d"),
    ],
)
def test_mod_sqrt_known_non_residues(p: int, non_residue: int) -> None:
    assert not is_quadratic_residue(non_residue, p)
    assert mod_sqrt(non_residue, p) is None


@pytest.mark.parametrize("p", [17, 41, 97, 257])
def test_mod_sqrt_tonelli_shanks_p_equiv_1_mod_8(p: int) -> None:
    """Exercise the multi-iteration Tonelli-Shanks loop (p ≡ 1 mod 8)."""
    qrs = {(y * y) % p for y in range(p)}
    for a in range(p):
        if a in qrs:
            assert is_quadratic_residue(a, p)
            r = mod_sqrt(a, p)
            assert r is not None
            assert (r * r) % p == a
        else:
            assert not is_quadratic_residue(a, p)
            assert mod_sqrt(a, p) is None


def test_secp256k1_params_valid() -> None:
    assert SECP256K1_P == 2**256 - 2**32 - 977
    assert SECP256K1_P % 4 == 3
    assert SECP256K1_G == (SECP256K1_GX, SECP256K1_GY)
    assert SECP256K1_H == 1
    assert SECP256K1_N < SECP256K1_P
    lhs = (SECP256K1_GY * SECP256K1_GY) % SECP256K1_P
    rhs = (pow(SECP256K1_GX, 3, SECP256K1_P) + SECP256K1_A * SECP256K1_GX + SECP256K1_B) % SECP256K1_P
    assert lhs == rhs


def test_ed25519_params_valid() -> None:
    assert ED25519_P == 2**255 - 19
    assert ED25519_P % 8 == 5
    assert ED25519_B == (ED25519_BX, ED25519_BY)
    assert ED25519_H == 8
    assert ED25519_D == (-121665 * mod_inverse(121666, ED25519_P)) % ED25519_P
    assert ED25519_BY == (4 * mod_inverse(5, ED25519_P)) % ED25519_P
    assert ED25519_BX % 2 == 0
    assert is_quadratic_residue(ED25519_A, ED25519_P)
    assert not is_quadratic_residue(ED25519_D, ED25519_P)
    x2 = (ED25519_BX * ED25519_BX) % ED25519_P
    y2 = (ED25519_BY * ED25519_BY) % ED25519_P
    lhs = (ED25519_A * x2 + y2) % ED25519_P
    rhs = (1 + ED25519_D * x2 * y2) % ED25519_P
    assert lhs == rhs
    assert ED25519_L == 2**252 + 27742317777372353535851937790883648493
