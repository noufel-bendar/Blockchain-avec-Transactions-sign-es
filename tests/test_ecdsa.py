"""Tests for ECDSA (secp256k1, RFC 6979 P-256 vectors, and cross-interop)."""

from __future__ import annotations

import hashlib

import ecdsa as ecdsa_lib
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from crypto.curve_params import P256_A, P256_B, P256_G, P256_N, P256_P
from crypto.ecdsa import (
    generate_keypair,
    low_s,
    rfc6979_generate_k,
    sign,
    verify,
)
from crypto.weierstrass import ORDER, Point

# Instantiate NIST P-256 using the generic Weierstrass Point class
P256_GEN = Point(P256_G[0], P256_G[1], p=P256_P, a=P256_A, b=P256_B)

# Official RFC 6979 Appendix A.2.5 (P-256, SHA-256) test vectors
RFC6979_P256_PRIV = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
RFC6979_P256_UX = 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
RFC6979_P256_UY = 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299

RFC6979_P256_VECTORS = [
    pytest.param(
        b"sample",
        0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60,
        0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
        0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8,
        id="sample",
    ),
    pytest.param(
        b"test",
        0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0,
        0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
        0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083,
        id="test",
    ),
]


@pytest.mark.parametrize("deterministic", [True, False])
def test_sign_verify_round_trip(deterministic: bool) -> None:
    priv, pub = generate_keypair()
    message = b"M1 SSI blockchain transaction payload"
    sig = sign(message, priv, deterministic=deterministic)
    assert verify(message, sig, pub)

    if deterministic:
        assert sign(message, priv, deterministic=True) == sig


def test_tampered_message_and_signature_rejected() -> None:
    priv, pub = generate_keypair()
    message = b"Alice -> Bob: 10 coins"
    r, s = sign(message, priv)

    assert not verify(b"Alice -> Bob: 100 coins", (r, s), pub)
    assert not verify(message, ((r + 1) % ORDER or 1, s), pub)
    assert not verify(message, (r, (s + 1) % ORDER or 1), pub)


@pytest.mark.parametrize(
    "bad_sig",
    [
        pytest.param((0, 1), id="r_zero"),
        pytest.param((1, 0), id="s_zero"),
        pytest.param((0, 0), id="both_zero"),
        pytest.param((ORDER, 1), id="r_eq_n"),
        pytest.param((1, ORDER), id="s_eq_n"),
        pytest.param((ORDER + 5, 1), id="r_gt_n"),
        pytest.param((1, ORDER + 5), id="s_gt_n"),
        pytest.param((-1, 1), id="r_negative"),
        pytest.param((1, -1), id="s_negative"),
    ],
)
def test_invalid_signature_ranges_rejected(bad_sig: tuple[int, int]) -> None:
    _, pub = generate_keypair()
    assert not verify(b"test", bad_sig, pub)


def test_low_s_normalization_is_explicit() -> None:
    priv, pub = generate_keypair()
    message = b"check malleability helper"
    r, s = sign(message, priv)
    high_sig = (r, s) if s > ORDER // 2 else (r, ORDER - s)

    # verify() accepts both high-s and low-s (low_s is opt-in, not baked in)
    assert verify(message, high_sig, pub)
    norm_r, norm_s = low_s(high_sig)
    assert norm_r == r
    assert 1 <= norm_s <= ORDER // 2
    assert norm_s == ORDER - high_sig[1]
    assert verify(message, (norm_r, norm_s), pub)
    # Idempotent
    assert low_s((norm_r, norm_s)) == (norm_r, norm_s)


def test_cross_interop_with_python_ecdsa() -> None:
    messages = [
        b"",
        b"genesis block",
        b"tx:1->2:42",
        b"x" * 1024,
        bytes(range(64)),
    ]
    for msg in messages:
        # Sign with our sign(), verify with python-ecdsa
        priv, pub = generate_keypair()
        r, s = sign(msg, priv)
        sig_bytes = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        assert pub.x is not None and pub.y is not None
        pub_bytes = pub.x.to_bytes(32, "big") + pub.y.to_bytes(32, "big")
        vk = ecdsa_lib.VerifyingKey.from_string(pub_bytes, curve=ecdsa_lib.SECP256k1)
        assert vk.verify(sig_bytes, msg, hashfunc=hashlib.sha256)

        # Sign with python-ecdsa, verify with our verify()
        sk = ecdsa_lib.SigningKey.generate(curve=ecdsa_lib.SECP256k1)
        lib_sig = sk.sign(msg, hashfunc=hashlib.sha256)
        lib_r = int.from_bytes(lib_sig[:32], "big")
        lib_s = int.from_bytes(lib_sig[32:], "big")
        vk_bytes = sk.get_verifying_key().to_string()
        lib_pub = Point(
            int.from_bytes(vk_bytes[:32], "big"),
            int.from_bytes(vk_bytes[32:], "big"),
        )
        assert verify(msg, (lib_r, lib_s), lib_pub)


def test_cross_interop_with_cryptography_library() -> None:
    messages = [b"hello secp256k1", b"another transaction", b"\x00\x01\xff"]
    for msg in messages:
        # Sign with our sign(), verify with cryptography
        priv, pub = generate_keypair()
        r, s = sign(msg, priv)
        der_sig = encode_dss_signature(r, s)
        assert pub.x is not None and pub.y is not None
        cg_pub = ec.EllipticCurvePublicNumbers(
            pub.x, pub.y, ec.SECP256K1()
        ).public_key()
        cg_pub.verify(der_sig, msg, ec.ECDSA(hashes.SHA256()))

        # Confirm cryptography rejects a tampered message
        with pytest.raises(InvalidSignature):
            cg_pub.verify(der_sig, msg + b"!", ec.ECDSA(hashes.SHA256()))

        # Sign with cryptography, verify with our verify()
        cg_priv = ec.generate_private_key(ec.SECP256K1())
        lib_der = cg_priv.sign(msg, ec.ECDSA(hashes.SHA256()))
        lib_r, lib_s = decode_dss_signature(lib_der)
        nums = cg_priv.public_key().public_numbers()
        assert verify(msg, (lib_r, lib_s), Point(nums.x, nums.y))


@pytest.mark.parametrize(
    ("message", "expected_k", "expected_r", "expected_s"),
    RFC6979_P256_VECTORS,
)
def test_rfc6979_p256_official_vectors(
    message: bytes, expected_k: int, expected_r: int, expected_s: int
) -> None:
    """Validate RFC 6979 HMAC-DRBG logic against Appendix A.2.5 P-256 vectors."""
    pub = RFC6979_P256_PRIV * P256_GEN
    assert pub.x == RFC6979_P256_UX
    assert pub.y == RFC6979_P256_UY
    assert (P256_N * P256_GEN).is_infinity

    digest = hashlib.sha256(message).digest()
    k = rfc6979_generate_k(digest, RFC6979_P256_PRIV, order=P256_N)
    assert k == expected_k

    r, s = sign(
        message,
        RFC6979_P256_PRIV,
        deterministic=True,
        generator=P256_GEN,
        order=P256_N,
    )
    assert r == expected_r
    assert s == expected_s
    assert verify(
        message,
        (r, s),
        pub,
        generator=P256_GEN,
        order=P256_N,
    )


def test_rfc6979_secp256k1_matches_python_ecdsa_deterministic() -> None:
    """Cross-check deterministic secp256k1 (r, s) against python-ecdsa RFC 6979."""
    messages = [b"sample", b"test", b"block #1", b"tx:alice->bob:5"]
    for msg in messages:
        priv, pub = generate_keypair()
        ours = sign(msg, priv, deterministic=True)

        sk = ecdsa_lib.SigningKey.from_secret_exponent(
            priv, curve=ecdsa_lib.SECP256k1, hashfunc=hashlib.sha256
        )
        lib_sig = sk.sign_deterministic(msg, hashfunc=hashlib.sha256)
        theirs = (
            int.from_bytes(lib_sig[:32], "big"),
            int.from_bytes(lib_sig[32:], "big"),
        )
        assert ours == theirs
        assert verify(msg, ours, pub)
