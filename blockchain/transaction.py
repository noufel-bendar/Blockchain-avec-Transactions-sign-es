"""Canonical transaction representation, signing, and scheme-dispatched verification.

Canonical serialization format
------------------------------
Every transaction has a single canonical byte representation produced by
``_canonical_json()``: UTF-8 encoded JSON with:

- lexicographically sorted object keys (``sort_keys=True``)
- compact separators with no extra whitespace (``separators=(",", ":")``)
- ASCII-only escaping (``ensure_ascii=True``)
- integer numeric fields (``amount``, ``tx_nonce``, ``timestamp`` — no floats)
- lowercase hexadecimal strings for ``sender``, ``recipient``, and ``signature``

``signing_payload(tx)`` encodes the 7 unsigned fields::

    {"amount":<int>,"chain_id":<int>,"recipient":"<hex>","scheme":"<ecdsa|eddsa>",
     "sender":"<hex>","timestamp":<int>,"tx_nonce":<int>}

The exact same canonical encoder is used for ``tx.serialize()`` (adding the
``"signature"`` field) and ``tx.tx_hash()`` (``SHA-256(tx.serialize())``).
Binding ``"scheme"`` and ``"chain_id"`` inside the signed payload prevents
cross-scheme confusion and cross-chain replay attacks.

Public key & signature encodings:
- ``"ecdsa"`` (secp256k1):
  - public key: 64 bytes ``x_32_be || y_32_be`` (128 lowercase hex chars)
  - signature:  64 bytes ``r_32_be || s_32_be`` (128 lowercase hex chars)
- ``"eddsa"`` (Ed25519):
  - public key: 32 bytes RFC 8032 compressed point (64 lowercase hex chars)
  - signature:  64 bytes ``R_32 || S_32_le`` (128 lowercase hex chars)
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Optional

from crypto import ecdsa, eddsa
from crypto.weierstrass import ORDER as SECP256K1_ORDER, Point

VALID_SCHEMES = frozenset({"ecdsa", "eddsa"})
DEFAULT_CHAIN_ID = 1


def canonical_json(obj: dict[str, Any]) -> bytes:
    """Serialize a JSON-compatible mapping to canonical UTF-8 bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def encode_ecdsa_pubkey(point: Point) -> str:
    """Encode a non-infinity secp256k1 ``Point`` as 128-char lowercase hex."""
    if point.is_infinity or point.x is None or point.y is None:
        raise ValueError("Cannot encode point at infinity as a public key")
    return (point.x.to_bytes(32, "big") + point.y.to_bytes(32, "big")).hex()


def decode_ecdsa_pubkey(hex_key: str) -> Point:
    """Decode a 128-char lowercase hex secp256k1 public key into a ``Point``."""
    raw = _decode_exact_lower_hex(hex_key, 64)
    x = int.from_bytes(raw[:32], "big")
    y = int.from_bytes(raw[32:], "big")
    return Point(x, y)


def encode_ecdsa_signature(signature: tuple[int, int]) -> str:
    """Encode an ECDSA ``(r, s)`` signature as 128-char lowercase hex."""
    r, s = signature
    return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()


def decode_ecdsa_signature(hex_sig: str) -> tuple[int, int]:
    """Decode a 128-char lowercase hex ECDSA signature into ``(r, s)``."""
    raw = _decode_exact_lower_hex(hex_sig, 64)
    return (int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))


def _decode_exact_lower_hex(value: str, expected_bytes: int) -> bytes:
    if not isinstance(value, str) or len(value) != expected_bytes * 2:
        raise ValueError(f"Expected {expected_bytes * 2} hex characters")
    if value != value.lower():
        raise ValueError("Hex string must be lowercase (canonical form)")
    return bytes.fromhex(value)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True, slots=True)
class Transaction:
    """A signed (or unsigned draft) value-transfer transaction.

    Note:
        ``tx_nonce`` is the per-account replay-protection counter and is
        distinct from the block header's ``pow_nonce`` (proof-of-work nonce).
    """

    sender: str
    recipient: str
    amount: int
    tx_nonce: int
    timestamp: int
    scheme: str
    signature: Optional[str] = None
    chain_id: int = DEFAULT_CHAIN_ID

    def payload_dict(self) -> dict[str, Any]:
        """Return the unsigned transaction fields as a plain dictionary."""
        return {
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": self.amount,
            "tx_nonce": self.tx_nonce,
            "timestamp": self.timestamp,
            "scheme": self.scheme,
            "chain_id": self.chain_id,
        }

    def signing_payload(self) -> bytes:
        """Return the exact canonical bytes that are signed and verified."""
        return canonical_json(self.payload_dict())

    def to_dict(self, include_signature: bool = True) -> dict[str, Any]:
        """Return a JSON-serializable dict representation of this transaction."""
        data = self.payload_dict()
        if include_signature:
            data["signature"] = self.signature
        return data

    def serialize(self, include_signature: bool = True) -> bytes:
        """Return the canonical UTF-8 JSON bytes for hashing and storage."""
        return canonical_json(self.to_dict(include_signature=include_signature))

    def tx_hash(self) -> bytes:
        """Return the 32-byte SHA-256 digest of the canonical signed transaction."""
        return hashlib.sha256(self.serialize(include_signature=True)).digest()

    def tx_hash_hex(self) -> str:
        """Return the hex-encoded SHA-256 digest of this transaction."""
        return self.tx_hash().hex()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Transaction:
        """Reconstruct a ``Transaction`` from a dictionary, validating schema."""
        required_keys = {
            "sender",
            "recipient",
            "amount",
            "tx_nonce",
            "timestamp",
            "scheme",
            "chain_id",
            "signature",
        }
        if not isinstance(data, dict) or set(data.keys()) != required_keys:
            raise ValueError("Invalid transaction dictionary keys")
        if not (isinstance(data["sender"], str) and isinstance(data["recipient"], str)):
            raise ValueError("sender and recipient must be strings")
        if not (
            _is_strict_int(data["amount"])
            and _is_strict_int(data["tx_nonce"])
            and _is_strict_int(data["timestamp"])
            and _is_strict_int(data["chain_id"])
            and data["chain_id"] > 0
        ):
            raise ValueError("amount, tx_nonce, timestamp must be ints and chain_id a positive int")
        if not isinstance(data["scheme"], str):
            raise ValueError("scheme must be a string")
        if data["signature"] is not None and not isinstance(data["signature"], str):
            raise ValueError("signature must be a hex string or None")

        return cls(
            sender=data["sender"],
            recipient=data["recipient"],
            amount=data["amount"],
            tx_nonce=data["tx_nonce"],
            timestamp=data["timestamp"],
            scheme=data["scheme"],
            signature=data["signature"],
            chain_id=data["chain_id"],
        )


def sign_transaction(tx: Transaction, private_key: int | bytes) -> Transaction:
    """Sign ``tx`` according to ``tx.scheme`` and return a new signed ``Transaction``.

    For ECDSA transactions, ``ecdsa.low_s()`` is applied automatically to emit
    canonical low-``s`` signatures (raw ``crypto.ecdsa.sign()`` remains unchanged
    so RFC 6979 test vectors match verbatim).
    """
    payload = tx.signing_payload()

    if tx.scheme == "ecdsa":
        if not isinstance(private_key, int) or isinstance(private_key, bool):
            raise TypeError("ECDSA private_key must be an int scalar")
        sig_hex = encode_ecdsa_signature(ecdsa.low_s(ecdsa.sign(payload, private_key)))
    elif tx.scheme == "eddsa":
        if not isinstance(private_key, (bytes, bytearray)) or len(private_key) != 32:
            raise TypeError("EdDSA private_key must be a 32-byte seed")
        sig_hex = eddsa.sign(payload, bytes(private_key)).hex()
    else:
        raise ValueError(f"Unsupported signature scheme: {tx.scheme!r}")

    return Transaction(
        sender=tx.sender,
        recipient=tx.recipient,
        amount=tx.amount,
        tx_nonce=tx.tx_nonce,
        timestamp=tx.timestamp,
        scheme=tx.scheme,
        signature=sig_hex,
        chain_id=tx.chain_id,
    )


def verify_transaction(
    tx: Transaction,
    *,
    enforce_low_s: bool = False,
    expected_chain_id: Optional[int] = None,
) -> bool:
    """Verify ``tx`` by dispatching on ``tx.scheme`` over its canonical payload.

    Args:
        tx: Transaction to verify.
        enforce_low_s: When ``True``, reject ECDSA signatures with
            ``s > SECP256K1_ORDER // 2`` to block ``(r, n - s)`` malleability.
        expected_chain_id: When provided, reject transactions whose
            ``chain_id`` does not match this value.

    Returns ``False`` (rather than raising) for malformed keys, signatures,
    unsupported schemes, non-positive amounts, negative nonces, mismatched
    ``chain_id``, or failed cryptographic verification.
    """
    if not isinstance(tx, Transaction):
        return False
    if tx.scheme not in VALID_SCHEMES:
        return False
    if not (_is_strict_int(tx.amount) and tx.amount > 0):
        return False
    if not (_is_strict_int(tx.tx_nonce) and tx.tx_nonce >= 0):
        return False
    if not _is_strict_int(tx.timestamp):
        return False
    if not (_is_strict_int(tx.chain_id) and tx.chain_id > 0):
        return False
    if expected_chain_id is not None and tx.chain_id != expected_chain_id:
        return False
    if not isinstance(tx.sender, str) or not isinstance(tx.recipient, str):
        return False
    if not isinstance(tx.signature, str):
        return False

    payload = tx.signing_payload()

    try:
        if tx.scheme == "ecdsa":
            pub_point = decode_ecdsa_pubkey(tx.sender)
            sig = decode_ecdsa_signature(tx.signature)
            if enforce_low_s and sig[1] > SECP256K1_ORDER // 2:
                return False
            return ecdsa.verify(payload, sig, pub_point)

        if tx.scheme == "eddsa":
            pub_bytes = _decode_exact_lower_hex(tx.sender, 32)
            sig_bytes = _decode_exact_lower_hex(tx.signature, 64)
            return eddsa.verify(payload, sig_bytes, pub_bytes)
    except ValueError:
        return False

    return False
