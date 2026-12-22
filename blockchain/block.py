"""Block structure, canonical header hashing, and proof-of-work mining."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Optional

from blockchain.merkle import merkle_root_hex
from blockchain.transaction import Transaction, canonical_json

GENESIS_PREV_HASH = "0" * 64


def compute_transactions_merkle_root(transactions: Sequence[Transaction]) -> str:
    """Compute the hex Merkle root over a sequence of ``Transaction`` objects."""
    return merkle_root_hex([tx.tx_hash() for tx in transactions])


def meets_difficulty(digest: bytes, difficulty: int) -> bool:
    """Return True if ``digest`` (32 bytes) has at least ``difficulty`` leading zero bits."""
    if not isinstance(difficulty, int) or isinstance(difficulty, bool):
        raise ValueError("difficulty must be an integer")
    if not (0 <= difficulty <= 256):
        raise ValueError("difficulty must be in [0, 256]")
    if len(digest) != 32:
        raise ValueError("digest must be 32 bytes")
    if difficulty == 0:
        return True
    return int.from_bytes(digest, "big") < (1 << (256 - difficulty))


@dataclass
class Block:
    """A single block in the chain.

    Note:
        ``pow_nonce`` is the proof-of-work mining nonce and is deliberately
        named differently from ``Transaction.tx_nonce`` (per-account replay
        protection counter).
    """

    index: int
    prev_hash: str
    merkle_root: str
    timestamp: int
    difficulty: int
    pow_nonce: int
    transactions: list[Transaction]

    def header_dict(self) -> dict[str, Any]:
        """Return the block header fields hashed for proof of work."""
        return {
            "index": self.index,
            "prev_hash": self.prev_hash,
            "merkle_root": self.merkle_root,
            "timestamp": self.timestamp,
            "difficulty": self.difficulty,
            "pow_nonce": self.pow_nonce,
        }

    def header_bytes(self) -> bytes:
        """Return the canonical UTF-8 JSON bytes of the block header."""
        return canonical_json(self.header_dict())

    def block_hash(self) -> bytes:
        """Return the 32-byte SHA-256 hash of this block's header."""
        return hashlib.sha256(self.header_bytes()).digest()

    def block_hash_hex(self) -> str:
        """Return the lowercase hex SHA-256 hash of this block's header."""
        return self.block_hash().hex()

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dict for the full block."""
        data = self.header_dict()
        data["transactions"] = [tx.to_dict(include_signature=True) for tx in self.transactions]
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Block:
        """Reconstruct a ``Block`` from a dictionary, validating its schema."""
        required_keys = {
            "index",
            "prev_hash",
            "merkle_root",
            "timestamp",
            "difficulty",
            "pow_nonce",
            "transactions",
        }
        if not isinstance(data, dict) or set(data.keys()) != required_keys:
            raise ValueError("Invalid block dictionary keys")
        for key in ("index", "timestamp", "difficulty", "pow_nonce"):
            val = data[key]
            if not isinstance(val, int) or isinstance(val, bool):
                raise ValueError(f"{key} must be an integer")
        if not (isinstance(data["prev_hash"], str) and isinstance(data["merkle_root"], str)):
            raise ValueError("prev_hash and merkle_root must be strings")
        if not isinstance(data["transactions"], list):
            raise ValueError("transactions must be a list")

        txs = [Transaction.from_dict(item) for item in data["transactions"]]
        return cls(
            index=data["index"],
            prev_hash=data["prev_hash"],
            merkle_root=data["merkle_root"],
            timestamp=data["timestamp"],
            difficulty=data["difficulty"],
            pow_nonce=data["pow_nonce"],
            transactions=txs,
        )


def mine_block(block: Block, difficulty: Optional[int] = None) -> Block:
    """Search for a ``pow_nonce`` such that ``SHA-256(header)`` meets ``difficulty``.

    ``difficulty`` specifies the minimum number of leading zero bits in the
    32-byte block header digest.
    """
    target_diff = block.difficulty if difficulty is None else difficulty
    if not (0 <= target_diff <= 256):
        raise ValueError("difficulty must be in [0, 256]")

    block.difficulty = target_diff
    nonce = 0
    while True:
        block.pow_nonce = nonce
        if meets_difficulty(block.block_hash(), target_diff):
            return block
        nonce += 1
