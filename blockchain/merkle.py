"""Binary SHA-256 Merkle tree builder and root computation.

Odd-leaf convention (Bitcoin-style duplication):
- Empty leaf list ``[]``: root is ``SHA-256(b"")``.
- Single leaf ``[h0]``: root is ``h0`` itself (no extra hashing).
- Any level with ``len(level) > 1`` and odd length: the last hash is duplicated
  so that ``[h0, h1, h2]`` pairs ``(h0, h1)`` and ``(h2, h2)``, yielding
  ``SHA-256(SHA-256(h0 || h1) || SHA-256(h2 || h2))``.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

EMPTY_MERKLE_ROOT = hashlib.sha256(b"").digest()


def _hash_pair(left: bytes, right: bytes) -> bytes:
    """Compute the parent hash ``SHA-256(left || right)``."""
    return hashlib.sha256(left + right).digest()


def build_merkle_tree(leaves: Sequence[bytes]) -> list[list[bytes]]:
    """Build a full Merkle tree from raw 32-byte transaction hash leaves.

    Returns:
        A list of tree levels from ``levels[0]`` (leaves) up to ``levels[-1]``
        (a single-element list containing the Merkle root).
    """
    if not leaves:
        return [[EMPTY_MERKLE_ROOT]]

    for leaf in leaves:
        if not isinstance(leaf, (bytes, bytearray)) or len(leaf) != 32:
            raise ValueError("Each Merkle leaf must be a 32-byte digest")

    levels: list[list[bytes]] = [[bytes(leaf) for leaf in leaves]]

    while len(levels[-1]) > 1:
        current = levels[-1]
        if len(current) % 2 == 1:
            current = current + [current[-1]]
        next_level = [
            _hash_pair(current[i], current[i + 1])
            for i in range(0, len(current), 2)
        ]
        levels.append(next_level)

    return levels


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """Compute the 32-byte Merkle root from a sequence of 32-byte leaf hashes."""
    return build_merkle_tree(leaves)[-1][0]


def merkle_root_hex(leaves: Sequence[bytes]) -> str:
    """Compute the lowercase hex Merkle root from 32-byte leaf hashes."""
    return merkle_root(leaves).hex()
