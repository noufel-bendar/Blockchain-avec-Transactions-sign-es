"""Blockchain container with mempool, mining, canonical serialization, and validation."""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Mapping, Optional

from blockchain.block import (
    GENESIS_PREV_HASH,
    Block,
    compute_transactions_merkle_root,
    meets_difficulty,
    mine_block,
)
from blockchain.state import WorldState
from blockchain.transaction import (
    DEFAULT_CHAIN_ID,
    Transaction,
    canonical_json,
    verify_transaction,
)


def genesis_prev_hash(initial_balances: Mapping[str, int]) -> str:
    """Compute Block #0's ``prev_hash`` commitment to ``initial_balances``.

    Returns ``"0" * 64`` when ``initial_balances`` is empty, or
    ``SHA-256(canonical_json(initial_balances))`` otherwise so that any
    tampering with genesis balances invalidates the entire chain.
    """
    if not initial_balances:
        return GENESIS_PREV_HASH
    return hashlib.sha256(canonical_json(dict(initial_balances))).hexdigest()


class Blockchain:
    """Minimal account-based PoW blockchain supporting both ECDSA and EdDSA."""

    def __init__(
        self,
        difficulty: int = 8,
        initial_balances: Optional[Mapping[str, int]] = None,
        *,
        create_genesis: bool = True,
        genesis_timestamp: int = 0,
        enforce_low_s: bool = True,
        chain_id: int = DEFAULT_CHAIN_ID,
        expected_genesis_hash: Optional[str] = None,
    ) -> None:
        if not isinstance(difficulty, int) or isinstance(difficulty, bool) or not (0 <= difficulty <= 256):
            raise ValueError("difficulty must be an integer in [0, 256]")
        if not isinstance(chain_id, int) or isinstance(chain_id, bool) or chain_id <= 0:
            raise ValueError("chain_id must be a positive integer")

        self.difficulty = difficulty
        self.enforce_low_s = enforce_low_s
        self.chain_id = chain_id
        self.expected_genesis_hash: Optional[str] = expected_genesis_hash
        self.initial_balances: dict[str, int] = dict(initial_balances or {})
        self.state = WorldState(self.initial_balances)
        self.blocks: list[Block] = []
        self.mempool: list[Transaction] = []

        if create_genesis:
            genesis = Block(
                index=0,
                prev_hash=genesis_prev_hash(self.initial_balances),
                merkle_root=compute_transactions_merkle_root([]),
                timestamp=genesis_timestamp,
                difficulty=self.difficulty,
                pow_nonce=0,
                transactions=[],
            )
            mine_block(genesis, self.difficulty)
            self.blocks.append(genesis)
            if self.expected_genesis_hash is None:
                self.expected_genesis_hash = genesis.block_hash_hex()

    def _pending_state(self) -> WorldState:
        """Compute the speculative state after applying current mempool txs."""
        pending = self.state.copy()
        for tx in self.mempool:
            ok, _ = pending.apply_transaction(
                tx, verify_sig=False, expected_chain_id=self.chain_id
            )
            if not ok:
                break
        return pending

    def submit_transaction(
        self,
        tx: Transaction,
        *,
        check_nonce: bool = True,
        enforce_low_s: Optional[bool] = None,
    ) -> bool:
        """Validate ``tx`` against the current state + mempool and enqueue it.

        Returns ``True`` if accepted into the mempool, ``False`` otherwise.
        """
        use_low_s = self.enforce_low_s if enforce_low_s is None else enforce_low_s
        if not verify_transaction(
            tx,
            enforce_low_s=use_low_s,
            expected_chain_id=self.chain_id,
        ):
            return False

        # Reject duplicate payloads already in mempool
        tx_id = tx.tx_hash()
        if any(existing.tx_hash() == tx_id for existing in self.mempool):
            return False

        pending = self._pending_state()
        ok, _ = pending.apply_transaction(
            tx,
            verify_sig=False,
            check_nonce=check_nonce,
            enforce_low_s=use_low_s,
            expected_chain_id=self.chain_id,
        )
        if not ok:
            return False

        self.mempool.append(tx)
        return True

    def mine_pending_transactions(
        self,
        timestamp: Optional[int] = None,
        *,
        check_nonce: bool = True,
        enforce_low_s: Optional[bool] = None,
    ) -> Block:
        """Bundle mempool transactions into a new block, mine it, and apply state."""
        use_low_s = self.enforce_low_s if enforce_low_s is None else enforce_low_s
        txs = list(self.mempool)
        prev_hash = self.blocks[-1].block_hash_hex() if self.blocks else GENESIS_PREV_HASH
        ts = int(time.time()) if timestamp is None else timestamp

        block = Block(
            index=len(self.blocks),
            prev_hash=prev_hash,
            merkle_root=compute_transactions_merkle_root(txs),
            timestamp=ts,
            difficulty=self.difficulty,
            pow_nonce=0,
            transactions=txs,
        )
        mine_block(block, self.difficulty)

        # Apply transactions to committed world state
        for tx in txs:
            ok, reason = self.state.apply_transaction(
                tx,
                verify_sig=True,
                check_nonce=check_nonce,
                enforce_low_s=use_low_s,
                expected_chain_id=self.chain_id,
            )
            if not ok:
                raise ValueError(f"Failed to apply mined transaction: {reason}")

        self.blocks.append(block)
        self.mempool.clear()
        return block

    def validate_chain(
        self,
        *,
        check_nonce: bool = True,
        enforce_low_s: Optional[bool] = None,
        expected_genesis_hash: Optional[str] = None,
    ) -> bool:
        """Validate every block, link, PoW target, Merkle root, signature, and state transition.

        Replays all blocks from ``initial_balances`` and verifies:
          1. Non-empty chain with contiguous block indices starting at 0.
          2. Exact ``prev_hash`` link (genesis uses ``genesis_prev_hash(initial_balances)``).
          3. Block #0 header hash matches the trusted ``expected_genesis_hash``.
          4. Block difficulty matches ``self.difficulty`` and header hash meets PoW target.
          5. Stored ``merkle_root`` equals the recomputed Merkle root of ``block.transactions``.
          6. Every transaction matches ``self.chain_id`` and passes ``verify_transaction()``.
          7. No overspend and strictly matching per-account ``tx_nonce`` (no replay/out-of-order).
        """
        if not self.blocks:
            return False

        use_low_s = self.enforce_low_s if enforce_low_s is None else enforce_low_s
        trusted_genesis = (
            self.expected_genesis_hash
            if expected_genesis_hash is None
            else expected_genesis_hash
        )
        try:
            replay_state = WorldState(self.initial_balances)
        except ValueError:
            return False

        for expected_index, block in enumerate(self.blocks):
            if not isinstance(block, Block):
                return False
            if block.index != expected_index:
                return False

            expected_prev = (
                genesis_prev_hash(self.initial_balances)
                if expected_index == 0
                else self.blocks[expected_index - 1].block_hash_hex()
            )
            if block.prev_hash != expected_prev:
                return False

            if block.difficulty != self.difficulty:
                return False
            try:
                block_hash_bytes = block.block_hash()
                if not meets_difficulty(block_hash_bytes, block.difficulty):
                    return False
                if expected_index == 0 and trusted_genesis is not None:
                    if block_hash_bytes.hex() != trusted_genesis:
                        return False
                recomputed_root = compute_transactions_merkle_root(block.transactions)
            except (TypeError, ValueError):
                return False

            if block.merkle_root != recomputed_root:
                return False

            for tx in block.transactions:
                ok, _ = replay_state.apply_transaction(
                    tx,
                    verify_sig=True,
                    check_nonce=check_nonce,
                    enforce_low_s=use_low_s,
                    expected_chain_id=self.chain_id,
                )
                if not ok:
                    return False

        return True

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dict for the entire chain."""
        return {
            "chain_id": self.chain_id,
            "difficulty": self.difficulty,
            "initial_balances": self.initial_balances,
            "blocks": [block.to_dict() for block in self.blocks],
        }

    def serialize(self) -> bytes:
        """Return the canonical UTF-8 JSON representation of the entire chain."""
        return canonical_json(self.to_dict())

    @classmethod
    def deserialize(
        cls,
        data: bytes,
        *,
        expected_genesis_hash: str,
        expected_difficulty: int,
        expected_chain_id: Optional[int] = None,
    ) -> Blockchain:
        """Reconstruct a ``Blockchain`` from canonical UTF-8 JSON bytes.

        The caller **must** supply a trusted ``expected_genesis_hash`` (Block #0
        header hash) and ``expected_difficulty`` so that rewriting
        ``initial_balances`` or lowering ``difficulty`` and re-mining is
        rejected immediately.

        Raises ``ValueError`` (or ``json.JSONDecodeError`` / ``UnicodeDecodeError``)
        if the serialized data is malformed or does not match the caller's
        trusted genesis hash / difficulty / chain_id.
        """
        if not isinstance(expected_genesis_hash, str) or len(expected_genesis_hash) != 64:
            raise ValueError("expected_genesis_hash must be a 64-char hex string")
        if (
            not isinstance(expected_difficulty, int)
            or isinstance(expected_difficulty, bool)
            or not (0 <= expected_difficulty <= 256)
        ):
            raise ValueError("expected_difficulty must be an integer in [0, 256]")

        raw = json.loads(data.decode("utf-8"))
        required_keys = {"chain_id", "difficulty", "initial_balances", "blocks"}
        if not isinstance(raw, dict) or set(raw.keys()) != required_keys:
            raise ValueError("Invalid chain dictionary keys")
        if raw["difficulty"] != expected_difficulty:
            raise ValueError(
                f"Untrusted difficulty: expected {expected_difficulty}, got {raw['difficulty']}"
            )
        if expected_chain_id is not None and raw["chain_id"] != expected_chain_id:
            raise ValueError(
                f"Untrusted chain_id: expected {expected_chain_id}, got {raw['chain_id']}"
            )

        chain = cls(
            difficulty=raw["difficulty"],
            initial_balances=raw["initial_balances"],
            create_genesis=False,
            chain_id=raw["chain_id"],
            expected_genesis_hash=expected_genesis_hash,
        )
        if not isinstance(raw["blocks"], list) or not raw["blocks"]:
            raise ValueError("blocks must be a non-empty list")

        chain.blocks = [Block.from_dict(item) for item in raw["blocks"]]
        if chain.blocks[0].difficulty != expected_difficulty:
            raise ValueError("Genesis block difficulty does not match expected_difficulty")
        if chain.blocks[0].block_hash_hex() != expected_genesis_hash:
            raise ValueError("Genesis block hash does not match expected_genesis_hash")

        replay = WorldState(chain.initial_balances)
        for block in chain.blocks:
            for tx in block.transactions:
                replay.apply_transaction(
                    tx, verify_sig=False, expected_chain_id=chain.chain_id
                )
        chain.state = replay
        return chain
