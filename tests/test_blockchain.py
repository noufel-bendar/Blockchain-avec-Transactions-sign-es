"""End-to-end tests for the dual-scheme (ECDSA + EdDSA) blockchain."""

from __future__ import annotations

import hashlib
import json

import pytest

from blockchain.block import (
    Block,
    compute_transactions_merkle_root,
    meets_difficulty,
    mine_block,
)
from blockchain.chain import Blockchain
from blockchain.merkle import EMPTY_MERKLE_ROOT, build_merkle_tree, merkle_root
from blockchain.transaction import (
    DEFAULT_CHAIN_ID,
    Transaction,
    decode_ecdsa_signature,
    encode_ecdsa_pubkey,
    sign_transaction,
    verify_transaction,
)
from crypto import ecdsa, eddsa
from crypto.weierstrass import ORDER as SECP256K1_ORDER


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _make_accounts() -> dict[str, tuple[int | bytes, str, str]]:
    """Create deterministic-friendly ECDSA and EdDSA test accounts."""
    a_priv, a_pub_pt = ecdsa.generate_keypair()
    b_seed, b_pub_bytes = eddsa.generate_keypair()
    c_priv, c_pub_pt = ecdsa.generate_keypair()
    return {
        "alice": (a_priv, encode_ecdsa_pubkey(a_pub_pt), "ecdsa"),
        "bob": (b_seed, b_pub_bytes.hex(), "eddsa"),
        "carol": (c_priv, encode_ecdsa_pubkey(c_pub_pt), "ecdsa"),
    }


def _build_valid_chain(difficulty: int = 4) -> tuple[Blockchain, dict[str, tuple[int | bytes, str, str]], Transaction, Transaction]:
    accts = _make_accounts()
    a_priv, a_pub, _ = accts["alice"]
    b_seed, b_pub, _ = accts["bob"]
    _, c_pub, _ = accts["carol"]

    chain = Blockchain(
        difficulty=difficulty,
        initial_balances={a_pub: 100, b_pub: 50, c_pub: 0},
        genesis_timestamp=1000,
    )
    tx1 = sign_transaction(
        Transaction(a_pub, b_pub, amount=30, tx_nonce=0, timestamp=1001, scheme="ecdsa"),
        a_priv,
    )
    tx2 = sign_transaction(
        Transaction(b_pub, c_pub, amount=20, tx_nonce=0, timestamp=1002, scheme="eddsa"),
        b_seed,
    )
    assert chain.submit_transaction(tx1)
    assert chain.submit_transaction(tx2)
    chain.mine_pending_transactions(timestamp=1003)
    return chain, accts, tx1, tx2


# ---------------------------------------------------------------------------
# 1. Merkle tree tests (explicit by-hand derivations)
# ---------------------------------------------------------------------------


def test_merkle_root_small_leaf_sets_hand_computed() -> None:
    # 0 leaves: empty root = SHA-256(b"")
    assert merkle_root([]) == EMPTY_MERKLE_ROOT

    h0 = _sha256(b"tx0")
    h1 = _sha256(b"tx1")
    h2 = _sha256(b"tx2")
    h3 = _sha256(b"tx3")
    h4 = _sha256(b"tx4")

    # 1 leaf: root([h0]) = h0
    assert merkle_root([h0]) == h0

    # 2 leaves: root([h0, h1]) = H(h0 || h1)
    h01 = _sha256(h0 + h1)
    assert merkle_root([h0, h1]) == h01

    # 3 leaves (odd): duplicate h2 -> pairs (h0, h1), (h2, h2)
    # root = H(H(h0 || h1) || H(h2 || h2))
    h22 = _sha256(h2 + h2)
    expected_3 = _sha256(h01 + h22)
    assert merkle_root([h0, h1, h2]) == expected_3
    assert len(build_merkle_tree([h0, h1, h2])) == 3

    # 4 leaves: pairs (h0, h1), (h2, h3)
    # root = H(H(h0 || h1) || H(h2 || h3))
    h23 = _sha256(h2 + h3)
    expected_4 = _sha256(h01 + h23)
    assert merkle_root([h0, h1, h2, h3]) == expected_4

    # 5 leaves (odd): level 1 = [H(h0||h1), H(h2||h3), H(h4||h4)] (odd -> duplicate H(h4||h4))
    # level 2 = [H(h01 || h23), H(h44 || h44)]
    # root    = H(H(h01 || h23) || H(h44 || h44))
    h44 = _sha256(h4 + h4)
    h44_44 = _sha256(h44 + h44)
    expected_5 = _sha256(expected_4 + h44_44)
    assert merkle_root([h0, h1, h2, h3, h4]) == expected_5


def test_merkle_root_changes_when_any_leaf_changes() -> None:
    leaves = [_sha256(f"tx{i}".encode()) for i in range(5)]
    original = merkle_root(leaves)
    for idx in range(len(leaves)):
        modified = list(leaves)
        modified[idx] = _sha256(f"tx{idx}-tampered".encode())
        assert merkle_root(modified) != original


# ---------------------------------------------------------------------------
# 2. Proof-of-work & canonical serialization
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("difficulty", [0, 1, 4, 8, 12])
def test_mined_block_satisfies_difficulty(difficulty: int) -> None:
    block = Block(
        index=0,
        prev_hash="0" * 64,
        merkle_root=compute_transactions_merkle_root([]),
        timestamp=123456,
        difficulty=difficulty,
        pow_nonce=0,
        transactions=[],
    )
    mine_block(block, difficulty)
    digest = block.block_hash()
    assert meets_difficulty(digest, difficulty)
    if difficulty > 0:
        assert int.from_bytes(digest, "big") < (1 << (256 - difficulty))


def test_canonical_signing_payload_is_deterministic() -> None:
    tx = Transaction("aa" * 32, "bb" * 32, amount=7, tx_nonce=0, timestamp=42, scheme="eddsa")
    expected = (
        f'{{"amount":7,"chain_id":{DEFAULT_CHAIN_ID},"recipient":"{"bb" * 32}","scheme":"eddsa",'
        f'"sender":"{"aa" * 32}","timestamp":42,"tx_nonce":0}}'
    ).encode("utf-8")
    assert tx.signing_payload() == expected
    assert tx.serialize(include_signature=False) == expected


def test_sign_transaction_enforces_low_s_and_chain_default() -> None:
    a_priv, a_pub_pt = ecdsa.generate_keypair()
    a_pub = encode_ecdsa_pubkey(a_pub_pt)
    _, b_pub_pt = ecdsa.generate_keypair()
    b_pub = encode_ecdsa_pubkey(b_pub_pt)

    chain = Blockchain(difficulty=4, initial_balances={a_pub: 100})
    assert chain.enforce_low_s is True

    for i in range(10):
        tx = sign_transaction(
            Transaction(a_pub, b_pub, amount=1, tx_nonce=i, timestamp=2000 + i, scheme="ecdsa"),
            a_priv,
        )
        assert tx.signature is not None
        _, s = decode_ecdsa_signature(tx.signature)
        assert 1 <= s <= SECP256K1_ORDER // 2


def test_reject_wrong_chain_id() -> None:
    chain, accts, _, _ = _build_valid_chain(difficulty=4)
    a_priv, a_pub, _ = accts["alice"]
    _, c_pub, _ = accts["carol"]

    foreign_tx = sign_transaction(
        Transaction(
            a_pub,
            c_pub,
            amount=5,
            tx_nonce=1,
            timestamp=1050,
            scheme="ecdsa",
            chain_id=chain.chain_id + 99,
        ),
        a_priv,
    )
    assert verify_transaction(foreign_tx)
    assert not verify_transaction(foreign_tx, expected_chain_id=chain.chain_id)
    assert not chain.submit_transaction(foreign_tx)

    bad_block = Block(
        index=len(chain.blocks),
        prev_hash=chain.blocks[-1].block_hash_hex(),
        merkle_root=compute_transactions_merkle_root([foreign_tx]),
        timestamp=1051,
        difficulty=chain.difficulty,
        pow_nonce=0,
        transactions=[foreign_tx],
    )
    mine_block(bad_block, chain.difficulty)
    chain.blocks.append(bad_block)
    assert not chain.validate_chain()


def test_deserialize_rejects_rewritten_genesis_balances_or_difficulty() -> None:
    chain, accts, _, _ = _build_valid_chain(difficulty=4)
    _, a_pub, _ = accts["alice"]
    trusted_genesis = chain.blocks[0].block_hash_hex()
    trusted_diff = chain.difficulty

    # 1. Rewrite initial_balances and re-mine Block 0 + Block 1
    from blockchain.chain import genesis_prev_hash

    forged_balances = dict(chain.initial_balances)
    forged_balances[a_pub] = 999_999
    forged_chain = Blockchain(
        difficulty=trusted_diff,
        initial_balances=forged_balances,
        create_genesis=False,
        chain_id=chain.chain_id,
    )
    b0 = Block(
        index=0,
        prev_hash=genesis_prev_hash(forged_balances),
        merkle_root=chain.blocks[0].merkle_root,
        timestamp=chain.blocks[0].timestamp,
        difficulty=trusted_diff,
        pow_nonce=0,
        transactions=[],
    )
    mine_block(b0, trusted_diff)
    b1 = Block(
        index=1,
        prev_hash=b0.block_hash_hex(),
        merkle_root=chain.blocks[1].merkle_root,
        timestamp=chain.blocks[1].timestamp,
        difficulty=trusted_diff,
        pow_nonce=0,
        transactions=list(chain.blocks[1].transactions),
    )
    mine_block(b1, trusted_diff)
    forged_chain.blocks = [b0, b1]

    with pytest.raises(ValueError):
        Blockchain.deserialize(
            forged_chain.serialize(),
            expected_genesis_hash=trusted_genesis,
            expected_difficulty=trusted_diff,
        )
    # Also rejected by validate_chain() when checked against the trusted genesis hash
    assert not forged_chain.validate_chain(expected_genesis_hash=trusted_genesis)

    # 2. Rewrite difficulty = 0 and re-mine
    zero_diff_chain = Blockchain(
        difficulty=0,
        initial_balances=chain.initial_balances,
        genesis_timestamp=chain.blocks[0].timestamp,
        chain_id=chain.chain_id,
    )
    z1 = Block(
        index=1,
        prev_hash=zero_diff_chain.blocks[0].block_hash_hex(),
        merkle_root=chain.blocks[1].merkle_root,
        timestamp=chain.blocks[1].timestamp,
        difficulty=0,
        pow_nonce=0,
        transactions=list(chain.blocks[1].transactions),
    )
    mine_block(z1, 0)
    zero_diff_chain.blocks.append(z1)

    with pytest.raises(ValueError):
        Blockchain.deserialize(
            zero_diff_chain.serialize(),
            expected_genesis_hash=trusted_genesis,
            expected_difficulty=trusted_diff,
        )
    assert not zero_diff_chain.validate_chain(expected_genesis_hash=trusted_genesis)


# ---------------------------------------------------------------------------
# 3. Positive end-to-end mixed-scheme chain test
# ---------------------------------------------------------------------------


def test_mixed_ecdsa_and_eddsa_chain_validates_and_updates_state() -> None:
    chain, accts, _, _ = _build_valid_chain(difficulty=6)
    _, a_pub, _ = accts["alice"]
    _, b_pub, _ = accts["bob"]
    _, c_pub, _ = accts["carol"]

    assert chain.validate_chain()
    assert len(chain.blocks) == 2
    assert chain.state.get(a_pub).balance == 70
    assert chain.state.get(a_pub).next_nonce == 1
    assert chain.state.get(b_pub).balance == 60  # 50 + 30 - 20
    assert chain.state.get(b_pub).next_nonce == 1
    assert chain.state.get(c_pub).balance == 20
    assert chain.state.get(c_pub).next_nonce == 0


# ---------------------------------------------------------------------------
# 4. Negative tests (each must make validate_chain() return False)
# ---------------------------------------------------------------------------


def test_negative_modified_amount_in_mined_block() -> None:
    chain, _, tx1, tx2 = _build_valid_chain()
    tampered_tx1 = Transaction(
        sender=tx1.sender,
        recipient=tx1.recipient,
        amount=tx1.amount + 1,
        tx_nonce=tx1.tx_nonce,
        timestamp=tx1.timestamp,
        scheme=tx1.scheme,
        signature=tx1.signature,
    )
    chain.blocks[1].transactions = [tampered_tx1, tx2]
    assert not chain.validate_chain()


def test_negative_tampered_prev_hash() -> None:
    chain, _, _, _ = _build_valid_chain()
    bad_prev = ("0" if chain.blocks[1].prev_hash[0] != "0" else "1") + chain.blocks[1].prev_hash[1:]
    chain.blocks[1].prev_hash = bad_prev
    assert not chain.validate_chain()


def test_negative_forged_signature_ecdsa_and_eddsa() -> None:
    for scheme_target in (0, 1):  # 0 = ECDSA tx1, 1 = EdDSA tx2
        chain, _, tx1, tx2 = _build_valid_chain()
        txs = [tx1, tx2]
        orig = txs[scheme_target]
        assert orig.signature is not None
        sig_bytes = bytearray(bytes.fromhex(orig.signature))
        sig_bytes[0] ^= 0xFF
        forged = Transaction(
            sender=orig.sender,
            recipient=orig.recipient,
            amount=orig.amount,
            tx_nonce=orig.tx_nonce,
            timestamp=orig.timestamp,
            scheme=orig.scheme,
            signature=sig_bytes.hex(),
        )
        assert not verify_transaction(forged)
        txs[scheme_target] = forged
        chain.blocks[1].transactions = txs
        chain.blocks[1].merkle_root = compute_transactions_merkle_root(txs)
        mine_block(chain.blocks[1], chain.difficulty)
        assert not chain.validate_chain()


def test_negative_mismatched_declared_scheme() -> None:
    chain, _, tx1, tx2 = _build_valid_chain()
    # tx1 was signed with ECDSA, declare it as EdDSA
    wrong_scheme_tx = Transaction(
        sender=tx1.sender,
        recipient=tx1.recipient,
        amount=tx1.amount,
        tx_nonce=tx1.tx_nonce,
        timestamp=tx1.timestamp,
        scheme="eddsa",
        signature=tx1.signature,
    )
    assert not verify_transaction(wrong_scheme_tx)
    chain.blocks[1].transactions = [wrong_scheme_tx, tx2]
    chain.blocks[1].merkle_root = compute_transactions_merkle_root(chain.blocks[1].transactions)
    mine_block(chain.blocks[1], chain.difficulty)
    assert not chain.validate_chain()


def test_negative_overspend_beyond_balance() -> None:
    chain, accts, _, _ = _build_valid_chain()
    a_priv, a_pub, _ = accts["alice"]
    _, c_pub, _ = accts["carol"]

    # Alice only has 70 left after block 1
    overspend_tx = sign_transaction(
        Transaction(a_pub, c_pub, amount=71, tx_nonce=1, timestamp=1010, scheme="ecdsa"),
        a_priv,
    )
    assert verify_transaction(overspend_tx)  # cryptographically valid
    assert not chain.submit_transaction(overspend_tx)  # rejected by mempool

    # Even if forcefully mined into a block, validate_chain() MUST return False
    bad_block = Block(
        index=len(chain.blocks),
        prev_hash=chain.blocks[-1].block_hash_hex(),
        merkle_root=compute_transactions_merkle_root([overspend_tx]),
        timestamp=1011,
        difficulty=chain.difficulty,
        pow_nonce=0,
        transactions=[overspend_tx],
    )
    mine_block(bad_block, chain.difficulty)
    chain.blocks.append(bad_block)
    assert not chain.validate_chain()


def test_negative_replayed_transaction() -> None:
    chain, _, tx1, _ = _build_valid_chain()
    # Submitting the exact same signed tx1 again must be rejected by mempool
    assert not chain.submit_transaction(tx1)

    # Even if forcefully mined into block 2, validate_chain() MUST return False
    replay_block = Block(
        index=len(chain.blocks),
        prev_hash=chain.blocks[-1].block_hash_hex(),
        merkle_root=compute_transactions_merkle_root([tx1]),
        timestamp=1020,
        difficulty=chain.difficulty,
        pow_nonce=0,
        transactions=[tx1],
    )
    mine_block(replay_block, chain.difficulty)
    chain.blocks.append(replay_block)
    assert not chain.validate_chain()


def test_negative_out_of_order_nonce() -> None:
    chain, accts, _, _ = _build_valid_chain()
    a_priv, a_pub, _ = accts["alice"]
    _, c_pub, _ = accts["carol"]

    # Expected next_nonce for Alice is 1; submit 2 instead
    skipped_tx = sign_transaction(
        Transaction(a_pub, c_pub, amount=5, tx_nonce=2, timestamp=1015, scheme="ecdsa"),
        a_priv,
    )
    assert not chain.submit_transaction(skipped_tx)
    bad_block = Block(
        index=len(chain.blocks),
        prev_hash=chain.blocks[-1].block_hash_hex(),
        merkle_root=compute_transactions_merkle_root([skipped_tx]),
        timestamp=1016,
        difficulty=chain.difficulty,
        pow_nonce=0,
        transactions=[skipped_tx],
    )
    mine_block(bad_block, chain.difficulty)
    chain.blocks.append(bad_block)
    assert not chain.validate_chain()


def test_negative_insufficient_pow_and_bad_merkle_root() -> None:
    chain, _, _, _ = _build_valid_chain(difficulty=8)
    original_nonce = chain.blocks[1].pow_nonce
    # Find a nonce that violates PoW
    for candidate in range(original_nonce + 1, original_nonce + 1000):
        chain.blocks[1].pow_nonce = candidate
        if not meets_difficulty(chain.blocks[1].block_hash(), chain.difficulty):
            break
    assert not chain.validate_chain()

    # Restore nonce, corrupt Merkle root instead
    chain.blocks[1].pow_nonce = original_nonce
    assert chain.validate_chain()
    chain.blocks[1].merkle_root = "f" * 64
    assert not chain.validate_chain()


# ---------------------------------------------------------------------------
# 5. Generic "tamper anywhere" test across every byte of serialized chain
# ---------------------------------------------------------------------------


def test_tamper_anywhere_in_serialized_chain() -> None:
    chain, _, _, _ = _build_valid_chain(difficulty=8)
    serialized = chain.serialize()
    trusted_genesis = chain.blocks[0].block_hash_hex()
    trusted_diff = chain.difficulty
    round_tripped = Blockchain.deserialize(
        serialized,
        expected_genesis_hash=trusted_genesis,
        expected_difficulty=trusted_diff,
    )
    assert round_tripped.validate_chain()

    rejected_by_validate = 0
    rejected_by_parse = 0
    alternate_valid_tip_pow = 0

    orig_tip_nonce = chain.blocks[-1].pow_nonce

    for i in range(len(serialized)):
        tampered = bytearray(serialized)
        tampered[i] ^= 0x01
        try:
            candidate = Blockchain.deserialize(
                bytes(tampered),
                expected_genesis_hash=trusted_genesis,
                expected_difficulty=trusted_diff,
            )
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            rejected_by_parse += 1
            continue

        if candidate.validate_chain():
            # The ONLY legitimate way a 1-byte flip in a valid chain can still
            # validate is accidentally landing on another valid PoW nonce for the
            # tip block (since no subsequent block references the tip's hash).
            assert candidate.blocks[-1].pow_nonce != orig_tip_nonce, (
                f"Tampered byte at index {i} unexpectedly validated!"
            )
            assert meets_difficulty(candidate.blocks[-1].block_hash(), candidate.difficulty)
            alternate_valid_tip_pow += 1
        else:
            rejected_by_validate += 1

    # Confirm every non-tip-PoW byte flip was rejected and payload flips hit validate_chain()
    assert rejected_by_validate + rejected_by_parse + alternate_valid_tip_pow == len(serialized)
    assert rejected_by_validate > 0
