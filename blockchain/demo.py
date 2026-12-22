"""Minimal runnable demo: mixed ECDSA + EdDSA transactions on a toy PoW chain.

Run from the repository root:
    python -m blockchain.demo
"""

from __future__ import annotations

from blockchain.chain import Blockchain
from blockchain.transaction import Transaction, encode_ecdsa_pubkey, sign_transaction
from crypto import ecdsa, eddsa


def main() -> None:
    # 1. Create accounts across both signature schemes
    alice_priv, alice_pub_pt = ecdsa.generate_keypair()
    alice_pub = encode_ecdsa_pubkey(alice_pub_pt)

    bob_seed, bob_pub_bytes = eddsa.generate_keypair()
    bob_pub = bob_pub_bytes.hex()

    carol_priv, carol_pub_pt = ecdsa.generate_keypair()
    carol_pub = encode_ecdsa_pubkey(carol_pub_pt)

    labels = {
        alice_pub: "Alice (ECDSA)",
        bob_pub: "Bob   (EdDSA)",
        carol_pub: "Carol (ECDSA)",
    }

    # 2. Initialize chain with genesis balances and PoW difficulty = 10 zero bits
    chain = Blockchain(
        difficulty=10,
        initial_balances={alice_pub: 100, bob_pub: 50, carol_pub: 0},
        genesis_timestamp=1_700_000_000,
    )

    # 3. Submit mixed ECDSA and EdDSA transactions and mine Block 1
    tx1 = sign_transaction(
        Transaction(alice_pub, bob_pub, amount=30, tx_nonce=0, timestamp=1_700_000_010, scheme="ecdsa"),
        alice_priv,
    )
    tx2 = sign_transaction(
        Transaction(bob_pub, carol_pub, amount=20, tx_nonce=0, timestamp=1_700_000_011, scheme="eddsa"),
        bob_seed,
    )
    assert chain.submit_transaction(tx1)
    assert chain.submit_transaction(tx2)
    block1 = chain.mine_pending_transactions(timestamp=1_700_000_012)

    # 4. Submit another round and mine Block 2
    tx3 = sign_transaction(
        Transaction(carol_pub, alice_pub, amount=5, tx_nonce=0, timestamp=1_700_000_020, scheme="ecdsa"),
        carol_priv,
    )
    tx4 = sign_transaction(
        Transaction(bob_pub, alice_pub, amount=10, tx_nonce=1, timestamp=1_700_000_021, scheme="eddsa"),
        bob_seed,
    )
    assert chain.submit_transaction(tx3)
    assert chain.submit_transaction(tx4)
    block2 = chain.mine_pending_transactions(timestamp=1_700_000_022)

    # 5. Validate and print summary
    print(f"Chain valid: {chain.validate_chain()}  (blocks: {len(chain.blocks)}, difficulty: {chain.difficulty} bits)")
    for block in (chain.blocks[0], block1, block2):
        print(
            f"  Block #{block.index}  hash={block.block_hash_hex()[:16]}...  "
            f"pow_nonce={block.pow_nonce}  txs={len(block.transactions)}"
        )
    print("Account states:")
    for pub, (balance, next_nonce) in chain.state.snapshot().items():
        print(f"  {labels[pub]}: balance={balance}, next_nonce={next_nonce}")


if __name__ == "__main__":
    main()
