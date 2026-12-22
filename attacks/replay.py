"""Transaction replay attack demo (account nonce disabled vs. enabled).

Without per-account transaction nonces, anyone observing a validly signed
transaction can rebroadcast it verbatim to drain the sender's balance
repeatedly. Part 5 tracks ``next_nonce`` in ``WorldState`` so replayed
transactions fail validation.

Run standalone from the repository root:
    python -m attacks.replay
"""

from __future__ import annotations

from blockchain.block import Block, compute_transactions_merkle_root, mine_block
from blockchain.chain import Blockchain
from blockchain.transaction import Transaction, encode_ecdsa_pubkey, sign_transaction
from crypto import ecdsa


def run_demo() -> dict[str, object]:
    """Show replay succeeding without nonce checks and failing with them."""
    print("=== Transaction Replay Attack Demo ===")

    alice_priv, alice_pub_pt = ecdsa.generate_keypair()
    alice_pub = encode_ecdsa_pubkey(alice_pub_pt)
    _, bob_pub_pt = ecdsa.generate_keypair()
    bob_pub = encode_ecdsa_pubkey(bob_pub_pt)

    tx1 = sign_transaction(
        Transaction(alice_pub, bob_pub, amount=30, tx_nonce=0, timestamp=1_700_000_200, scheme="ecdsa"),
        alice_priv,
    )

    # 1. Nonce check DISABLED -> exact same signed tx1 succeeds twice!
    vuln_chain = Blockchain(difficulty=4, initial_balances={alice_pub: 100, bob_pub: 0})
    assert vuln_chain.submit_transaction(tx1, check_nonce=False)
    vuln_chain.mine_pending_transactions(timestamp=1_700_000_201, check_nonce=False)
    replay_accepted_no_nonce = vuln_chain.submit_transaction(tx1, check_nonce=False)
    vuln_chain.mine_pending_transactions(timestamp=1_700_000_202, check_nonce=False)
    vuln_valid = vuln_chain.validate_chain(check_nonce=False)
    vuln_alice_bal = vuln_chain.state.get(alice_pub).balance
    vuln_bob_bal = vuln_chain.state.get(bob_pub).balance

    print(
        f"[check_nonce=False] replay accepted={replay_accepted_no_nonce}, "
        f"chain_valid={vuln_valid}, Alice={vuln_alice_bal} (drained twice!), Bob={vuln_bob_bal}"
    )

    # 2. Nonce check ENABLED (Part 5 default) -> replay is rejected!
    safe_chain = Blockchain(difficulty=4, initial_balances={alice_pub: 100, bob_pub: 0})
    assert safe_chain.submit_transaction(tx1, check_nonce=True)
    safe_chain.mine_pending_transactions(timestamp=1_700_000_201, check_nonce=True)
    replay_accepted_with_nonce = safe_chain.submit_transaction(tx1, check_nonce=True)

    # Even if an attacker mines the replayed tx1 into a block directly, validation rejects it
    replay_block = Block(
        index=len(safe_chain.blocks),
        prev_hash=safe_chain.blocks[-1].block_hash_hex(),
        merkle_root=compute_transactions_merkle_root([tx1]),
        timestamp=1_700_000_202,
        difficulty=safe_chain.difficulty,
        pow_nonce=0,
        transactions=[tx1],
    )
    mine_block(replay_block, safe_chain.difficulty)
    safe_chain.blocks.append(replay_block)
    safe_valid_after_forced_replay = safe_chain.validate_chain(check_nonce=True)

    print(
        f"[check_nonce=True ] replay accepted={replay_accepted_with_nonce}, "
        f"chain_valid_after_forced_block={safe_valid_after_forced_replay}"
    )
    assert replay_accepted_no_nonce and vuln_valid and vuln_alice_bal == 40 and vuln_bob_bal == 60
    assert (not replay_accepted_with_nonce) and (not safe_valid_after_forced_replay)
    print("RESULT: SUCCESS — replay succeeds without nonce checks and is blocked with them.")

    return {
        "replay_accepted_no_nonce": replay_accepted_no_nonce,
        "vuln_valid": vuln_valid,
        "vuln_alice_bal": vuln_alice_bal,
        "replay_accepted_with_nonce": replay_accepted_with_nonce,
        "safe_valid_after_forced_replay": safe_valid_after_forced_replay,
    }


if __name__ == "__main__":
    run_demo()
