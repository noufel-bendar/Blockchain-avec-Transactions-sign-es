"""ECDSA signature malleability attack and low-s mitigation demo.

Because ``(-s)^{-1} ≡ -s^{-1} (mod n)``, replacing ``s`` with ``n - s`` maps
the verification point ``X = u1*G + u2*Q`` to ``-X = (x, -y)``, leaving the
x-coordinate (and therefore ECDSA verification) unchanged.

Inside a blockchain, this lets an attacker modify a transaction's signature
and obtain a *different* transaction hash while keeping it cryptographically
valid. Normalizing to low-s (``s <= n // 2``) and enforcing ``enforce_low_s=True``
during verification eliminates this malleability vector.

Run standalone from the repository root:
    python -m attacks.malleability
"""

from __future__ import annotations

from blockchain.chain import Blockchain
from blockchain.transaction import (
    Transaction,
    decode_ecdsa_signature,
    encode_ecdsa_pubkey,
    encode_ecdsa_signature,
    sign_transaction,
    verify_transaction,
)
from crypto import ecdsa
from crypto.weierstrass import ORDER


def malleate_signature(signature: tuple[int, int], order: int = ORDER) -> tuple[int, int]:
    """Return the malleable twin ``(r, n - s)`` of an ECDSA signature."""
    r, s = signature
    return (r, order - s)


def run_demo() -> dict[str, bool]:
    """Demonstrate malleability in isolation and inside the Part 5 blockchain."""
    print("=== ECDSA Malleability Attack & low-s Mitigation Demo ===")

    # 1. Standalone ECDSA demonstration
    priv, pub = ecdsa.generate_keypair()
    message = b"malleability demo message"
    raw_sig = ecdsa.sign(message, priv)
    low_sig = ecdsa.low_s(raw_sig)
    high_sig = malleate_signature(low_sig)

    assert low_sig[1] <= ORDER // 2
    assert high_sig[1] > ORDER // 2
    assert ecdsa.verify(message, low_sig, pub)
    assert ecdsa.verify(message, high_sig, pub)
    assert ecdsa.low_s(high_sig) == low_sig
    print(f"[Standalone] low-s valid: True, high-s (r, n-s) ALSO valid: True")

    # 2. Blockchain-level demonstration using enforce_low_s flag
    alice_pub = encode_ecdsa_pubkey(pub)
    _, bob_pub_pt = ecdsa.generate_keypair()
    bob_pub = encode_ecdsa_pubkey(bob_pub_pt)

    tx_orig = sign_transaction(
        Transaction(alice_pub, bob_pub, amount=25, tx_nonce=0, timestamp=1_700_000_100, scheme="ecdsa"),
        priv,
    )
    assert tx_orig.signature is not None
    orig_sig = ecdsa.low_s(decode_ecdsa_signature(tx_orig.signature))
    mall_sig = malleate_signature(orig_sig)

    tx_low = Transaction(
        sender=tx_orig.sender,
        recipient=tx_orig.recipient,
        amount=tx_orig.amount,
        tx_nonce=tx_orig.tx_nonce,
        timestamp=tx_orig.timestamp,
        scheme=tx_orig.scheme,
        signature=encode_ecdsa_signature(orig_sig),
    )
    tx_mall = Transaction(
        sender=tx_orig.sender,
        recipient=tx_orig.recipient,
        amount=tx_orig.amount,
        tx_nonce=tx_orig.tx_nonce,
        timestamp=tx_orig.timestamp,
        scheme=tx_orig.scheme,
        signature=encode_ecdsa_signature(mall_sig),
    )
    assert tx_low.tx_hash() != tx_mall.tx_hash()

    # Insecure chain (enforce_low_s=False) accepts the malleable transaction
    chain_insecure = Blockchain(
        difficulty=4, initial_balances={alice_pub: 100, bob_pub: 0}, enforce_low_s=False
    )
    mall_accepted_before = chain_insecure.submit_transaction(tx_mall)
    chain_insecure.mine_pending_transactions(timestamp=1_700_000_101)
    insecure_chain_valid = chain_insecure.validate_chain()

    # Hardened chain (enforce_low_s=True) rejects the malleable twin, accepts low-s
    chain_hardened = Blockchain(
        difficulty=4, initial_balances={alice_pub: 100, bob_pub: 0}, enforce_low_s=True
    )
    mall_verify_after = verify_transaction(tx_mall, enforce_low_s=True)
    mall_accepted_after = chain_hardened.submit_transaction(tx_mall)
    low_accepted_after = chain_hardened.submit_transaction(tx_low)
    chain_hardened.mine_pending_transactions(timestamp=1_700_000_101)
    hardened_chain_valid = chain_hardened.validate_chain()

    print(f"[Chain] tx_low hash != tx_mall hash : {tx_low.tx_hash() != tx_mall.tx_hash()}")
    print(f"[Chain] enforce_low_s=False -> malleable tx accepted={mall_accepted_before}, chain_valid={insecure_chain_valid}")
    print(f"[Chain] enforce_low_s=True  -> malleable tx verify={mall_verify_after}, accepted={mall_accepted_after}")
    print(f"[Chain] enforce_low_s=True  -> normalized low-s accepted={low_accepted_after}, chain_valid={hardened_chain_valid}")
    assert mall_accepted_before and insecure_chain_valid
    assert (not mall_verify_after) and (not mall_accepted_after)
    assert low_accepted_after and hardened_chain_valid
    print("RESULT: SUCCESS — malleability demonstrated and blocked by enforce_low_s=True.")

    return {
        "mall_accepted_before": mall_accepted_before,
        "insecure_chain_valid": insecure_chain_valid,
        "mall_verify_after": mall_verify_after,
        "mall_accepted_after": mall_accepted_after,
        "low_accepted_after": low_accepted_after,
        "hardened_chain_valid": hardened_chain_valid,
    }


if __name__ == "__main__":
    run_demo()
