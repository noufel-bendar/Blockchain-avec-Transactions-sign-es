"""Account-based world state tracking balances and expected transaction nonces."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Optional

from blockchain.transaction import Transaction, verify_transaction


@dataclass
class AccountState:
    """State for a single account identified by its canonical hex public key."""

    balance: int = 0
    next_nonce: int = 0


class WorldState:
    """Maps ``public_key_hex -> AccountState(balance, next_nonce)``."""

    def __init__(self, initial_balances: Optional[Mapping[str, int]] = None) -> None:
        self._accounts: dict[str, AccountState] = {}
        if initial_balances:
            for pubkey, balance in initial_balances.items():
                if not isinstance(balance, int) or isinstance(balance, bool) or balance < 0:
                    raise ValueError(f"Initial balance for {pubkey!r} must be a non-negative int")
                self._accounts[pubkey] = AccountState(balance=balance, next_nonce=0)

    def get(self, pubkey: str) -> AccountState:
        """Return the ``AccountState`` for ``pubkey`` (defaulting to balance 0, nonce 0)."""
        return self._accounts.get(pubkey, AccountState())

    def copy(self) -> WorldState:
        """Return an independent deep copy of this world state."""
        clone = WorldState()
        clone._accounts = {
            pubkey: AccountState(balance=acct.balance, next_nonce=acct.next_nonce)
            for pubkey, acct in self._accounts.items()
        }
        return clone

    def snapshot(self) -> dict[str, tuple[int, int]]:
        """Return a plain dict view ``pubkey -> (balance, next_nonce)``."""
        return {
            pubkey: (acct.balance, acct.next_nonce)
            for pubkey, acct in sorted(self._accounts.items())
        }

    def apply_transaction(
        self,
        tx: Transaction,
        *,
        verify_sig: bool = True,
        check_nonce: bool = True,
        enforce_low_s: bool = False,
        expected_chain_id: Optional[int] = None,
    ) -> tuple[bool, str]:
        """Validate and apply ``tx`` to this state.

        Returns ``(True, "ok")`` on success, or ``(False, reason)`` leaving the
        state unmodified on any validation error (invalid signature, wrong
        ``chain_id``, wrong nonce, or insufficient balance).
        """
        if expected_chain_id is not None and tx.chain_id != expected_chain_id:
            return (
                False,
                f"invalid chain_id: expected {expected_chain_id}, got {tx.chain_id}",
            )
        if verify_sig and not verify_transaction(
            tx,
            enforce_low_s=enforce_low_s,
            expected_chain_id=expected_chain_id,
        ):
            return False, "invalid transaction signature or format"

        sender_acct = self._accounts.get(tx.sender)
        if sender_acct is None:
            sender_acct = AccountState()

        if check_nonce and tx.tx_nonce != sender_acct.next_nonce:
            return (
                False,
                f"invalid tx_nonce: expected {sender_acct.next_nonce}, got {tx.tx_nonce}",
            )
        if sender_acct.balance < tx.amount:
            return (
                False,
                f"insufficient balance: have {sender_acct.balance}, need {tx.amount}",
            )

        # Mutate state only after all checks pass
        self._accounts[tx.sender] = AccountState(
            balance=sender_acct.balance - tx.amount,
            next_nonce=sender_acct.next_nonce + 1 if check_nonce else sender_acct.next_nonce,
        )
        recipient_acct = self._accounts.get(tx.recipient, AccountState())
        self._accounts[tx.recipient] = AccountState(
            balance=recipient_acct.balance + tx.amount,
            next_nonce=recipient_acct.next_nonce,
        )
        return True, "ok"
