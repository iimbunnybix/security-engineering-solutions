"""Stop parallel requests from spending one gift card balance many times.

The checkout service redeemed a gift card by reading its balance, checking it
covers the purchase, and then writing back ``balance - amount``. An attacker
who fires ten identical requests at the same moment gets ten reads of the
same full balance before any write lands, so every request passes the check
and a 50.00 card pays for 500.00 of goods (a "limit overrun" race, CWE-362).

The fix makes "check and deduct" one atomic step inside the store, the same
as ``UPDATE cards SET balance = balance - :amount WHERE code = :code AND
balance >= :amount`` and checking that one row changed.
"""
from __future__ import annotations

import threading


class RedemptionError(ValueError):
    """Raised when a gift card cannot pay for the requested amount."""


class GiftCardStore:
    """In-memory stand-in for the gift card table.

    ``read_balance`` / ``write_balance`` are the two separate queries the
    original code used. ``deduct_if_covered`` is the single conditional
    update the fix uses; the lock plays the role of the database row lock.
    """

    def __init__(self, balances_in_cents: dict[str, int]) -> None:
        self._balances = dict(balances_in_cents)
        self._row_lock = threading.Lock()
        self.successful_redemptions: list[tuple[str, int]] = []

    def read_balance(self, code: str) -> int:
        """Return the current balance, like ``SELECT balance ...``."""
        with self._row_lock:
            return self._balances[code]

    def write_balance(self, code: str, new_balance: int) -> None:
        """Overwrite the balance, like ``UPDATE ... SET balance = :new``."""
        with self._row_lock:
            self._balances[code] = new_balance

    def deduct_if_covered(self, code: str, amount: int) -> bool:
        """Deduct ``amount`` only if the balance still covers it.

        The check and the write happen under one lock, so no other request
        can slip in between them. Returns True if the deduction happened.
        """
        with self._row_lock:
            if self._balances[code] < amount:
                return False
            self._balances[code] -= amount
            return True

    def has_card(self, code: str) -> bool:
        """Return True if ``code`` is a known gift card."""
        with self._row_lock:
            return code in self._balances

    def record_redemption(self, code: str, amount: int) -> None:
        """Remember a redemption that the shop will honour with goods."""
        with self._row_lock:
            self.successful_redemptions.append((code, amount))


def validate_amount(amount_in_cents: int) -> None:
    """Reject zero, negative or non-integer amounts before touching the card.

    A negative amount would *add* money to the card.
    """
    if not isinstance(amount_in_cents, int) or isinstance(amount_in_cents, bool):
        raise RedemptionError("amount must be a whole number of cents")
    if amount_in_cents <= 0:
        raise RedemptionError("amount must be positive")


def naive_redeem(store: GiftCardStore, code: str, amount_in_cents: int) -> None:
    """Original version: read, check, then write in separate steps.

    Between the read and the write, other requests read the same old
    balance, so all of them pass the check.
    """
    validate_amount(amount_in_cents)
    balance = store.read_balance(code)
    if balance < amount_in_cents:
        raise RedemptionError("insufficient balance")
    store.write_balance(code, balance - amount_in_cents)
    store.record_redemption(code, amount_in_cents)


def redeem(store: GiftCardStore, code: str, amount_in_cents: int) -> None:
    """Fixed version: one atomic conditional deduction.

    Raises ``RedemptionError`` for unknown cards, bad amounts, or when the
    balance (after every earlier redemption) no longer covers the amount.
    """
    validate_amount(amount_in_cents)
    if not store.has_card(code):
        raise RedemptionError("unknown gift card")
    if not store.deduct_if_covered(code, amount_in_cents):
        raise RedemptionError("insufficient balance")
    store.record_redemption(code, amount_in_cents)
