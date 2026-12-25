"""Parse money as finite Decimals and write limit checks so that odd values fail closed.

A wallet API parsed the transfer amount with float() and rejected it if it was
<= 0, above the per-transfer limit, or above the balance. float("NaN") is
accepted by float(), and every comparison with NaN is False, so a transfer of
"NaN" passed all three checks and turned the sender's balance into NaN. From then
on "amount > balance" was always False, and the account could send real money
it did not have. The fix parses amounts as Decimal, rejects anything that is not
a finite number with at most 2 decimal places, and checks ranges positively.
"""
from __future__ import annotations

from decimal import Decimal, InvalidOperation

MAX_TRANSFER = Decimal("1000.00")
CENT = Decimal("0.01")
NAIVE_MAX_TRANSFER = 1000.0          # the same limit as the old code held it, a float


class TransferRejected(Exception):
    """Maps to HTTP 400/422 with a generic message."""


def naive_transfer(balances: dict[str, float], sender: str, recipient: str,
                   raw_amount: str) -> None:
    """Original code: float parsing and 'reject if bad' checks."""
    amount = float(raw_amount)
    # The bug: each check is written as "reject if <comparison>", and every
    # comparison involving NaN is False, so NaN is never rejected.
    if amount <= 0:
        raise TransferRejected("amount must be positive")
    if amount > NAIVE_MAX_TRANSFER:
        raise TransferRejected("amount above the transfer limit")
    if amount > balances[sender]:
        raise TransferRejected("insufficient funds")
    balances[sender] -= amount
    balances[recipient] += amount


def parse_amount(raw_amount: str) -> Decimal:
    """Turn user input into an exact amount, or reject it.

    Rejects NaN, Infinity, exponent tricks like '1e3', and more than two
    decimal places (which would otherwise be rounded in someone's favour).
    """
    text = raw_amount.strip()
    try:
        amount = Decimal(text)
    except InvalidOperation:
        raise TransferRejected("amount is not a number") from None
    if not amount.is_finite():
        raise TransferRejected("amount is not a number")
    if "e" in text.lower():
        raise TransferRejected("write the amount as plain digits")
    if amount != amount.quantize(CENT):
        raise TransferRejected("at most two decimal places")
    return amount


def is_within(amount: Decimal, lowest: Decimal, highest: Decimal) -> bool:
    """True only for a real number inside the range; anything else is False."""
    return lowest <= amount <= highest


def transfer(balances: dict[str, Decimal], sender: str, recipient: str, raw_amount: str) -> None:
    """Move money only after the amount has proven it is valid ("allow if good")."""
    if sender == recipient:
        raise TransferRejected("cannot transfer to yourself")
    amount = parse_amount(raw_amount)
    if not is_within(amount, CENT, MAX_TRANSFER):
        raise TransferRejected("amount outside the allowed range")
    if not is_within(amount, CENT, balances[sender]):
        raise TransferRejected("insufficient funds")
    balances[sender] -= amount
    balances[recipient] += amount
