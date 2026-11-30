"""Stop users from avoiding transfer fees by splitting payments into tiny pieces.

A wallet charges a 1% fee on transfers, rounded to the nearest cent with
round-half-even. Any transfer up to 0.50 then has a fee of 0.00, so a script
that splits 1,000.00 into 2,000 transfers of 0.50 pays no fee at all instead
of 10.00. This module rounds fees *up*
(in the platform's favour), applies a minimum fee, and checks a daily count of
transfers per account, so splitting never costs less than one big transfer.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from typing import Callable
from decimal import ROUND_CEILING, ROUND_HALF_EVEN, Decimal

CENT = Decimal("0.01")
FEE_RATE = Decimal("0.01")              # 1% of the amount
MINIMUM_FEE = Decimal("0.10")           # every transfer costs at least this
MAX_TRANSFERS_PER_DAY = 50


class TransferRejected(ValueError):
    """The transfer is not allowed."""


# --- original version ----------------------------------------------------
def naive_fee(amount: Decimal) -> Decimal:
    """The bug: the fee is rounded to the nearest cent, so small transfers are free."""
    return (amount * FEE_RATE).quantize(CENT, rounding=ROUND_HALF_EVEN)


# --- fixed version -------------------------------------------------------
def validate_amount(amount: Decimal) -> None:
    """Amounts must be positive and whole cents."""
    if not amount.is_finite() or amount <= 0:
        raise TransferRejected("amount must be a positive number")
    # WHY: sub-cent amounts are another way to get rounding to work for the
    # attacker (0.005 rounds one way here and another way in a ledger).
    if amount != amount.quantize(CENT):
        raise TransferRejected("amount must be in whole cents")


def transfer_fee(amount: Decimal) -> Decimal:
    """1% of the amount, rounded up to the next cent, never below the minimum fee."""
    validate_amount(amount)
    # WHY: rounding up means a fraction of a cent is always charged, never
    # forgiven, so no split of a transfer can make the total fee smaller.
    percentage_fee = (amount * FEE_RATE).quantize(CENT, rounding=ROUND_CEILING)
    return max(percentage_fee, MINIMUM_FEE)


def total_fee_for_split(total: Decimal, pieces: int,
                        fee_function: Callable[[Decimal], Decimal]) -> Decimal:
    """Fee paid when ``total`` is sent as ``pieces`` equal transfers (for analysis)."""
    piece = (total / pieces).quantize(CENT)
    fee = Decimal("0")
    for _ in range(pieces):
        fee += fee_function(piece)
    return fee


@dataclass
class TransferService:
    """Applies the fee and the daily transfer-count limit per account."""

    max_per_day: int = MAX_TRANSFERS_PER_DAY
    transfers_today: dict[tuple[str, date], int] = field(default_factory=dict)
    fees_collected: Decimal = Decimal("0")

    def send(self, account_id: str, amount: Decimal, today: date) -> Decimal:
        """Record one transfer and return the fee charged for it."""
        key = (account_id, today)
        count = self.transfers_today.get(key, 0)
        # WHY: even with a correct fee, thousands of scripted transfers are
        # a sign of abuse and load the ledger; cap them per account per day.
        if count >= self.max_per_day:
            raise TransferRejected("daily transfer limit reached")
        fee = transfer_fee(amount)
        self.transfers_today[key] = count + 1
        self.fees_collected += fee
        return fee
