"""Coupon checks that hold within one order, not only across orders.

The checkout API accepted a list of coupon codes. Each code was checked against
"already redeemed" before the order was placed, and marked redeemed after it was
paid. Nothing stopped the same code from appearing several times in one
request, so a single-use 20 EUR coupon sent three times took 60 EUR off.
This version normalises codes, rejects repeats within the order, allows
only one non-stackable coupon, caps the discount at the order total, and
redeems each coupon once with a check-and-set.
"""
from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field
from decimal import Decimal

ZERO = Decimal("0.00")


class CouponRejected(ValueError):
    """The coupon list cannot be applied to this order."""


@dataclass(frozen=True)
class Coupon:
    code: str
    amount_off: Decimal
    stackable: bool = False


@dataclass
class CouponStore:
    """Known coupons, keyed by normalised code, and which ones were used."""
    coupons: dict[str, Coupon]
    redeemed: set[str] = field(default_factory=set)

    def redeem_once(self, code: str) -> bool:
        """Check-and-set: True only for the first caller (a database UPDATE ... WHERE NOT redeemed)."""
        if code in self.redeemed:
            return False
        self.redeemed.add(code)
        return True

    def release(self, code: str) -> None:
        """Undo a redemption when the rest of the order fails."""
        self.redeemed.discard(code)


def normalise_code(raw_code: str) -> str:
    """One spelling per coupon: Unicode-compatible form, no spaces, upper case."""
    return unicodedata.normalize("NFKC", raw_code).strip().upper()


def naive_apply_coupons(order_total: Decimal, raw_codes: list[str], store: CouponStore) -> Decimal:
    """Original: every listed code is checked against past orders only."""
    total = order_total
    for raw_code in raw_codes:
        code = raw_code.strip().upper()
        coupon = store.coupons.get(code)
        if coupon is None or code in store.redeemed:
            raise CouponRejected(f"coupon {raw_code!r} is not valid")
        total -= coupon.amount_off
    for raw_code in raw_codes:
        store.redeemed.add(raw_code.strip().upper())
    return total


def look_up_coupons(raw_codes: list[str], store: CouponStore) -> list[Coupon]:
    """Resolve codes to coupons; reject unknown, used or repeated codes."""
    seen_codes: set[str] = set()
    coupons = []
    for raw_code in raw_codes:
        code = normalise_code(raw_code)
        if code in seen_codes:
            raise CouponRejected(f"coupon {code} listed more than once")
        seen_codes.add(code)
        coupon = store.coupons.get(code)
        if coupon is None or code in store.redeemed:
            raise CouponRejected(f"coupon {code} is not valid")
        coupons.append(coupon)
    return coupons


def check_stacking(coupons: list[Coupon]) -> None:
    """A non-stackable coupon must be the only coupon on the order."""
    has_exclusive = any(not coupon.stackable for coupon in coupons)
    if has_exclusive and len(coupons) > 1:
        raise CouponRejected("this coupon cannot be combined with other coupons")


def redeem_all_or_none(coupons: list[Coupon], store: CouponStore) -> None:
    """Redeem every coupon, or none if one was used meanwhile by a parallel checkout."""
    redeemed_now: list[str] = []
    for coupon in coupons:
        if not store.redeem_once(coupon.code):
            for code in redeemed_now:
                store.release(code)
            raise CouponRejected(f"coupon {coupon.code} was just used")
        redeemed_now.append(coupon.code)


def apply_coupons(order_total: Decimal, raw_codes: list[str], store: CouponStore) -> Decimal:
    """Fixed: validate the whole list first, then redeem each coupon exactly once."""
    coupons = look_up_coupons(raw_codes, store)
    check_stacking(coupons)
    redeem_all_or_none(coupons, store)
    discount = sum((coupon.amount_off for coupon in coupons), ZERO)
    # Coupons reduce what is paid; they never create a credit.
    return max(order_total - discount, ZERO)
