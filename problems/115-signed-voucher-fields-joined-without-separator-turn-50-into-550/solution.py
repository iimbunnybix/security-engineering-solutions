"""Sign several fields so that their boundaries cannot be moved.

A shop signed voucher links with an HMAC over the voucher id and the amount,
joined without a separator. Voucher "70015" worth "50" and voucher "7001" worth
"550" both produce the text "7001550", so one signature was valid for both.
Customers moved digits from the id to the amount without knowing the key. The
fix signs each field together with its length, so different fields always
produce different bytes.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from typing import Callable

# Names what the signature is for, so it is useless for any other kind of link.
SIGNATURE_PURPOSE = "voucher-link-v2"


class VoucherRejected(Exception):
    """The voucher link is forged, malformed or already used."""


@dataclass(frozen=True)
class VoucherLink:
    """The values in the link, exactly as they arrive: as text."""
    voucher_id: str
    amount: str  # whole rupees
    signature: str


MessageBuilder = Callable[[str, str], bytes]


def naive_message(voucher_id: str, amount: str) -> bytes:
    """Original: join the fields. The result does not show where one ends."""
    return (voucher_id + amount).encode("utf-8")


def length_prefixed(text: str) -> bytes:
    """Encode "50" as b"2:50": the length says exactly where the field ends."""
    data = text.encode("utf-8")
    return str(len(data)).encode("ascii") + b":" + data


def safe_message(voucher_id: str, amount: str) -> bytes:
    """Fixed: every field carries its length, and the purpose comes first."""
    message = length_prefixed(SIGNATURE_PURPOSE)
    message += length_prefixed(voucher_id)
    message += length_prefixed(amount)
    return message


def is_plain_number(text: str) -> bool:
    """Accept one spelling per number: no sign, no leading zero, ASCII digits only."""
    return text.isascii() and text.isdigit() and not text.startswith("0")


@dataclass
class VoucherService:
    """Creates voucher links and redeems each voucher id once."""
    secret_key: bytes
    build_message: MessageBuilder = safe_message
    redeemed_ids: set[str] = field(default_factory=set)

    def _sign(self, voucher_id: str, amount: str) -> str:
        message = self.build_message(voucher_id, amount)
        return hmac.new(self.secret_key, message, hashlib.sha256).hexdigest()

    def create_link(self, voucher_id: str, amount: str) -> VoucherLink:
        """Called by the shop when a customer earns a voucher."""
        return VoucherLink(voucher_id, amount, self._sign(voucher_id, amount))

    def redeem(self, link: VoucherLink) -> int:
        """Return the amount to credit, or raise VoucherRejected."""
        if not is_plain_number(link.voucher_id) or not is_plain_number(link.amount):
            raise VoucherRejected("id and amount must be plain numbers")
        expected = self._sign(link.voucher_id, link.amount)
        # Compare bytes: compare_digest raises TypeError for non-ASCII text.
        if not hmac.compare_digest(expected.encode("utf-8"), link.signature.encode("utf-8")):
            raise VoucherRejected("wrong signature")
        if link.voucher_id in self.redeemed_ids:
            raise VoucherRejected("already redeemed")
        self.redeemed_ids.add(link.voucher_id)
        return int(link.amount)
