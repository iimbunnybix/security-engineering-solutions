"""Payment approval that is valid only for exactly what the approver saw.

Payments needed a second person's approval, but the approval was only a flag
on the payment. An employee got a normal invoice approved and then changed the
bank account to his own; the flag stayed and the money went to him. This
version stores a fingerprint of the approved content. Any later change makes
the approval worthless, and nobody can approve a payment they worked on.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field


class PaymentRefused(Exception):
    """The payment or the approval breaks a rule; no money moves."""


@dataclass(frozen=True)
class PaymentDetails:
    """Everything that decides who gets how much."""
    payee: str
    bank_account: str
    amount_cents: int

    def fingerprint(self) -> str:
        """Short text that is different as soon as any detail is different.

        JSON keeps the fields apart, so moving characters from one field to
        the next cannot produce the same text.
        """
        fields = [self.payee, self.bank_account, self.amount_cents]
        return hashlib.sha256(json.dumps(fields).encode("utf-8")).hexdigest()


@dataclass
class Payment:
    details: PaymentDetails
    created_by: str
    editors: set[str] = field(default_factory=set)
    approved: bool = False                    # used only by the original code
    approved_fingerprint: str | None = None   # used only by the fixed code
    paid: bool = False

    def edit(self, editor: str, new_details: PaymentDetails) -> None:
        """Change an unpaid payment and remember who did it."""
        if self.paid:
            raise PaymentRefused("a paid payment cannot be changed")
        self.details = new_details
        self.editors.add(editor)


def naive_approve(payment: Payment, approver: str) -> None:
    """Original approval: one flag that says nothing about what was approved."""
    if approver == payment.created_by:
        raise PaymentRefused("nobody may approve their own payment")
    payment.approved = True


def naive_pay(payment: Payment) -> PaymentDetails:
    """Original payout: the flag is enough, even if the details changed since then."""
    if not payment.approved:
        raise PaymentRefused("payment is not approved")
    payment.paid = True
    return payment.details


def approve(payment: Payment, approver: str, seen_fingerprint: str) -> None:
    """Fixed approval: approve exactly the details shown on the approver's screen.

    The page sends back the fingerprint of what it displayed. If somebody
    edited the payment between opening the page and the click, it differs.
    """
    if approver == payment.created_by or approver in payment.editors:
        raise PaymentRefused("nobody may approve a payment they created or edited")
    if seen_fingerprint != payment.details.fingerprint():
        raise PaymentRefused("the payment changed while you were looking at it")
    payment.approved_fingerprint = seen_fingerprint


def pay(payment: Payment) -> PaymentDetails:
    """Fixed payout: compare the approved content with the current content first."""
    if payment.paid:
        raise PaymentRefused("payment was already made")
    if payment.approved_fingerprint is None:
        raise PaymentRefused("payment is not approved")
    if payment.approved_fingerprint != payment.details.fingerprint():
        raise PaymentRefused("payment was changed after the approval")
    payment.paid = True
    return payment.details
