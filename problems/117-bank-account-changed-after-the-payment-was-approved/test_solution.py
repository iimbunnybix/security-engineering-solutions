import unittest

from solution import Payment, PaymentDetails, PaymentRefused, approve, naive_approve, naive_pay, pay

CREATOR = "ivan"
APPROVER = "petra"
COLLEAGUE = "carla"
INVOICE = PaymentDetails("Office Supplies Ltd", "account-of-supplier", 480_000)
CHANGED_ACCOUNT = PaymentDetails("Office Supplies Ltd", "account-of-ivan", 480_000)


def new_payment() -> Payment:
    return Payment(INVOICE, created_by=CREATOR)


def approved_payment() -> Payment:
    payment = new_payment()
    approve(payment, APPROVER, INVOICE.fingerprint())
    return payment


class ReproduceProblem(unittest.TestCase):
    def test_account_changed_after_approval_is_still_paid(self):
        payment = new_payment()
        naive_approve(payment, APPROVER)
        payment.edit(CREATOR, CHANGED_ACCOUNT)
        self.assertEqual(naive_pay(payment).bank_account, "account-of-ivan")


class FixApprovalBelongsToContent(unittest.TestCase):
    def test_unchanged_payment_is_paid(self):
        self.assertEqual(pay(approved_payment()), INVOICE)

    def test_change_after_approval_stops_the_payout(self):
        payment = approved_payment()
        payment.edit(CREATOR, CHANGED_ACCOUNT)
        with self.assertRaisesRegex(PaymentRefused, "changed after the approval"):
            pay(payment)
        self.assertFalse(payment.paid)

    def test_every_detail_is_protected(self):
        changes = {
            "payee": PaymentDetails("Ivan", INVOICE.bank_account, INVOICE.amount_cents),
            "account": CHANGED_ACCOUNT,
            "amount": PaymentDetails(INVOICE.payee, INVOICE.bank_account, 4_800_000),
        }
        for changed_field, details in changes.items():
            with self.subTest(changed_field=changed_field):
                payment = approved_payment()
                payment.edit(CREATOR, details)
                with self.assertRaises(PaymentRefused):
                    pay(payment)

    def test_moving_text_between_fields_changes_the_fingerprint(self):
        first = PaymentDetails("Shop 1", "23", 100)
        second = PaymentDetails("Shop ", "123", 100)
        self.assertNotEqual(first.fingerprint(), second.fingerprint())

    def test_changed_payment_can_be_approved_again_and_paid(self):
        payment = approved_payment()
        corrected = PaymentDetails(INVOICE.payee, INVOICE.bank_account, 450_000)
        payment.edit(CREATOR, corrected)
        approve(payment, APPROVER, corrected.fingerprint())
        self.assertEqual(pay(payment), corrected)


class FixApprovalRules(unittest.TestCase):
    def test_creator_cannot_approve(self):
        with self.assertRaises(PaymentRefused):
            approve(new_payment(), CREATOR, INVOICE.fingerprint())

    def test_editor_cannot_approve_their_own_change(self):
        payment = new_payment()
        payment.edit(COLLEAGUE, CHANGED_ACCOUNT)
        with self.assertRaisesRegex(PaymentRefused, "created or edited"):
            approve(payment, COLLEAGUE, CHANGED_ACCOUNT.fingerprint())

    def test_edit_while_the_approver_is_reading_is_noticed(self):
        payment = new_payment()
        seen_on_screen = payment.details.fingerprint()
        payment.edit(CREATOR, CHANGED_ACCOUNT)
        with self.assertRaisesRegex(PaymentRefused, "while you were looking"):
            approve(payment, APPROVER, seen_on_screen)

    def test_payment_without_approval_is_refused(self):
        with self.assertRaisesRegex(PaymentRefused, "not approved"):
            pay(new_payment())

    def test_payment_is_made_only_once(self):
        payment = approved_payment()
        pay(payment)
        with self.assertRaisesRegex(PaymentRefused, "already made"):
            pay(payment)

    def test_paid_payment_cannot_be_edited(self):
        payment = approved_payment()
        pay(payment)
        with self.assertRaises(PaymentRefused):
            payment.edit(CREATOR, CHANGED_ACCOUNT)


if __name__ == "__main__":
    unittest.main()
