import os
import unittest

from solution import (
    VoucherLink,
    VoucherRejected,
    VoucherService,
    naive_message,
    safe_message,
)


def make_service(build_message=safe_message) -> VoucherService:
    """A service with a fresh random key, so no key is ever stored in the repo."""
    return VoucherService(os.urandom(32), build_message)


def shifted_links(link: VoucherLink) -> list[VoucherLink]:
    """What an attacker tries: same digits, same signature, every other boundary."""
    digits = link.voucher_id + link.amount
    links = []
    for boundary in range(1, len(digits)):
        if boundary != len(link.voucher_id):
            links.append(VoucherLink(digits[:boundary], digits[boundary:], link.signature))
    return links


def total_credit(service: VoucherService, links: list[VoucherLink]) -> int:
    """Try to redeem every link and add up what is credited."""
    credited = 0
    for link in links:
        try:
            credited += service.redeem(link)
        except VoucherRejected:
            continue
    return credited


class ReproduceProblem(unittest.TestCase):
    def test_moving_one_digit_turns_50_into_550(self):
        service = make_service(naive_message)
        link = service.create_link("70015", "50")
        forged = VoucherLink("7001", "550", link.signature)
        self.assertEqual(service.redeem(forged), 550)

    def test_one_50_voucher_pays_out_2150(self):
        service = make_service(naive_message)
        link = service.create_link("70015", "50")
        self.assertEqual(total_credit(service, [link] + shifted_links(link)), 2_150)


class FixSignature(unittest.TestCase):
    def test_genuine_voucher_is_credited(self):
        service = make_service()
        self.assertEqual(service.redeem(service.create_link("70015", "50")), 50)

    def test_every_moved_boundary_is_rejected(self):
        service = make_service()
        link = service.create_link("70015", "50")
        self.assertEqual(total_credit(service, shifted_links(link)), 0)

    def test_voucher_works_only_once(self):
        service = make_service()
        link = service.create_link("70015", "50")
        service.redeem(link)
        with self.assertRaisesRegex(VoucherRejected, "already redeemed"):
            service.redeem(link)

    def test_rejected_forgery_does_not_use_up_the_voucher(self):
        service = make_service()
        link = service.create_link("70015", "50")
        with self.assertRaises(VoucherRejected):
            service.redeem(VoucherLink("70015", "9999", link.signature))
        self.assertEqual(service.redeem(link), 50)

    def test_signature_from_another_key_is_rejected(self):
        link = make_service().create_link("70015", "50")
        with self.assertRaisesRegex(VoucherRejected, "wrong signature"):
            make_service().redeem(link)

    def test_non_ascii_signature_is_rejected_without_a_crash(self):
        with self.assertRaisesRegex(VoucherRejected, "wrong signature"):
            make_service().redeem(VoucherLink("70015", "50", "é"))


class FixMessage(unittest.TestCase):
    def test_different_fields_always_give_different_messages(self):
        # Every way to split these characters; ":" and digits imitate the length prefix.
        text = "1:22:3"
        messages = set()
        for boundary in range(len(text) + 1):
            messages.add(safe_message(text[:boundary], text[boundary:]))
        self.assertEqual(len(messages), len(text) + 1)

    def test_numbers_with_unusual_spelling_are_rejected(self):
        service = make_service()
        for amount in ("050", "+50", "-50", " 50", "5_0", "٥٠", "", "0"):
            with self.subTest(amount=amount), self.assertRaisesRegex(VoucherRejected, "plain"):
                service.redeem(service.create_link("70015", amount))


if __name__ == "__main__":
    unittest.main()
