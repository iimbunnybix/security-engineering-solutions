import unittest

from solution import FakeDns, OrderService, is_provider, is_under_domain, naive_is_provider

PROVIDER_IP = "198.51.100.10"
ATTACKER_IP = "203.0.113.66"
PROVIDER_HOST = "hooks.paymentsprovider.example"


def internet() -> FakeDns:
    """The provider's real records, plus the attacker's PTR for their own IP."""
    return FakeDns(
        ptr_records={
            PROVIDER_IP: PROVIDER_HOST,
            # The attacker owns 203.0.113.66, so they control its PTR record.
            ATTACKER_IP: PROVIDER_HOST,
            "203.0.113.67": "hooks.evilpaymentsprovider.example",
        },
        address_records={
            PROVIDER_HOST: [PROVIDER_IP, "198.51.100.11"],
            "hooks.evilpaymentsprovider.example": ["203.0.113.67"],
        },
    )


class ReproduceProblem(unittest.TestCase):
    def test_attacker_ip_with_spoofed_ptr_is_trusted(self):
        self.assertTrue(naive_is_provider(internet(), ATTACKER_IP))

    def test_forged_webhook_marks_order_paid(self):
        shop = OrderService(internet(), check_sender=naive_is_provider)
        self.assertEqual(shop.handle_payment_webhook(ATTACKER_IP, "order-991"), 204)
        self.assertEqual(shop.paid_orders, ["order-991"])

    def test_look_alike_domain_also_passes_the_suffix_check(self):
        self.assertTrue(naive_is_provider(internet(), "203.0.113.67"))


class FixForwardConfirmedReverseDns(unittest.TestCase):
    def test_real_provider_ip_is_trusted(self):
        self.assertTrue(is_provider(internet(), PROVIDER_IP))

    def test_attacker_ip_with_spoofed_ptr_is_rejected(self):
        self.assertFalse(is_provider(internet(), ATTACKER_IP))

    def test_forged_webhook_is_refused_and_order_stays_unpaid(self):
        shop = OrderService(internet())
        self.assertEqual(shop.handle_payment_webhook(ATTACKER_IP, "order-991"), 403)
        self.assertEqual(shop.paid_orders, [])

    def test_look_alike_domain_is_rejected(self):
        self.assertFalse(is_provider(internet(), "203.0.113.67"))

    def test_ip_without_ptr_record_is_rejected(self):
        self.assertFalse(is_provider(internet(), "192.0.2.1"))

    def test_ptr_name_without_address_records_is_rejected(self):
        dns = FakeDns(ptr_records={ATTACKER_IP: "ghost.paymentsprovider.example"})
        self.assertFalse(is_provider(dns, ATTACKER_IP))

    def test_trailing_dot_and_upper_case_in_ptr_are_accepted(self):
        dns = internet()
        dns.ptr_records[PROVIDER_IP] = "HOOKS.PaymentsProvider.example."
        self.assertTrue(is_provider(dns, PROVIDER_IP))


class FixDomainBoundary(unittest.TestCase):
    def test_subdomain_is_under_domain(self):
        self.assertTrue(is_under_domain("a.b.paymentsprovider.example", "paymentsprovider.example"))

    def test_prefixed_domain_is_not_under_domain(self):
        self.assertFalse(is_under_domain("evilpaymentsprovider.example", "paymentsprovider.example"))


if __name__ == "__main__":
    unittest.main()
