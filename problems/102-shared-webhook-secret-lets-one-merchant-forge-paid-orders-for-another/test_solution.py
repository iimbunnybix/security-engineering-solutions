import unittest

from solution import (InvalidWebhook, NaiveWebhookPlatform, TenantWebhookPlatform, encode_event,
                      hmac_hex, naive_verify, verify_delivery)

PAID_ORDER = {"type": "order.paid", "order_id": "ord-881", "amount_cents": 249_900}


class CountingSecrets:
    """Predictable fake secrets built at runtime: test-secret-1, test-secret-2, ..."""

    def __init__(self) -> None:
        self.count = 0

    def __call__(self) -> str:
        self.count += 1
        return f"test-secret-{self.count}"


def forge(secret: str, event: dict) -> tuple[bytes, str]:
    """What a malicious merchant does with a secret they can see."""
    body = encode_event(event)
    return body, "v1=" + hmac_hex(secret, body)


class ReproduceProblem(unittest.TestCase):
    def setUp(self):
        self.platform = NaiveWebhookPlatform(CountingSecrets())

    def test_every_merchant_sees_the_same_secret(self):
        self.assertEqual(self.platform.dashboard_secret("shop-a"),
                         self.platform.dashboard_secret("shop-b"))

    def test_merchant_a_forges_a_paid_order_accepted_by_merchant_b(self):
        attacker_secret = self.platform.dashboard_secret("shop-a")
        body, header = forge(attacker_secret, PAID_ORDER)
        victim_secret = self.platform.dashboard_secret("shop-b")
        self.assertEqual(naive_verify(victim_secret, body, header)["type"], "order.paid")


class FixPerTenantSecrets(unittest.TestCase):
    def setUp(self):
        self.platform = TenantWebhookPlatform(CountingSecrets())
        self.secrets_a = self.platform.dashboard_secrets("shop-a")
        self.secrets_b = self.platform.dashboard_secrets("shop-b")

    def verify_at_shop_b(self, body: bytes, header: str) -> dict:
        return verify_delivery(body, header, {"shop-b": self.secrets_b}, {"shop-b"})

    def test_tenants_get_different_secrets(self):
        self.assertNotEqual(self.secrets_a, self.secrets_b)

    def test_genuine_event_is_accepted(self):
        body, header = self.platform.sign("shop-b", PAID_ORDER)
        self.assertEqual(self.verify_at_shop_b(body, header)["order_id"], "ord-881")

    def test_event_forged_with_another_tenants_secret_is_rejected(self):
        body, header = forge(self.secrets_a[0], {**PAID_ORDER, "tenant_id": "shop-b"})
        with self.assertRaises(InvalidWebhook):
            self.verify_at_shop_b(body, header)

    def test_genuine_event_for_another_tenant_is_rejected(self):
        body, header = self.platform.sign("shop-a", PAID_ORDER)
        with self.assertRaisesRegex(InvalidWebhook, "wrong endpoint"):
            self.verify_at_shop_b(body, header)

    def test_agency_endpoint_uses_only_the_claimed_tenants_secret(self):
        # One endpoint serves both shops; shop-a must not sign for shop-b.
        configured = {"shop-a": self.secrets_a, "shop-b": self.secrets_b}
        body, header = forge(self.secrets_a[0], {**PAID_ORDER, "tenant_id": "shop-b"})
        with self.assertRaises(InvalidWebhook):
            verify_delivery(body, header, configured, {"shop-a", "shop-b"})

    def test_event_without_tenant_id_is_rejected(self):
        body, header = forge(self.secrets_b[0], PAID_ORDER)
        with self.assertRaisesRegex(InvalidWebhook, "no tenant_id"):
            self.verify_at_shop_b(body, header)

    def test_non_json_body_is_rejected(self):
        with self.assertRaises(InvalidWebhook):
            self.verify_at_shop_b(b"not json", "v1=00")


class FixSecretRotation(unittest.TestCase):
    def setUp(self):
        self.platform = TenantWebhookPlatform(CountingSecrets())
        self.old_secret = self.platform.dashboard_secrets("shop-b")[0]

    def test_receiver_with_old_secret_still_verifies_during_rotation(self):
        self.platform.rotate("shop-b")
        body, header = self.platform.sign("shop-b", PAID_ORDER)
        verify_delivery(body, header, {"shop-b": [self.old_secret]}, {"shop-b"})

    def test_receiver_with_new_secret_verifies_during_rotation(self):
        new_secret = self.platform.rotate("shop-b")
        body, header = self.platform.sign("shop-b", PAID_ORDER)
        verify_delivery(body, header, {"shop-b": [new_secret]}, {"shop-b"})

    def test_old_secret_stops_working_after_retirement(self):
        self.platform.rotate("shop-b")
        self.platform.retire_old_secret("shop-b")
        body, header = self.platform.sign("shop-b", PAID_ORDER)
        with self.assertRaises(InvalidWebhook):
            verify_delivery(body, header, {"shop-b": [self.old_secret]}, {"shop-b"})

    def test_at_most_two_secrets_are_active(self):
        self.platform.rotate("shop-b")
        self.platform.rotate("shop-b")
        self.assertEqual(len(self.platform.dashboard_secrets("shop-b")), 2)
        self.assertNotIn(self.old_secret, self.platform.dashboard_secrets("shop-b"))


if __name__ == "__main__":
    unittest.main()
