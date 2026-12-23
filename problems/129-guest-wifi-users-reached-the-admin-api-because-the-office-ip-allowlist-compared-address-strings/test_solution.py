import unittest

from solution import is_admin_ip, naive_is_admin_ip, parse_networks

OFFICE_LAPTOP = "10.1.4.20"
GUEST_WIFI_PHONE = "10.100.7.33"
OTHER_TEAM_VPC = "10.15.0.9"


class ReproduceProblem(unittest.TestCase):
    def test_office_laptop_is_allowed(self):
        self.assertTrue(naive_is_admin_ip(OFFICE_LAPTOP))

    def test_guest_wifi_phone_is_allowed_too(self):
        self.assertTrue(naive_is_admin_ip(GUEST_WIFI_PHONE))

    def test_other_private_ranges_starting_with_the_same_digits_are_allowed(self):
        self.assertTrue(naive_is_admin_ip(OTHER_TEAM_VPC))
        self.assertTrue(naive_is_admin_ip("172.16.80.1"))

    def test_ipv4_mapped_office_address_is_refused(self):
        self.assertFalse(naive_is_admin_ip("::ffff:10.1.4.20"))


class FixChecksNetworkMembership(unittest.TestCase):
    def test_office_laptop_is_allowed(self):
        self.assertTrue(is_admin_ip(OFFICE_LAPTOP))

    def test_guest_wifi_phone_is_refused(self):
        self.assertFalse(is_admin_ip(GUEST_WIFI_PHONE))

    def test_lookalike_ranges_are_refused(self):
        for address in [OTHER_TEAM_VPC, "172.16.80.1", "10.10.0.1", "110.1.2.3"]:
            with self.subTest(address=address):
                self.assertFalse(is_admin_ip(address))

    def test_network_edges_are_inside(self):
        self.assertTrue(is_admin_ip("10.1.0.0"))
        self.assertTrue(is_admin_ip("10.1.255.255"))
        self.assertFalse(is_admin_ip("10.2.0.0"))

    def test_vpn_pool_is_allowed(self):
        self.assertTrue(is_admin_ip("172.16.8.200"))

    def test_ipv4_mapped_office_address_is_allowed(self):
        self.assertTrue(is_admin_ip("::ffff:10.1.4.20"))

    def test_ipv4_mapped_guest_address_is_refused(self):
        self.assertFalse(is_admin_ip("::ffff:10.100.7.33"))


class FixFailsClosed(unittest.TestCase):
    def test_garbage_is_refused(self):
        for value in ["", "10.1", "10.1.4.20.evil.example", "10.1.4.256", "not-an-ip"]:
            with self.subTest(value=value):
                self.assertFalse(is_admin_ip(value))

    def test_ipv6_client_does_not_match_ipv4_networks(self):
        self.assertFalse(is_admin_ip("2001:db8::1"))

    def test_allowlist_typo_with_host_bits_is_rejected_at_load(self):
        with self.assertRaises(ValueError):
            parse_networks(("10.1.0.5/16",))


if __name__ == "__main__":
    unittest.main()
