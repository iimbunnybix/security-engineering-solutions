import unittest

from solution import DnsRecord, audit, is_takeover_prone, naive_audit

BUCKET_HOST = "spring-sale-2025.s3-website-us-east-1.amazonaws.com"
DOCS_HOST = "example-docs.github.io"

DANGLING = DnsRecord("promo.example.com", "CNAME", BUCKET_HOST)
HEALTHY = DnsRecord("docs.example.com", "CNAME", DOCS_HOST)
OWN_SERVER = DnsRecord("www.example.com", "CNAME", "lb-1.example.com")
A_RECORD = DnsRecord("api.example.com", "A", "203.0.113.10")

ZONE = [DANGLING, HEALTHY, OWN_SERVER, A_RECORD]
# The bucket was deleted from our account; only the docs site remains.
INVENTORY_AFTER_CLEANUP = [DOCS_HOST]


def resolves_after_attacker_reclaims(hostname: str) -> bool:
    """Every name resolves: the attacker re-created the deleted bucket."""
    return True


def flagged_names(findings) -> list[str]:
    return [finding.record.name for finding in findings]


class ReproduceProblem(unittest.TestCase):
    def test_reclaimed_bucket_passes_the_resolve_check(self):
        findings = naive_audit(ZONE, resolves_after_attacker_reclaims)
        self.assertEqual(findings, [])

    def test_resolve_check_only_catches_the_window_before_reclaim(self):
        findings = naive_audit(ZONE, lambda hostname: hostname != BUCKET_HOST)
        self.assertEqual(flagged_names(findings), ["promo.example.com"])


class FixInventoryCheck(unittest.TestCase):
    def test_cname_to_unowned_bucket_is_flagged(self):
        self.assertEqual(flagged_names(audit(ZONE, INVENTORY_AFTER_CLEANUP)),
                         ["promo.example.com"])

    def test_cname_to_owned_resource_is_not_flagged(self):
        self.assertEqual(audit([HEALTHY], INVENTORY_AFTER_CLEANUP), [])

    def test_cname_to_our_own_hosts_is_not_flagged(self):
        self.assertEqual(audit([OWN_SERVER, A_RECORD], []), [])

    def test_case_and_trailing_dot_do_not_hide_an_owned_resource(self):
        record = DnsRecord("docs.example.com", "cname", "Example-Docs.GitHub.io.")
        self.assertEqual(audit([record], INVENTORY_AFTER_CLEANUP), [])

    def test_case_and_trailing_dot_do_not_hide_a_dangling_record(self):
        record = DnsRecord("promo.example.com", "CNAME", BUCKET_HOST.upper() + ".")
        self.assertEqual(flagged_names(audit([record], [])), ["promo.example.com"])

    def test_everything_is_flagged_when_inventory_is_empty(self):
        self.assertEqual(flagged_names(audit(ZONE, [])),
                         ["promo.example.com", "docs.example.com"])


class FixProviderMatching(unittest.TestCase):
    def test_lookalike_domain_is_not_treated_as_provider(self):
        self.assertFalse(is_takeover_prone("evilgithub.io"))

    def test_provider_subdomain_is_takeover_prone(self):
        self.assertTrue(is_takeover_prone("shop-old.herokuapp.com"))


if __name__ == "__main__":
    unittest.main()
