import unittest

from solution import (Cdn, FixedShop, OriginalShop, Request, Response, may_cache, naive_may_cache)

TRICK_PATH = "/account/logo.css"
STYLESHEET_PATH = "/static/site.css"
PUBLIC = "public, max-age=3600"


def attack(cdn: Cdn, path: str = TRICK_PATH) -> Response:
    """The customer opens the attacker's link; then the attacker opens it, not logged in."""
    cdn.get(Request(path, logged_in_user="priya"))
    return cdn.get(Request(path))


class ReproduceProblem(unittest.TestCase):
    def test_attacker_reads_the_customers_account_page_without_logging_in(self):
        stolen = attack(Cdn(OriginalShop(), naive_may_cache))
        self.assertEqual((stolen.status, stolen.body), (200, "account of priya"))


class FixEachSideAlone(unittest.TestCase):
    def test_fixed_app_is_safe_behind_the_original_cdn(self):
        cdn = Cdn(FixedShop(), naive_may_cache)
        self.assertEqual(attack(cdn).status, 404)
        self.assertEqual(cdn.stored, {})

    def test_fixed_cdn_protects_the_original_app(self):
        cdn = Cdn(OriginalShop(), may_cache)
        self.assertEqual(attack(cdn).status, 401)
        self.assertEqual(cdn.stored, {})


class FixBothSides(unittest.TestCase):
    def setUp(self) -> None:
        self.cdn = Cdn(FixedShop(), may_cache)

    def test_path_tricks_never_return_the_account_page(self):
        for path in ("/account/x.css", "/account/x.CSS", "/account;x.css", "/account%2Fx.css",
                     "/account/x.png", "/account.js"):
            with self.subTest(path=path):
                self.assertNotIn("priya", attack(self.cdn, path).body)

    def test_customer_still_sees_their_own_account(self):
        response = self.cdn.get(Request("/account", logged_in_user="priya"))
        self.assertEqual(response.body, "account of priya")

    def test_two_customers_each_see_their_own_account(self):
        self.cdn.get(Request("/account", logged_in_user="priya"))
        response = self.cdn.get(Request("/account", logged_in_user="omar"))
        self.assertEqual(response.body, "account of omar")

    def test_real_stylesheet_is_still_cached(self):
        self.cdn.get(Request(STYLESHEET_PATH))
        self.assertIn(STYLESHEET_PATH, self.cdn.stored)


class FixCacheRule(unittest.TestCase):
    def test_html_under_a_css_name_is_not_cached_even_if_marked_public(self):
        response = Response(200, "<html>", "text/html", PUBLIC)
        self.assertFalse(may_cache(Request("/page.css"), response))

    def test_css_without_a_public_header_is_not_cached(self):
        self.assertFalse(may_cache(Request("/a.css"), Response(200, "a{}", "text/css", "")))

    def test_contradicting_header_is_treated_as_private(self):
        response = Response(200, "a{}", "text/css", "public, no-store")
        self.assertFalse(may_cache(Request("/a.css"), response))

    def test_charset_and_upper_case_do_not_prevent_caching(self):
        response = Response(200, "a{}", "Text/CSS; charset=utf-8", "Public, Max-Age=60")
        self.assertTrue(may_cache(Request("/a.css"), response))

    def test_error_response_is_not_cached(self):
        self.assertFalse(may_cache(Request("/a.css"), Response(404, "", "text/css", PUBLIC)))


if __name__ == "__main__":
    unittest.main()
