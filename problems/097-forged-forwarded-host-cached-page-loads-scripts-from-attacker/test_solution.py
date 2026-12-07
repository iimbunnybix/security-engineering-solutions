import unittest

from solution import (CANONICAL_HOST, NaiveSharedCache, Request, Response, SafeSharedCache,
                      handle, naive_handle, serve_through_cache)

PRODUCT_PATH = "/products/42"
# Harmless marker host on the reserved .test TLD; it never resolves.
MARKER_HOST = "poison-marker.test"
CANONICAL_SCRIPT = f'src="https://{CANONICAL_HOST}/static/app.js"'
MARKER_SCRIPT = f'src="https://{MARKER_HOST}/static/app.js"'


def visitor_request() -> Request:
    """An ordinary browser request through the CDN."""
    return Request("GET", PRODUCT_PATH, {"Host": CANONICAL_HOST})


def forged_request(forwarded_host: str = MARKER_HOST) -> Request:
    """The attacker's single request with a forged X-Forwarded-Host."""
    return Request("GET", PRODUCT_PATH,
                   {"Host": CANONICAL_HOST, "X-Forwarded-Host": forwarded_host})


class ReproduceProblem(unittest.TestCase):
    def test_forged_header_changes_script_host(self):
        response = naive_handle(forged_request())
        self.assertIn(MARKER_SCRIPT, response.body)

    def test_one_forged_request_poisons_the_page_for_every_visitor(self):
        cache = NaiveSharedCache()
        serve_through_cache(cache, naive_handle, forged_request())
        for _ in range(3):
            page = serve_through_cache(cache, naive_handle, visitor_request())
            self.assertIn(MARKER_SCRIPT, page.body)

    def test_canonical_link_is_poisoned_too(self):
        response = naive_handle(forged_request())
        self.assertIn(f'href="https://{MARKER_HOST}{PRODUCT_PATH}"', response.body)


class FixAllowListedHost(unittest.TestCase):
    def test_forged_forwarded_host_falls_back_to_canonical_host(self):
        response = handle(forged_request())
        self.assertIn(CANONICAL_SCRIPT, response.body)
        self.assertNotIn(MARKER_HOST, response.body)

    def test_forged_host_header_falls_back_to_canonical_host(self):
        response = handle(Request("GET", PRODUCT_PATH, {"Host": MARKER_HOST}))
        self.assertNotIn(MARKER_HOST, response.body)

    def test_allow_listed_forwarded_host_is_used(self):
        response = handle(forged_request("www.shop.example"))
        self.assertIn('src="https://www.shop.example/static/app.js"', response.body)

    def test_allow_listed_host_matches_case_insensitively(self):
        response = handle(forged_request("  WWW.Shop.Example "))
        self.assertIn('src="https://www.shop.example/static/app.js"', response.body)

    def test_lookalike_hosts_are_not_on_the_allow_list(self):
        for lookalike in ("shop.example.poison-marker.test", "evilshop.example",
                          "shop.example@poison-marker.test", "shop.example/poison-marker.test"):
            with self.subTest(lookalike=lookalike):
                self.assertIn(CANONICAL_SCRIPT, handle(forged_request(lookalike)).body)

    def test_missing_headers_use_canonical_host(self):
        self.assertIn(CANONICAL_SCRIPT, handle(Request("GET", PRODUCT_PATH)).body)

    def test_response_declares_the_headers_it_depends_on(self):
        self.assertEqual(handle(visitor_request()).headers["Vary"], "X-Forwarded-Host, Host")

    def test_forged_request_through_cache_cannot_poison_visitors(self):
        cache = SafeSharedCache()
        serve_through_cache(cache, handle, forged_request())
        page = serve_through_cache(cache, handle, visitor_request())
        self.assertIn(CANONICAL_SCRIPT, page.body)


class FixVaryAwareCache(unittest.TestCase):
    def test_variant_for_one_forwarded_host_is_not_served_to_others(self):
        cache = SafeSharedCache()
        serve_through_cache(cache, handle, forged_request("www.shop.example"))
        page = serve_through_cache(cache, handle, visitor_request())
        self.assertIn(CANONICAL_SCRIPT, page.body)

    def test_same_variant_is_served_from_cache(self):
        cache = SafeSharedCache()
        first = serve_through_cache(cache, handle, visitor_request())
        second = serve_through_cache(cache, handle, visitor_request())
        self.assertIs(first, second)

    def test_cache_keys_on_vary_even_with_the_naive_page_logic(self):
        # Defence in depth: if the app at least declares Vary, a forged
        # header can no longer leak into other visitors' cached copy.
        def naive_but_declares_vary(request: Request) -> Response:
            response = naive_handle(request)
            response.headers["Vary"] = "X-Forwarded-Host"
            return response

        cache = SafeSharedCache()
        serve_through_cache(cache, naive_but_declares_vary, forged_request())
        page = serve_through_cache(cache, naive_but_declares_vary, visitor_request())
        self.assertNotIn(MARKER_HOST, page.body)

    def test_vary_star_response_is_never_stored(self):
        cache = SafeSharedCache()
        cache.store(visitor_request(), Response(200, "personal", {"Vary": "*"}))
        self.assertIsNone(cache.lookup(visitor_request()))

    def test_error_responses_are_not_stored(self):
        cache = SafeSharedCache()
        cache.store(visitor_request(), Response(500, "oops"))
        self.assertIsNone(cache.lookup(visitor_request()))


if __name__ == "__main__":
    unittest.main()
