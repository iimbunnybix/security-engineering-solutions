import unittest
from urllib.parse import parse_qs

from solution import (HeaderInjectionError, header_values, language_switch,
                      naive_language_switch, parse_response, safe_serialize,
                      validate_header)

ATTACKER_SESSION = "attacker-session-0001"


def decoded_params(query: str) -> tuple[str, str]:
    """Decode the query string the way the web framework does (%0D%0A -> CR LF)."""
    params = parse_qs(query)
    return params["to"][0], params["next"][0]


COOKIE_LINK = f"to=fr%0D%0ASet-Cookie:%20session={ATTACKER_SESSION}&next=/cart"
SPLIT_LINK = "to=fr&next=/cart%0D%0AContent-Length:%2024%0D%0A%0D%0A<h1>Enter%20your%20card</h1>"


class ReproduceProblem(unittest.TestCase):
    def test_link_adds_the_attackers_session_cookie(self):
        headers, _ = parse_response(naive_language_switch(*decoded_params(COOKIE_LINK)))
        self.assertIn(f"session={ATTACKER_SESSION}; Path=/", header_values(headers, "Set-Cookie"))

    def test_link_ends_the_headers_and_writes_its_own_page(self):
        headers, body = parse_response(naive_language_switch(*decoded_params(SPLIT_LINK)))
        self.assertTrue(body.startswith("<h1>Enter your card</h1>"))
        self.assertEqual(header_values(headers, "Set-Cookie"), [])


class FixLanguageSwitch(unittest.TestCase):
    def test_normal_switch_sets_the_language_and_redirects(self):
        headers, _ = parse_response(language_switch("fr", "/cart?step=2"))
        self.assertEqual(header_values(headers, "Location"), ["/cart?step=2"])
        self.assertEqual(header_values(headers, "Set-Cookie"), ["lang=fr; Path=/; SameSite=Lax"])

    def test_cookie_injection_link_gets_the_default_language_and_no_extra_cookie(self):
        headers, _ = parse_response(language_switch(*decoded_params(COOKIE_LINK)))
        self.assertEqual(header_values(headers, "Set-Cookie"), ["lang=en; Path=/; SameSite=Lax"])

    def test_newlines_in_the_redirect_target_are_percent_encoded(self):
        headers, body = parse_response(language_switch(*decoded_params(SPLIT_LINK)))
        location = header_values(headers, "Location")[0]
        self.assertTrue(location.startswith("/cart%0D%0AContent-Length:%2024%0D%0A%0D%0A"))
        self.assertEqual(body, "")

    def test_response_has_exactly_three_headers_for_every_attack(self):
        for link in (COOKIE_LINK, SPLIT_LINK):
            headers, _ = parse_response(language_switch(*decoded_params(link)))
            self.assertEqual([name for name, _ in headers], ["Location", "Set-Cookie", "Content-Length"])

    def test_redirect_to_another_site_falls_back_to_home(self):
        for target in ("https://evil.example/", "//evil.example/", "/\\evil.example/"):
            headers, _ = parse_response(language_switch("de", target))
            self.assertEqual(header_values(headers, "Location"), ["/"])

    def test_non_ascii_path_is_encoded_not_rejected(self):
        headers, _ = parse_response(language_switch("es", "/categoría/niños"))
        self.assertEqual(header_values(headers, "Location"), ["/categor%C3%ADa/ni%C3%B1os"])


class FixSerializerRefusesInjection(unittest.TestCase):
    def test_carriage_return_line_feed_in_a_value_is_refused(self):
        with self.assertRaises(HeaderInjectionError):
            safe_serialize("200 OK", [("X-Note", "a\r\nSet-Cookie: x=1")], "")

    def test_bare_line_feed_is_refused(self):
        with self.assertRaises(HeaderInjectionError):
            validate_header("X-Note", "a\nb")

    def test_nul_byte_is_refused(self):
        with self.assertRaises(HeaderInjectionError):
            validate_header("X-Note", "a\x00b")

    def test_colon_or_space_in_a_header_name_is_refused(self):
        for name in ("X-Note: injected", "Set-Cookie\r\n", ""):
            with self.assertRaises(HeaderInjectionError):
                validate_header(name, "value")

    def test_tab_inside_a_value_is_allowed(self):
        validate_header("X-Note", "a\tb")


if __name__ == "__main__":
    unittest.main()
