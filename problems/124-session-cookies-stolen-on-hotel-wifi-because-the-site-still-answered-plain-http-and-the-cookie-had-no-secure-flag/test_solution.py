import unittest
from dataclasses import dataclass, field
from typing import Callable

from solution import (
    HOST_PREFIX,
    HSTS_MAX_AGE_SECONDS,
    SECURE_COOKIE_NAME,
    Cookie,
    Response,
    naive_handle,
    secure_handle,
    session_cookie,
    validate_host_prefixed,
)

ONE_DAY_SECONDS = 86_400

# --- A tiny fake browser that follows the cookie and HSTS rules real browsers
# use. It records what each request puts on the network, so the tests can
# check what an eavesdropper on hotel wifi would see.

Server = Callable[[str, bool], Response]


@dataclass
class WireRequest:
    """What actually left the machine for one request."""
    scheme: str
    cookies_sent: dict[str, str]


@dataclass
class FakeBrowser:
    server: Server
    clock_seconds: float = 0.0
    cookie_jar: dict[str, Cookie] = field(default_factory=dict)
    hsts_expires_at: float | None = None
    wire_log: list[WireRequest] = field(default_factory=list)

    def visit(self, scheme: str, logging_in: bool = False) -> Response:
        """Load the shop's home page with the given scheme."""
        scheme = self._upgrade_if_hsts(scheme)
        sent = self._cookies_for(scheme)
        self.wire_log.append(WireRequest(scheme, sent))
        response = self.server(scheme, logging_in)
        self._store_cookies(scheme, response)
        self._remember_hsts(scheme, response)
        return response

    def _upgrade_if_hsts(self, scheme: str) -> str:
        """A remembered HSTS policy turns http into https before sending anything."""
        if scheme == "http" and self.hsts_expires_at is not None and self.clock_seconds < self.hsts_expires_at:
            return "https"
        return scheme

    def _cookies_for(self, scheme: str) -> dict[str, str]:
        sent: dict[str, str] = {}
        for cookie in self.cookie_jar.values():
            # Secure cookies are only attached to https requests.
            if cookie.secure and scheme != "https":
                continue
            sent[cookie.name] = cookie.value
        return sent

    def _store_cookies(self, scheme: str, response: Response) -> None:
        for cookie in response.cookies:
            # Browsers refuse Secure cookies from http, and __Host- cookies
            # that break the prefix rules.
            if cookie.secure and scheme != "https":
                continue
            if cookie.name.startswith(HOST_PREFIX) and (not cookie.secure or cookie.path != "/" or cookie.domain):
                continue
            self.cookie_jar[cookie.name] = cookie

    def _remember_hsts(self, scheme: str, response: Response) -> None:
        """HSTS is only honoured when it arrives over https (RFC 6797)."""
        header = response.headers.get("Strict-Transport-Security")
        if scheme != "https" or header is None:
            return
        max_age = int(header.split("max-age=")[1].split(";")[0])
        self.hsts_expires_at = self.clock_seconds + max_age


def eavesdropped_cookies(browser: FakeBrowser) -> dict[str, str]:
    """Everything a passive attacker on the network could read: http requests only."""
    stolen: dict[str, str] = {}
    for request in browser.wire_log:
        if request.scheme == "http":
            stolen.update(request.cookies_sent)
    return stolen


# --- Tests


def logged_in_browser(server) -> FakeBrowser:
    """The customer logs in at home over https."""
    browser = FakeBrowser(server)
    browser.visit("https", logging_in=True)
    return browser


def hotel_wifi_http_visit(browser: FakeBrowser) -> None:
    """A day later, on hotel wifi, something loads http://shop.example/."""
    browser.clock_seconds += ONE_DAY_SECONDS
    browser.visit("http")


class ReproduceProblem(unittest.TestCase):
    def test_session_cookie_is_sent_over_http_and_can_be_sniffed(self):
        browser = logged_in_browser(naive_handle)
        hotel_wifi_http_visit(browser)
        self.assertIn("session", eavesdropped_cookies(browser))

    def test_stolen_value_is_the_live_session_token(self):
        browser = logged_in_browser(naive_handle)
        hotel_wifi_http_visit(browser)
        self.assertEqual(eavesdropped_cookies(browser)["session"], browser.cookie_jar["session"].value)

    def test_naive_server_serves_pages_on_http(self):
        self.assertEqual(naive_handle("http", logging_in=False).status, 200)


class FixCookieNeverLeaks(unittest.TestCase):
    def test_nothing_is_sniffed_after_an_http_visit(self):
        browser = logged_in_browser(secure_handle)
        hotel_wifi_http_visit(browser)
        self.assertEqual(eavesdropped_cookies(browser), {})

    def test_hsts_upgrades_the_http_visit_to_https(self):
        browser = logged_in_browser(secure_handle)
        hotel_wifi_http_visit(browser)
        self.assertEqual(browser.wire_log[-1].scheme, "https")

    def test_secure_flag_protects_even_without_hsts(self):
        browser = logged_in_browser(secure_handle)
        browser.hsts_expires_at = None  # e.g. HSTS was never received or expired
        hotel_wifi_http_visit(browser)
        self.assertEqual(browser.wire_log[-1].cookies_sent, {})

    def test_session_cookie_has_all_hardening_attributes(self):
        cookie = session_cookie("token")
        self.assertEqual(cookie.name, SECURE_COOKIE_NAME)
        self.assertTrue(cookie.secure)
        self.assertTrue(cookie.http_only)
        self.assertEqual(cookie.same_site, "Lax")
        self.assertIsNone(cookie.domain)


class FixHttpOnlyRedirects(unittest.TestCase):
    def test_http_gets_a_redirect_to_https(self):
        response = secure_handle("http", logging_in=False)
        self.assertEqual(response.status, 301)
        self.assertTrue(response.headers["Location"].startswith("https://"))

    def test_http_never_sets_a_cookie_even_on_login(self):
        self.assertEqual(secure_handle("http", logging_in=True).cookies, [])

    def test_https_sends_one_year_hsts(self):
        response = secure_handle("https", logging_in=False)
        self.assertEqual(response.headers["Strict-Transport-Security"], f"max-age={HSTS_MAX_AGE_SECONDS}")

    def test_hsts_sent_over_http_would_be_ignored_by_the_browser(self):
        def forged_http_hsts(scheme: str, logging_in: bool):
            response = naive_handle(scheme, logging_in)
            response.headers["Strict-Transport-Security"] = "max-age=100"
            return response
        browser = FakeBrowser(forged_http_hsts)
        browser.visit("http")
        self.assertIsNone(browser.hsts_expires_at)

    def test_hsts_expires_after_max_age(self):
        browser = logged_in_browser(secure_handle)
        browser.clock_seconds += HSTS_MAX_AGE_SECONDS
        browser.visit("http")
        self.assertEqual(browser.wire_log[-1].scheme, "http")


class HostPrefixRules(unittest.TestCase):
    def test_host_cookie_without_secure_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_host_prefixed(Cookie(SECURE_COOKIE_NAME, "v", secure=False))

    def test_host_cookie_with_domain_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_host_prefixed(Cookie(SECURE_COOKIE_NAME, "v", secure=True, domain="shop.example"))

    def test_host_cookie_with_narrow_path_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_host_prefixed(Cookie(SECURE_COOKIE_NAME, "v", secure=True, path="/account"))

    def test_browser_drops_a_host_cookie_that_breaks_the_rules(self):
        def bad_server(scheme: str, logging_in: bool):
            response = secure_handle(scheme, False)
            response.cookies.append(Cookie(SECURE_COOKIE_NAME, "v", secure=True, domain="shop.example"))
            return response
        browser = FakeBrowser(bad_server)
        browser.visit("https")
        self.assertEqual(browser.cookie_jar, {})

    def test_unprefixed_cookie_is_not_checked(self):
        validate_host_prefixed(Cookie("theme", "dark"))


if __name__ == "__main__":
    unittest.main()
