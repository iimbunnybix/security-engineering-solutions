import unittest

from solution import (
    SESSION_COOKIE,
    STATUS_FORBIDDEN,
    STATUS_SWITCHING_PROTOCOLS,
    STATUS_UNAUTHORIZED,
    ChatServer,
    HandshakeRequest,
    accept,
    is_allowed_origin,
    naive_accept,
)

SHOP_ORIGIN = "https://shop.example"
ATTACKER_ORIGIN = "https://free-prizes.example"
VISITOR_SESSION = "visitor-session"
PRIVATE_MESSAGES = ["My new address is 4 Lake Road"]


def make_server() -> ChatServer:
    return ChatServer({VISITOR_SESSION: "asha"}, {"asha": PRIVATE_MESSAGES})


class VisitorBrowser:
    """Behaves like a browser: adds the cookie and the true Origin itself."""

    def __init__(self, session: str) -> None:
        self.cookies = {SESSION_COOKIE: session}

    def handshake_from(self, page_origin: str) -> HandshakeRequest:
        """The page chooses where to connect, but not these two values."""
        return HandshakeRequest(origin=page_origin, cookies=dict(self.cookies))


class ReproduceProblem(unittest.TestCase):
    def test_another_website_can_read_the_visitors_chat(self):
        request = VisitorBrowser(VISITOR_SESSION).handshake_from(ATTACKER_ORIGIN)
        response = naive_accept(make_server(), request)
        self.assertEqual(response.status, STATUS_SWITCHING_PROTOCOLS)
        self.assertEqual(response.messages, PRIVATE_MESSAGES)


class FixChecksTheOrigin(unittest.TestCase):
    def test_another_website_is_refused_and_gets_no_messages(self):
        request = VisitorBrowser(VISITOR_SESSION).handshake_from(ATTACKER_ORIGIN)
        response = accept(make_server(), request)
        self.assertEqual(response.status, STATUS_FORBIDDEN)
        self.assertEqual(response.messages, [])

    def test_our_own_pages_can_still_open_the_chat(self):
        for origin in (SHOP_ORIGIN, "https://support.shop.example"):
            with self.subTest(origin=origin):
                request = VisitorBrowser(VISITOR_SESSION).handshake_from(origin)
                self.assertEqual(accept(make_server(), request).messages, PRIVATE_MESSAGES)

    def test_our_own_page_without_a_valid_session_is_unauthorized(self):
        request = VisitorBrowser("expired-session").handshake_from(SHOP_ORIGIN)
        self.assertEqual(accept(make_server(), request).status, STATUS_UNAUTHORIZED)

    def test_origin_alone_does_not_log_anyone_in(self):
        request = HandshakeRequest(origin=SHOP_ORIGIN)
        self.assertEqual(accept(make_server(), request).status, STATUS_UNAUTHORIZED)


class FixComparesOriginsExactly(unittest.TestCase):
    def test_look_alike_origins_are_refused(self):
        look_alikes = (
            "https://shop.example.evil.example",
            "https://evilshop.example",
            "https://blog.shop.example",
            "http://shop.example",
            "https://shop.example:8443",
        )
        for origin in look_alikes:
            with self.subTest(origin=origin):
                self.assertFalse(is_allowed_origin(origin))

    def test_missing_empty_and_null_origins_are_refused(self):
        # Sandboxed iframes send the literal text "null".
        for origin in (None, "", "null"):
            with self.subTest(origin=origin):
                self.assertFalse(is_allowed_origin(origin))


if __name__ == "__main__":
    unittest.main()
