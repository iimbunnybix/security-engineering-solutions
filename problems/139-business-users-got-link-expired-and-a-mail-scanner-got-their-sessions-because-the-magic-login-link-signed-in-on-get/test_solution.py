import unittest

from solution import TOKEN_LIFETIME_SECONDS, MagicLinkService

USER = "asha@bigcorp.example"


class FakeClock:
    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now


class FakeMailScanner:
    """A mail gateway that GETs every link in an email before delivering it."""

    def scan(self, get_handler, token: str):
        return get_handler(token)


def new_service():
    clock = FakeClock()
    return MagicLinkService(clock), clock


class ReproduceProblem(unittest.TestCase):
    def test_scanner_receives_the_users_session(self):
        service, _ = new_service()
        token = service.issue(USER)
        scanned = FakeMailScanner().scan(service.naive_get, token)
        self.assertEqual(scanned.session_for, USER)

    def test_user_then_sees_link_expired(self):
        service, _ = new_service()
        token = service.issue(USER)
        FakeMailScanner().scan(service.naive_get, token)
        self.assertEqual(service.naive_get(token).status, 410)


class FixSafeGet(unittest.TestCase):
    def test_scanner_get_issues_no_session(self):
        service, _ = new_service()
        token = service.issue(USER)
        scanned = FakeMailScanner().scan(service.confirm_page, token)
        self.assertIsNone(scanned.session_for)

    def test_user_can_still_sign_in_after_the_scanner(self):
        service, _ = new_service()
        token = service.issue(USER)
        FakeMailScanner().scan(service.confirm_page, token)
        self.assertEqual(service.confirm_page(token).status, 200)
        self.assertEqual(service.complete(token).session_for, USER)

    def test_get_can_be_repeated_without_using_the_token(self):
        service, _ = new_service()
        token = service.issue(USER)
        for _ in range(5):
            service.confirm_page(token)
        self.assertEqual(service.complete(token).session_for, USER)


class FixOneTimeAndShortLived(unittest.TestCase):
    def test_second_post_with_the_same_token_is_refused(self):
        service, _ = new_service()
        token = service.issue(USER)
        service.complete(token)
        second = service.complete(token)
        self.assertEqual(second.status, 410)
        self.assertIsNone(second.session_for)

    def test_expired_token_is_refused(self):
        service, clock = new_service()
        token = service.issue(USER)
        clock.now += TOKEN_LIFETIME_SECONDS
        self.assertEqual(service.complete(token).status, 410)
        self.assertEqual(service.confirm_page(token).status, 410)

    def test_unknown_token_is_refused(self):
        service, _ = new_service()
        self.assertEqual(service.complete("made-up-token").status, 410)

    def test_tokens_are_unique_per_request(self):
        service, _ = new_service()
        self.assertNotEqual(service.issue(USER), service.issue(USER))


if __name__ == "__main__":
    unittest.main()
