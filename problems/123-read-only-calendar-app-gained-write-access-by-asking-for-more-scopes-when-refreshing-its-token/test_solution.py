import unittest

from solution import (
    ACCESS_TOKEN_LIFETIME_SECONDS,
    AuthorizationServer,
    OAuthError,
    can_write_calendar,
    parse_scope,
)

APP = "scheduling-app"
OTHER_APP = "other-app"
USER = "user-17"


class FakeClock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


def server_with_read_only_consent() -> tuple[AuthorizationServer, str]:
    """The user approved read access only."""
    server = AuthorizationServer(FakeClock())
    refresh_token = server.record_consent(USER, APP, "calendar.read")
    return server, refresh_token


class ReproduceProblem(unittest.TestCase):
    def test_naive_refresh_grants_write_scope_the_user_never_approved(self):
        server, refresh_token = server_with_read_only_consent()
        token = server.naive_refresh(refresh_token, APP, "calendar.read calendar.write")
        self.assertIn("calendar.write", token.scopes)

    def test_app_can_then_edit_the_users_calendar(self):
        server, refresh_token = server_with_read_only_consent()
        token = server.naive_refresh(refresh_token, APP, "calendar.write")
        self.assertTrue(can_write_calendar(server, token.token))


class FixRefreshLimitedToConsent(unittest.TestCase):
    def test_asking_for_more_scope_is_rejected_with_invalid_scope(self):
        server, refresh_token = server_with_read_only_consent()
        with self.assertRaises(OAuthError) as raised:
            server.refresh(refresh_token, APP, "calendar.read calendar.write")
        self.assertEqual(raised.exception.code, "invalid_scope")

    def test_rejected_refresh_issues_no_token(self):
        server, refresh_token = server_with_read_only_consent()
        with self.assertRaises(OAuthError):
            server.refresh(refresh_token, APP, "calendar.write")
        self.assertEqual(server.access_tokens, {})

    def test_omitted_scope_gets_the_original_grant(self):
        server, refresh_token = server_with_read_only_consent()
        token = server.refresh(refresh_token, APP, None)
        self.assertEqual(token.scopes, frozenset({"calendar.read"}))
        self.assertFalse(can_write_calendar(server, token.token))

    def test_client_may_narrow_its_scopes(self):
        server = AuthorizationServer(FakeClock())
        refresh_token = server.record_consent(USER, APP, "calendar.read contacts.read")
        token = server.refresh(refresh_token, APP, "contacts.read")
        self.assertEqual(token.scopes, frozenset({"contacts.read"}))

    def test_narrowing_once_does_not_shrink_the_stored_grant(self):
        server = AuthorizationServer(FakeClock())
        refresh_token = server.record_consent(USER, APP, "calendar.read contacts.read")
        server.refresh(refresh_token, APP, "contacts.read")
        token = server.refresh(refresh_token, APP, None)
        self.assertEqual(token.scopes, frozenset({"calendar.read", "contacts.read"}))


class FixEdgeCases(unittest.TestCase):
    def test_empty_scope_string_is_rejected(self):
        server, refresh_token = server_with_read_only_consent()
        with self.assertRaises(OAuthError) as raised:
            server.refresh(refresh_token, APP, "   ")
        self.assertEqual(raised.exception.code, "invalid_scope")

    def test_duplicate_and_extra_spaces_are_ignored(self):
        server, refresh_token = server_with_read_only_consent()
        token = server.refresh(refresh_token, APP, " calendar.read  calendar.read ")
        self.assertEqual(token.scopes, frozenset({"calendar.read"}))

    def test_scope_names_are_case_sensitive(self):
        server, refresh_token = server_with_read_only_consent()
        with self.assertRaises(OAuthError):
            server.refresh(refresh_token, APP, "Calendar.Read")

    def test_refresh_token_of_another_client_is_refused(self):
        server, refresh_token = server_with_read_only_consent()
        with self.assertRaises(OAuthError) as raised:
            server.refresh(refresh_token, OTHER_APP, None)
        self.assertEqual(raised.exception.code, "invalid_grant")

    def test_unknown_refresh_token_is_refused(self):
        server, _ = server_with_read_only_consent()
        with self.assertRaises(OAuthError):
            server.refresh("not-a-real-token", APP, None)

    def test_access_token_expires_after_its_lifetime(self):
        clock = FakeClock()
        server = AuthorizationServer(clock)
        refresh_token = server.record_consent(USER, APP, "calendar.read calendar.write")
        token = server.refresh(refresh_token, APP, None)
        self.assertTrue(can_write_calendar(server, token.token))
        clock.now += ACCESS_TOKEN_LIFETIME_SECONDS
        self.assertFalse(can_write_calendar(server, token.token))

    def test_parse_scope_distinguishes_omitted_from_empty(self):
        self.assertIsNone(parse_scope(None))
        self.assertEqual(parse_scope(""), frozenset())


if __name__ == "__main__":
    unittest.main()
