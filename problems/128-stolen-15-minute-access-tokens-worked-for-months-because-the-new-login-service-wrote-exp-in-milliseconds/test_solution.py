import unittest

from solution import (
    ACCESS_TOKEN_LIFETIME_SECONDS,
    CLOCK_LEEWAY_SECONDS,
    MAX_TOKEN_LIFETIME_SECONDS,
    InvalidToken,
    check_time_claims,
    is_valid,
    issue,
    naive_is_valid,
    naive_issue,
)

LOGIN_TIME_SECONDS = 1_800_000_000
LOGIN_TIME_MILLISECONDS = LOGIN_TIME_SECONDS * 1000
NINETY_DAYS_SECONDS = 90 * 24 * 60 * 60
USER = "user-42"


def token_with(issued_at: object, expires_at: object) -> dict:
    return {"sub": USER, "iat": issued_at, "exp": expires_at}


class ReproduceProblem(unittest.TestCase):
    def test_millisecond_token_is_still_valid_ninety_days_later(self):
        claims = naive_issue(USER, LOGIN_TIME_MILLISECONDS)
        self.assertTrue(naive_is_valid(claims, LOGIN_TIME_SECONDS + NINETY_DAYS_SECONDS))

    def test_millisecond_expiry_is_tens_of_thousands_of_years_away(self):
        claims = naive_issue(USER, LOGIN_TIME_MILLISECONDS)
        years_left = (claims["exp"] - LOGIN_TIME_SECONDS) / (365.25 * 24 * 60 * 60)
        self.assertGreater(years_left, 50_000)


class FixVerifierRejectsImplausibleTokens(unittest.TestCase):
    def test_millisecond_token_is_rejected_at_once(self):
        claims = naive_issue(USER, LOGIN_TIME_MILLISECONDS)
        self.assertFalse(is_valid(claims, LOGIN_TIME_SECONDS))

    def test_millisecond_token_is_reported_as_issued_in_the_future(self):
        claims = naive_issue(USER, LOGIN_TIME_MILLISECONDS)
        with self.assertRaisesRegex(InvalidToken, "future"):
            check_time_claims(claims, LOGIN_TIME_SECONDS)

    def test_millisecond_exp_with_second_iat_is_rejected_as_too_long(self):
        claims = token_with(LOGIN_TIME_SECONDS, LOGIN_TIME_MILLISECONDS)
        with self.assertRaisesRegex(InvalidToken, "lifetime"):
            check_time_claims(claims, LOGIN_TIME_SECONDS)

    def test_lifetime_just_at_the_maximum_is_allowed(self):
        claims = token_with(LOGIN_TIME_SECONDS, LOGIN_TIME_SECONDS + MAX_TOKEN_LIFETIME_SECONDS)
        self.assertTrue(is_valid(claims, LOGIN_TIME_SECONDS))

    def test_missing_exp_is_rejected(self):
        self.assertFalse(is_valid({"sub": USER, "iat": LOGIN_TIME_SECONDS}, LOGIN_TIME_SECONDS))

    def test_string_and_bool_claims_are_rejected(self):
        self.assertFalse(is_valid(token_with(str(LOGIN_TIME_SECONDS), LOGIN_TIME_SECONDS + 60),
                                  LOGIN_TIME_SECONDS))
        self.assertFalse(is_valid(token_with(True, LOGIN_TIME_SECONDS + 60), LOGIN_TIME_SECONDS))

    def test_exp_before_iat_is_rejected(self):
        claims = token_with(LOGIN_TIME_SECONDS, LOGIN_TIME_SECONDS - 1)
        self.assertFalse(is_valid(claims, LOGIN_TIME_SECONDS))


class FixSecondsIssuer(unittest.TestCase):
    def test_fresh_token_is_valid(self):
        self.assertTrue(is_valid(issue(USER, LOGIN_TIME_SECONDS), LOGIN_TIME_SECONDS))

    def test_token_expires_after_fifteen_minutes_plus_leeway(self):
        claims = issue(USER, LOGIN_TIME_SECONDS)
        expiry = LOGIN_TIME_SECONDS + ACCESS_TOKEN_LIFETIME_SECONDS
        self.assertTrue(is_valid(claims, expiry + CLOCK_LEEWAY_SECONDS - 1))
        self.assertFalse(is_valid(claims, expiry + CLOCK_LEEWAY_SECONDS))

    def test_issuer_clock_slightly_ahead_is_tolerated(self):
        claims = issue(USER, LOGIN_TIME_SECONDS + CLOCK_LEEWAY_SECONDS)
        self.assertTrue(is_valid(claims, LOGIN_TIME_SECONDS))

    def test_fractional_login_time_is_written_as_whole_seconds(self):
        claims = issue(USER, LOGIN_TIME_SECONDS + 0.75)
        self.assertEqual(claims["iat"], LOGIN_TIME_SECONDS)


if __name__ == "__main__":
    unittest.main()
