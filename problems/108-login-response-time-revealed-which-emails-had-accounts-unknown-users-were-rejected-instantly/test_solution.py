import secrets
import unittest

from solution import (LOGIN_FAILED, LOGIN_OK, FakeClock, LoginService, PasswordHasher,
                      UserStore, naive_login, response_time)

CUSTOMER_EMAIL = "asha@example.com"
SSO_EMAIL = "ops@example.com"
UNKNOWN_EMAIL = "nobody@example.com"


def make_world():
    """A clock, hasher and store with one password user and one SSO-only user."""
    clock = FakeClock()
    hasher = PasswordHasher(clock)
    password = secrets.token_urlsafe(12)  # built at runtime, never a literal
    store = UserStore({CUSTOMER_EMAIL: hasher.hash(password), SSO_EMAIL: None})
    return clock, hasher, store, password


class ReproduceProblem(unittest.TestCase):
    def test_unknown_email_is_answered_without_any_hash_work(self):
        clock, hasher, store, _ = make_world()
        result, seconds = response_time(clock, naive_login, UNKNOWN_EMAIL, "guess", store, hasher)
        self.assertEqual(result, LOGIN_FAILED)
        self.assertEqual(seconds, 0.0)

    def test_known_email_takes_measurably_longer_with_same_message(self):
        clock, hasher, store, _ = make_world()
        known, known_seconds = response_time(clock, naive_login, CUSTOMER_EMAIL, "guess",
                                             store, hasher)
        unknown, unknown_seconds = response_time(clock, naive_login, UNKNOWN_EMAIL, "guess",
                                                 store, hasher)
        self.assertEqual(known, unknown)
        self.assertGreater(known_seconds - unknown_seconds, 0.05)


class FixConstantWork(unittest.TestCase):
    def test_unknown_and_known_emails_take_the_same_time(self):
        clock, hasher, store, _ = make_world()
        service = LoginService(store, hasher)
        _, known_seconds = response_time(clock, service.login, CUSTOMER_EMAIL, "guess")
        _, unknown_seconds = response_time(clock, service.login, UNKNOWN_EMAIL, "guess")
        self.assertAlmostEqual(known_seconds, unknown_seconds)

    def test_sso_only_user_takes_the_same_time_as_unknown(self):
        clock, hasher, store, _ = make_world()
        service = LoginService(store, hasher)
        _, sso_seconds = response_time(clock, service.login, SSO_EMAIL, "guess")
        _, unknown_seconds = response_time(clock, service.login, UNKNOWN_EMAIL, "guess")
        self.assertAlmostEqual(sso_seconds, unknown_seconds)

    def test_every_failure_has_the_same_message(self):
        _, hasher, store, _ = make_world()
        service = LoginService(store, hasher)
        for email in (CUSTOMER_EMAIL, SSO_EMAIL, UNKNOWN_EMAIL):
            with self.subTest(email=email):
                self.assertEqual(service.login(email, "guess"), LOGIN_FAILED)


class FixStillAuthenticates(unittest.TestCase):
    def test_correct_password_logs_in(self):
        _, hasher, store, password = make_world()
        self.assertEqual(LoginService(store, hasher).login(CUSTOMER_EMAIL, password), LOGIN_OK)

    def test_email_case_and_spaces_are_ignored(self):
        _, hasher, store, password = make_world()
        service = LoginService(store, hasher)
        self.assertEqual(service.login("  Asha@Example.com ", password), LOGIN_OK)

    def test_unknown_email_never_logs_in_even_with_the_dummy_password(self):
        _, hasher, store, _ = make_world()
        service = LoginService(store, hasher)
        # Even if someone learned the dummy's input, there is no user to log in as.
        self.assertEqual(service.login(UNKNOWN_EMAIL, ""), LOGIN_FAILED)


if __name__ == "__main__":
    unittest.main()
