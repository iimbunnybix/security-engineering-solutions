import unittest

from solution import (MAX_FAILURES, WINDOW_SECONDS, LoginService, canonical_login_name,
                      case_variants, count_guesses_checked)

EMAIL = "alice@example.com"
PASSWORD = "correct horse battery staple"


def make_service() -> LoginService:
    service = LoginService()
    service.register(EMAIL, PASSWORD, account_id=1)
    return service


def wrong_guesses(count: int) -> list[str]:
    return [f"guess-{index}" for index in range(count)]


class ReproduceProblem(unittest.TestCase):
    def test_changing_case_resets_the_failure_limit(self):
        service = make_service()
        for guess in wrong_guesses(MAX_FAILURES):
            service.naive_login(EMAIL, guess, now=0)
        self.assertEqual(service.naive_login(EMAIL, PASSWORD, now=0), "locked")
        self.assertEqual(service.naive_login("Alice@example.com", PASSWORD, now=0), "ok")

    def test_attacker_checks_far_more_than_five_passwords(self):
        service = make_service()
        variants = case_variants(EMAIL, limit=200)
        checked = count_guesses_checked(service.naive_login, EMAIL, wrong_guesses(1000), variants)
        self.assertEqual(checked, 1000)


class FixSharedKey(unittest.TestCase):
    def test_case_and_space_variants_share_one_counter(self):
        service = make_service()
        for guess in wrong_guesses(MAX_FAILURES):
            service.login(EMAIL, guess, now=0)
        for spelling in ["Alice@example.com", " ALICE@EXAMPLE.COM ", "aLiCe@ExAmPlE.cOm"]:
            with self.subTest(spelling=spelling):
                self.assertEqual(service.login(spelling, PASSWORD, now=0), "locked")

    def test_rotating_spellings_gets_only_five_guesses(self):
        service = make_service()
        variants = case_variants(EMAIL, limit=200)
        checked = count_guesses_checked(service.login, EMAIL, wrong_guesses(1000), variants)
        self.assertEqual(checked, MAX_FAILURES)

    def test_correct_password_with_other_case_works_before_lockout(self):
        service = make_service()
        self.assertEqual(service.login("ALICE@example.com", PASSWORD, now=0), "ok")

    def test_lock_expires_after_the_window(self):
        service = make_service()
        for guess in wrong_guesses(MAX_FAILURES):
            service.login(EMAIL, guess, now=0)
        self.assertEqual(service.login(EMAIL, PASSWORD, now=WINDOW_SECONDS), "ok")

    def test_unknown_accounts_are_also_throttled_case_insensitively(self):
        service = make_service()
        for guess in wrong_guesses(MAX_FAILURES):
            service.login("nobody@example.com", guess, now=0)
        self.assertEqual(service.login("NOBODY@example.com", "x", now=0), "locked")

    def test_canonical_name_folds_case_and_trims_spaces(self):
        self.assertEqual(canonical_login_name("  Alice@Example.COM\t"), EMAIL)


if __name__ == "__main__":
    unittest.main()
