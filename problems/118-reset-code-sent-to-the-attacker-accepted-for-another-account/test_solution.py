import unittest

from solution import (CODE_DIGITS, CODE_LIFETIME_SECONDS, MAX_WRONG_ATTEMPTS, PURPOSE_CONFIRM_EMAIL,
                      PURPOSE_RESET_PASSWORD, CodeStore, NaiveCodeStore, naive_reset_password,
                      random_code, reset_password)

ATTACKER = "mallory@example.com"
VICTIM = "alice@example.com"


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class CountingCodes:
    """Predictable codes for the tests: 000001, 000002, ..."""

    def __init__(self) -> None:
        self.last_number = 0

    def __call__(self) -> str:
        self.last_number += 1
        return f"{self.last_number:06d}"


def old_passwords() -> dict[str, str]:
    return {ATTACKER: "old-mallory", VICTIM: "old-alice"}


class ReproduceProblem(unittest.TestCase):
    def test_attackers_own_code_changes_the_victims_password(self):
        store = NaiveCodeStore(CountingCodes())
        passwords = old_passwords()
        code_from_own_mailbox = store.issue(ATTACKER)
        self.assertTrue(naive_reset_password(store, passwords, VICTIM, code_from_own_mailbox, "stolen"))
        self.assertEqual(passwords[VICTIM], "stolen")


class CodeStoreTestCase(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.store = CodeStore(self.clock, CountingCodes())
        self.passwords = old_passwords()


class FixCodeBelongsToOneAccount(CodeStoreTestCase):
    def test_attackers_own_code_is_refused_for_the_victim(self):
        code = self.store.issue(ATTACKER, PURPOSE_RESET_PASSWORD)
        self.assertFalse(reset_password(self.store, self.passwords, VICTIM, code, "stolen"))
        self.assertEqual(self.passwords, old_passwords())

    def test_refused_even_while_the_victim_has_a_code_too(self):
        self.store.issue(VICTIM, PURPOSE_RESET_PASSWORD)
        code = self.store.issue(ATTACKER, PURPOSE_RESET_PASSWORD)
        self.assertFalse(reset_password(self.store, self.passwords, VICTIM, code, "stolen"))

    def test_owner_can_reset_the_password(self):
        code = self.store.issue(VICTIM, PURPOSE_RESET_PASSWORD)
        self.assertTrue(reset_password(self.store, self.passwords, VICTIM, code, "new"))
        self.assertEqual(self.passwords[VICTIM], "new")

    def test_code_for_another_purpose_is_refused(self):
        code = self.store.issue(VICTIM, PURPOSE_CONFIRM_EMAIL)
        self.assertFalse(reset_password(self.store, self.passwords, VICTIM, code, "new"))


class FixCodeLifetime(CodeStoreTestCase):
    def check_victim_code(self, code: str) -> bool:
        return self.store.check(VICTIM, PURPOSE_RESET_PASSWORD, code)

    def test_code_works_only_once(self):
        code = self.store.issue(VICTIM, PURPOSE_RESET_PASSWORD)
        self.assertTrue(self.check_victim_code(code))
        self.assertFalse(self.check_victim_code(code))

    def test_code_works_until_just_before_it_expires(self):
        code = self.store.issue(VICTIM, PURPOSE_RESET_PASSWORD)
        self.clock.now = CODE_LIFETIME_SECONDS - 1
        self.assertTrue(self.check_victim_code(code))

    def test_expired_code_is_refused(self):
        code = self.store.issue(VICTIM, PURPOSE_RESET_PASSWORD)
        self.clock.now = CODE_LIFETIME_SECONDS
        self.assertFalse(self.check_victim_code(code))

    def test_new_code_replaces_the_old_one(self):
        old_code = self.store.issue(VICTIM, PURPOSE_RESET_PASSWORD)
        new_code = self.store.issue(VICTIM, PURPOSE_RESET_PASSWORD)
        self.assertFalse(self.check_victim_code(old_code))
        self.assertTrue(self.check_victim_code(new_code))

    def test_code_is_thrown_away_after_too_many_wrong_guesses(self):
        code = self.store.issue(VICTIM, PURPOSE_RESET_PASSWORD)
        for _ in range(MAX_WRONG_ATTEMPTS):
            self.assertFalse(self.check_victim_code("999999"))
        self.assertFalse(self.check_victim_code(code))

    def test_non_ascii_input_is_refused_without_a_crash(self):
        self.store.issue(VICTIM, PURPOSE_RESET_PASSWORD)
        self.assertFalse(self.check_victim_code("１２３４５６"))

    def test_random_codes_always_have_six_digits(self):
        for _ in range(100):
            self.assertRegex(random_code(), rf"^[0-9]{{{CODE_DIGITS}}}$")


if __name__ == "__main__":
    unittest.main()
