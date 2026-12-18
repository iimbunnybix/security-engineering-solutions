import unittest

from solution import (SETUP_TOKEN_LIFETIME_SECONDS, SHARED_STARTER_PASSWORD, Directory,
                      SetupError)

NEW_ADMIN = "it@new-customer.example"
ATTACKER_PASSWORD = "attacker-chosen-pass"
OWNER_PASSWORD = "correct-horse-battery"
CREATED_AT = 1_000_000.0


class ReproduceProblem(unittest.TestCase):
    def test_anyone_can_log_in_with_the_shared_starter_password(self):
        directory = Directory()
        directory.naive_create_admin(NEW_ADMIN)
        self.assertTrue(directory.login(NEW_ADMIN, SHARED_STARTER_PASSWORD))

    def test_attacker_who_logs_in_first_locks_out_the_real_admin(self):
        directory = Directory()
        directory.naive_create_admin(NEW_ADMIN)
        directory.naive_first_login_change(NEW_ADMIN, SHARED_STARTER_PASSWORD, ATTACKER_PASSWORD)
        self.assertTrue(directory.login(NEW_ADMIN, ATTACKER_PASSWORD))
        self.assertFalse(directory.naive_first_login_change(
            NEW_ADMIN, SHARED_STARTER_PASSWORD, OWNER_PASSWORD))


class FixOneTimeSetupLink(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Directory()
        self.token = self.directory.create_admin(NEW_ADMIN, now=CREATED_AT)

    def test_new_account_accepts_no_password_before_setup(self):
        self.assertFalse(self.directory.login(NEW_ADMIN, SHARED_STARTER_PASSWORD))
        self.assertFalse(self.directory.login(NEW_ADMIN, ""))

    def test_token_holder_sets_the_first_password_and_can_log_in(self):
        email = self.directory.complete_setup(self.token, OWNER_PASSWORD, now=CREATED_AT + 60)
        self.assertEqual(email, NEW_ADMIN)
        self.assertTrue(self.directory.login(NEW_ADMIN, OWNER_PASSWORD))

    def test_setup_link_works_only_once(self):
        self.directory.complete_setup(self.token, OWNER_PASSWORD, now=CREATED_AT + 60)
        with self.assertRaises(SetupError):
            self.directory.complete_setup(self.token, ATTACKER_PASSWORD, now=CREATED_AT + 120)
        self.assertTrue(self.directory.login(NEW_ADMIN, OWNER_PASSWORD))

    def test_expired_setup_link_is_rejected(self):
        with self.assertRaises(SetupError):
            self.directory.complete_setup(
                self.token, OWNER_PASSWORD, now=CREATED_AT + SETUP_TOKEN_LIFETIME_SECONDS)

    def test_guessed_token_is_rejected(self):
        with self.assertRaises(SetupError):
            self.directory.complete_setup("not-a-real-token", ATTACKER_PASSWORD, now=CREATED_AT)

    def test_each_account_gets_a_different_token(self):
        other = self.directory.create_admin("ops@other.example", now=CREATED_AT)
        self.assertNotEqual(self.token, other)

    def test_token_from_another_account_sets_only_that_account(self):
        other_token = self.directory.create_admin("ops@other.example", now=CREATED_AT)
        self.directory.complete_setup(other_token, ATTACKER_PASSWORD, now=CREATED_AT)
        self.assertFalse(self.directory.login(NEW_ADMIN, ATTACKER_PASSWORD))

    def test_tokens_are_not_stored_in_plain_text(self):
        self.assertNotIn(self.token, self.directory.setup_tokens)

    def test_short_password_is_rejected_and_link_stays_usable(self):
        with self.assertRaises(SetupError):
            self.directory.complete_setup(self.token, "short", now=CREATED_AT)
        self.directory.complete_setup(self.token, OWNER_PASSWORD, now=CREATED_AT)
        self.assertTrue(self.directory.login(NEW_ADMIN, OWNER_PASSWORD))


if __name__ == "__main__":
    unittest.main()
