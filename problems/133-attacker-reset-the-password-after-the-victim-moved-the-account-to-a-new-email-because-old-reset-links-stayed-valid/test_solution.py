import unittest

from solution import (RESET_LINK_LIFETIME_SECONDS, InvalidResetLink, User, change_email,
                      make_link_token, naive_make_link_token, naive_verify, reset_password,
                      verify)

REQUESTED_AT = 1_000_000
ONE_HOUR = 3600


def victim_accounts() -> dict[int, User]:
    # Placeholder hash strings; real ones would come from a password hasher.
    return {7: User(7, "maya@old-mail.example", "hash-of-original-password")}


class ReproduceProblem(unittest.TestCase):
    def test_link_from_the_old_mailbox_still_works_after_email_change(self):
        users = victim_accounts()
        attackers_link = naive_make_link_token(users[7], REQUESTED_AT)
        change_email(users[7], "maya@new-mail.example")
        user = naive_verify(attackers_link, users, REQUESTED_AT + ONE_HOUR)
        self.assertEqual(user.email, "maya@new-mail.example")

    def test_naive_link_can_be_used_twice(self):
        users = victim_accounts()
        link = naive_make_link_token(users[7], REQUESTED_AT)
        users[7].password_hash = "hash-after-first-reset"
        naive_verify(link, users, REQUESTED_AT + 1)   # still accepted


class FixLinkBoundToAccountState(unittest.TestCase):
    def test_fresh_link_works(self):
        users = victim_accounts()
        link = make_link_token(users[7], REQUESTED_AT)
        self.assertIs(verify(link, users, REQUESTED_AT + ONE_HOUR), users[7])

    def test_email_change_invalidates_earlier_links(self):
        users = victim_accounts()
        attackers_link = make_link_token(users[7], REQUESTED_AT)
        change_email(users[7], "maya@new-mail.example")
        with self.assertRaises(InvalidResetLink):
            verify(attackers_link, users, REQUESTED_AT + ONE_HOUR)

    def test_link_requested_after_the_change_works(self):
        users = victim_accounts()
        change_email(users[7], "maya@new-mail.example")
        link = make_link_token(users[7], REQUESTED_AT)
        self.assertIs(verify(link, users, REQUESTED_AT + 1), users[7])

    def test_email_case_change_alone_does_not_break_the_link(self):
        users = victim_accounts()
        link = make_link_token(users[7], REQUESTED_AT)
        change_email(users[7], "Maya@Old-Mail.example")
        self.assertIs(verify(link, users, REQUESTED_AT + 1), users[7])

    def test_link_works_only_once(self):
        users = victim_accounts()
        link = make_link_token(users[7], REQUESTED_AT)
        reset_password(link, users, "hash-after-reset", REQUESTED_AT + 1)
        with self.assertRaises(InvalidResetLink):
            reset_password(link, users, "hash-chosen-by-attacker", REQUESTED_AT + 2)

    def test_expired_link_is_rejected(self):
        users = victim_accounts()
        link = make_link_token(users[7], REQUESTED_AT)
        with self.assertRaises(InvalidResetLink):
            verify(link, users, REQUESTED_AT + RESET_LINK_LIFETIME_SECONDS)

    def test_link_edited_to_another_user_is_rejected(self):
        users = victim_accounts()
        users[8] = User(8, "admin@shop.example", "hash-of-admin-password")
        user_id, expires, signature = make_link_token(users[7], REQUESTED_AT).split(".")
        with self.assertRaises(InvalidResetLink):
            verify(f"8.{expires}.{signature}", users, REQUESTED_AT + 1)

    def test_malformed_links_are_rejected_not_crashing(self):
        users = victim_accounts()
        for token in ("", "abc", "7.x.y", "7.1.2.3", "99.9999999.sig"):
            with self.subTest(token=token), self.assertRaises(InvalidResetLink):
                verify(token, users, REQUESTED_AT)


if __name__ == "__main__":
    unittest.main()
