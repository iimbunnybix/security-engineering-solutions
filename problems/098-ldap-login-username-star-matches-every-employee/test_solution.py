import unittest

from solution import (Entry, FakeDirectory, FilterSyntaxError, LoginFailed, escape_filter_value,
                      hash_password, login, naive_login)

# The one weak password the attacker sprays. Built at runtime, not a real secret.
COMMON_PASSWORD = "Winter" + "2026" + "!"
SERVICE_PASSWORD = "svc-" + "leaked-in-a-script"


def person(uid: str, password: str) -> Entry:
    """An employee entry, as the HR sync creates it."""
    salt = f"salt-{uid}".encode()
    return Entry({"uid": [uid], "objectClass": ["top", "person"]}, salt, hash_password(password, salt))


def service_account(uid: str, password: str) -> Entry:
    """A machine account: not a person, so it must not use the employee portal."""
    salt = f"salt-{uid}".encode()
    return Entry({"uid": [uid], "objectClass": ["top", "account"]}, salt, hash_password(password, salt))


def make_directory(ignores_trailing_text: bool = False) -> FakeDirectory:
    """Three employees and one service account; optionally a lenient server."""
    return FakeDirectory([
        person("alice", "alice-" + "strong-passphrase"),
        person("bob", COMMON_PASSWORD),
        person("carol", "carol-" + "strong-passphrase"),
        service_account("svc-backup", SERVICE_PASSWORD),
    ], ignores_trailing_text)


class ReproduceProblem(unittest.TestCase):
    def test_star_username_sprays_one_password_across_every_employee(self):
        # One request, username "*": the per-username lockout never sees "bob".
        self.assertEqual(naive_login(make_directory(), "*", COMMON_PASSWORD), "bob")

    def test_partial_wildcard_lets_attacker_probe_usernames(self):
        self.assertEqual(naive_login(make_directory(), "b*", COMMON_PASSWORD), "bob")

    def test_service_account_is_normally_refused(self):
        with self.assertRaises(LoginFailed):
            naive_login(make_directory(), "svc-backup", SERVICE_PASSWORD)

    def test_closing_the_filter_early_bypasses_the_person_check_on_lenient_servers(self):
        # Filter becomes "(&(uid=svc-backup))(|(uid=*)(objectClass=person))";
        # a lenient server only evaluates "(&(uid=svc-backup))".
        directory = make_directory(ignores_trailing_text=True)
        username = "svc-backup))(|(uid=*"
        self.assertEqual(naive_login(directory, username, SERVICE_PASSWORD), "svc-backup")

    def test_unbalanced_injection_crashes_naive_login_on_strict_servers(self):
        # "(&(uid=admin)(|(uid=*)(objectClass=person))" never closes the "&":
        # the request fails with an unhandled error (HTTP 500) instead of 401.
        with self.assertRaises(FilterSyntaxError):
            naive_login(make_directory(), "admin)(|(uid=*", COMMON_PASSWORD)


class FixEscapingAndExactlyOneMatch(unittest.TestCase):
    def test_normal_login_still_works(self):
        self.assertEqual(login(make_directory(), "bob", COMMON_PASSWORD), "bob")

    def test_uid_match_is_case_insensitive_like_ldap(self):
        self.assertEqual(login(make_directory(), "BOB", COMMON_PASSWORD), "bob")

    def test_wrong_password_is_refused(self):
        with self.assertRaises(LoginFailed):
            login(make_directory(), "bob", "wrong")

    def test_star_username_matches_nobody(self):
        with self.assertRaises(LoginFailed):
            login(make_directory(), "*", COMMON_PASSWORD)

    def test_partial_wildcard_matches_nobody(self):
        with self.assertRaises(LoginFailed):
            login(make_directory(), "b*", COMMON_PASSWORD)

    def test_closing_the_filter_early_cannot_bypass_the_person_check(self):
        directory = make_directory(ignores_trailing_text=True)
        with self.assertRaises(LoginFailed):
            login(directory, "svc-backup))(|(uid=*", SERVICE_PASSWORD)

    def test_unbalanced_injection_is_a_normal_login_failure(self):
        with self.assertRaises(LoginFailed):
            login(make_directory(), "admin)(|(uid=*", COMMON_PASSWORD)

    def test_star_username_matches_nobody_on_lenient_server_either(self):
        with self.assertRaises(LoginFailed):
            login(make_directory(ignores_trailing_text=True), "*", COMMON_PASSWORD)

    def test_literal_backslash_escape_in_username_is_not_decoded(self):
        # "\2a" typed by the user must stay four literal characters, not "*".
        with self.assertRaises(LoginFailed):
            login(make_directory(), "\\2a", COMMON_PASSWORD)

    def test_username_with_special_characters_logs_in_literally(self):
        directory = make_directory()
        directory.entries.append(person("o(neil)*\\", COMMON_PASSWORD))
        self.assertEqual(login(directory, "o(neil)*\\", COMMON_PASSWORD), "o(neil)*\\")

    def test_nul_byte_in_username_matches_nobody(self):
        with self.assertRaises(LoginFailed):
            login(make_directory(), "bob\0", COMMON_PASSWORD)

    def test_empty_username_is_refused(self):
        with self.assertRaises(LoginFailed):
            login(make_directory(), "", COMMON_PASSWORD)

    def test_duplicate_uid_refuses_login_instead_of_guessing(self):
        directory = make_directory()
        directory.entries.append(person("bob", "other-" + "password"))
        with self.assertRaises(LoginFailed):
            login(directory, "bob", COMMON_PASSWORD)

    def test_escaping_produces_rfc4515_hex_escapes(self):
        self.assertEqual(escape_filter_value("a*(b)\\\0"), "a\\2a\\28b\\29\\5c\\00")


class FakeDirectoryFilterEvaluator(unittest.TestCase):
    def search_uids(self, filter_text: str) -> list[str]:
        return [entry.values("uid")[0] for entry in make_directory().search(filter_text)]

    def test_or_and_and_combine(self):
        self.assertEqual(self.search_uids("(|(uid=alice)(&(uid=bob)(objectClass=person)))"),
                         ["alice", "bob"])

    def test_wildcard_with_middle_piece(self):
        self.assertEqual(self.search_uids("(uid=*-b*p)"), ["svc-backup"])

    def test_wildcard_pieces_do_not_overlap(self):
        self.assertEqual(self.search_uids("(uid=bo*ob)"), [])

    def test_escaped_star_is_a_literal_character(self):
        self.assertEqual(self.search_uids("(uid=\\2a)"), [])

    def test_lenient_server_evaluates_only_the_first_filter(self):
        directory = make_directory(ignores_trailing_text=True)
        self.assertEqual(len(directory.search("(uid=bob)(uid=*)")), 1)

    def test_trailing_text_is_a_syntax_error(self):
        with self.assertRaises(FilterSyntaxError):
            make_directory().search("(uid=bob))(uid=*")

    def test_short_or_non_hex_escape_is_a_syntax_error(self):
        for bad in ("(uid=\\2)", "(uid=\\+1)", "(uid=\\zz)"):
            with self.subTest(bad=bad):
                with self.assertRaises(FilterSyntaxError):
                    make_directory().search(bad)


if __name__ == "__main__":
    unittest.main()
