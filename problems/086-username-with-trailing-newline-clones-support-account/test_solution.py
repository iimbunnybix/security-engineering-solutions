import re
import unittest

from solution import (MAX_USERNAME_LENGTH, MIN_USERNAME_LENGTH, InvalidUsername, UserRegistry,
                      is_valid_username, naive_is_valid_username, naive_validator,
                      validate_username)


def audit_csv_row(username: str, action: str) -> str:
    """How the audit log wrote one event: a plain comma-joined line."""
    return f"{username},{action}\n"


class ReproduceProblem(unittest.TestCase):
    def test_trailing_newline_is_accepted_by_the_naive_check(self):
        self.assertTrue(naive_is_valid_username("admin\n"))

    def test_lookalike_support_account_can_be_registered(self):
        registry = UserRegistry(validator=naive_validator)
        registry.register("support")
        registry.register("support\n")
        self.assertEqual(len(registry.usernames), 2)

    def test_lookalike_renders_the_same_once_whitespace_is_collapsed(self):
        # HTML collapses the trailing newline, so both names look identical.
        self.assertEqual(" ".join("support\n".split()), "support")

    def test_newline_username_splits_the_audit_log_into_two_lines(self):
        row = audit_csv_row("support\n", "refund_approved")
        self.assertEqual(row.splitlines(), ["support", ",refund_approved"])

    def test_multiline_flag_makes_it_worse(self):
        # A tempting "fix": with re.MULTILINE, ^ and $ match at every line.
        smuggled = "support\nrole_admin"
        self.assertIsNotNone(re.match(r"^[a-z0-9_]{3,20}$", smuggled, re.MULTILINE))


class FixFullMatch(unittest.TestCase):
    def test_trailing_newline_is_rejected(self):
        self.assertFalse(is_valid_username("admin\n"))

    def test_lookalike_support_account_cannot_be_registered(self):
        registry = UserRegistry()
        registry.register("support")
        with self.assertRaises(InvalidUsername):
            registry.register("support\n")

    def test_valid_names_are_still_accepted(self):
        for name in ["bob", "support", "jane_doe_42", "a" * MAX_USERNAME_LENGTH]:
            with self.subTest(name=name):
                self.assertEqual(validate_username(name), name)

    def test_value_is_rejected_not_stripped(self):
        with self.assertRaises(InvalidUsername):
            validate_username("admin\n")

    def test_other_line_breaks_and_whitespace_are_rejected(self):
        for name in ["admin\r", "admin\r\n", "\nadmin", "ad\nmin", " admin", "admin ",
                     "admin\t", "admin\x00", "admin\u2028"]:
            with self.subTest(name=repr(name)):
                self.assertFalse(is_valid_username(name))

    def test_newline_in_the_middle_is_rejected(self):
        self.assertFalse(is_valid_username("support\nrole_admin"))

    def test_length_bounds(self):
        self.assertFalse(is_valid_username("a" * (MIN_USERNAME_LENGTH - 1)))
        self.assertTrue(is_valid_username("a" * MIN_USERNAME_LENGTH))
        self.assertTrue(is_valid_username("a" * MAX_USERNAME_LENGTH))
        self.assertFalse(is_valid_username("a" * (MAX_USERNAME_LENGTH + 1)))

    def test_newline_does_not_sneak_in_at_maximum_length(self):
        self.assertFalse(is_valid_username("a" * MAX_USERNAME_LENGTH + "\n"))

    def test_empty_string_is_rejected(self):
        self.assertFalse(is_valid_username(""))

    def test_uppercase_and_unicode_lookalikes_are_rejected(self):
        # "\u212a" is the Kelvin sign; "\u0663" is an Arabic-Indic digit.
        for name in ["Admin", "\u212aelvin", "user\u0663", "supp\u043ert"]:
            with self.subTest(name=repr(name)):
                self.assertFalse(is_valid_username(name))

    def test_non_string_input_is_rejected_without_crashing(self):
        for value in [None, 123, b"admin", ["admin"]]:
            with self.subTest(value=value), self.assertRaises(InvalidUsername):
                validate_username(value)

    def test_backslash_z_anchor_is_equivalent_to_fullmatch(self):
        anchored = re.compile(r"\A[a-z0-9_]{3,20}\Z")
        for name in ["admin", "admin\n", "ad", "admin\r"]:
            with self.subTest(name=repr(name)):
                self.assertEqual(anchored.match(name) is not None, is_valid_username(name))

    def test_duplicate_username_is_rejected(self):
        registry = UserRegistry()
        registry.register("support")
        with self.assertRaises(InvalidUsername):
            registry.register("support")


if __name__ == "__main__":
    unittest.main()
