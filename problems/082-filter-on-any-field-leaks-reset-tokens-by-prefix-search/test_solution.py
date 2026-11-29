import random
import unittest

from solution import (TOKEN_ALPHABET, FilterRejected, User, extract_token_by_prefix,
                      list_users, naive_list_users)

TOKEN_LENGTH = 32
VICTIM_EMAIL = "lead@example.com"
SEED = 11


def fake_token(generator: random.Random) -> str:
    """Hex token built at runtime from a seeded generator (not a real secret)."""
    return "".join(generator.choice(TOKEN_ALPHABET) for _ in range(TOKEN_LENGTH))


def directory() -> list[User]:
    generator = random.Random(SEED)
    return [
        User(1, "Asha Rao", "platform", VICTIM_EMAIL, "hash-1", fake_token(generator)),
        User(2, "Ben Ito", "payments", "ben@example.com", "hash-2", fake_token(generator)),
        User(3, "Asif Khan", "platform", "asif@example.com", "hash-3", fake_token(generator)),
    ]


class ReproduceProblem(unittest.TestCase):
    def test_secret_fields_are_hidden_from_responses(self):
        for row in naive_list_users(directory(), {}):
            self.assertNotIn("reset_token", row)

    def test_but_filtering_on_them_is_allowed(self):
        users = directory()
        prefix = users[0].reset_token[:4]
        result = naive_list_users(users, {"reset_token__startswith": prefix})
        self.assertEqual([row["user_id"] for row in result], [1])

    def test_attacker_recovers_the_full_reset_token(self):
        users = directory()
        recovered, requests_sent = extract_token_by_prefix(
            naive_list_users, users, VICTIM_EMAIL, TOKEN_LENGTH)
        self.assertEqual(recovered, users[0].reset_token)
        self.assertLessEqual(requests_sent, TOKEN_LENGTH * len(TOKEN_ALPHABET))

    def test_password_hash_can_be_probed_the_same_way(self):
        result = naive_list_users(directory(), {"password_hash": "hash-2"})
        self.assertEqual(len(result), 1)


class FixFilterAllowlist(unittest.TestCase):
    def test_filtering_on_reset_token_is_rejected(self):
        with self.assertRaises(FilterRejected):
            list_users(directory(), {"reset_token__startswith": "a"})

    def test_attack_script_gets_nothing(self):
        with self.assertRaises(FilterRejected):
            extract_token_by_prefix(list_users, directory(), VICTIM_EMAIL, TOKEN_LENGTH)

    def test_unknown_and_hidden_fields_get_the_same_error(self):
        messages = []
        for field_name in ("password_hash", "no_such_field"):
            with self.assertRaises(FilterRejected) as caught:
                list_users(directory(), {field_name: "x"})
            messages.append(str(caught.exception).replace(field_name, "FIELD"))
        self.assertEqual(messages[0], messages[1])

    def test_disallowed_operator_on_allowed_field_is_rejected(self):
        with self.assertRaises(FilterRejected):
            list_users(directory(), {"email__startswith": "lead"})

    def test_allowed_filters_still_work(self):
        result = list_users(directory(), {"team": "platform", "name__startswith": "As"})
        self.assertEqual([row["user_id"] for row in result], [1, 3])

    def test_bare_field_means_exact_match(self):
        result = list_users(directory(), {"email": "ben@example.com"})
        self.assertEqual([row["user_id"] for row in result], [2])


if __name__ == "__main__":
    unittest.main()
